pub(crate) mod charts;
mod theme;
mod widgets;

use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::time::Duration as StdDuration;

use chrono::{Duration, Local};
use gpui_kit::assets::IconName;
use gpui_kit::base::input::{InputEvent, InputState};
use gpui_kit::base::{h_flex, v_flex};
use gpui_kit::{
    ClipboardItem, Context, Entity, FontWeight, Hsla, IntoElement, MouseButton, MouseDownEvent,
    MouseMoveEvent, Render, ScrollEvent, SharedString, Subscription, Window, WindowControlArea,
    div, prelude::*, px,
};

use crate::collectors::route::is_hop_rate_limited;
use crate::engine::EngineHandle;
use crate::model::{
    AiDiagReport, BaselineSnapshot, BlameOwner, ProbeMode, RouteHop, SegmentStatus, Severity,
    TelemetryState, WorkerCommand, format_bytes_per_sec, format_bytes_total,
};
use crate::tray::TrayController;
use charts::{ChartInteraction, MapViewport, is_in_pacific_core, project_map};
use theme::{AppTheme, BadgeTone, UiPalette, mono_font_family};
use widgets::{
    AlertKind, UiButton, alert_banner, icon_svg, progress_bar, segmented_tabs, text_input_box,
    toast_card, toggle_switch,
};

pub use widgets::AppAssets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Spectrum,
    Watch24,
    Route,
    AiDiag,
    System,
}

impl Page {
    fn from_index(ix: usize) -> Self {
        match ix {
            0 => Self::Overview,
            1 => Self::Spectrum,
            2 => Self::Watch24,
            3 => Self::Route,
            4 => Self::AiDiag,
            _ => Self::System,
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Spectrum => 1,
            Self::Watch24 => 2,
            Self::Route => 3,
            Self::AiDiag => 4,
            Self::System => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AiTab {
    Claude,
    Gemini,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryWindow {
    H1,
    H6,
    H24,
}

impl HistoryWindow {
    fn from_index(ix: usize) -> Self {
        match ix {
            0 => Self::H1,
            1 => Self::H6,
            _ => Self::H24,
        }
    }

    fn index(self) -> usize {
        match self {
            Self::H1 => 0,
            Self::H6 => 1,
            Self::H24 => 2,
        }
    }

    fn hours(self) -> i64 {
        match self {
            Self::H1 => 1,
            Self::H6 => 6,
            Self::H24 => 24,
        }
    }
}

pub struct NetworkDoctorView {
    engine: EngineHandle,
    tray: Option<TrayController>,
    last_synced_rev: u64,
    page: Page,
    route_focus: Option<String>,
    route_hop_view_proxy: bool,
    route_collapse_city: bool,
    route_map_viewport: MapViewport,
    ai_tab: AiTab,
    history_window: HistoryWindow,
    app_theme: AppTheme,
    floating: bool,
    ping_chart: ChartInteraction,
    spectrum_chart: ChartInteraction,
    history_chart: ChartInteraction,
    domain_name_input: Entity<InputState>,
    domain_url_input: Entity<InputState>,
    route_host_input: Entity<InputState>,
    new_domain_direct: bool,
    toast: Option<(AlertKind, String, u64)>,
    toast_seq: u64,
    _subscriptions: Vec<Subscription>,
}

impl NetworkDoctorView {
    pub fn new(engine: EngineHandle, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let app_theme = AppTheme::Dark;
        theme::apply_theme(app_theme, cx);
        crate::tray::platform_set_window_appearance(app_theme.is_dark());

        let tray = TrayController::init(engine.cmd_tx.clone(), engine.waker.clone());

        // Default to floating panel mode (toggleable in titlebar)
        let floating = true;
        crate::tray::platform_set_floating(floating);

        // Hide to macOS menu bar tray on red close button unless Quit was selected from tray
        let quit_flag = tray.as_ref().map(|t| Arc::clone(&t.quit_requested));
        let hidden_flag = tray.as_ref().map(|t| Arc::clone(&t.window_hidden));
        window.on_window_should_close(cx, move |_window, _cx| {
            if let Some(q) = &quit_flag
                && q.load(Ordering::SeqCst)
            {
                return true;
            }
            crate::tray::platform_hide_window();
            if let Some(h) = &hidden_flag {
                h.store(true, Ordering::Relaxed);
            }
            false
        });

        let domain_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("显示名称（如：Polymarket）"));
        let domain_url_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("域名或 URL（如：example.com）"));
        let route_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("输入任意域名或 URL（如：github.com / cursor.sh）")
        });

        let sub = cx.subscribe_in(
            &domain_url_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.submit_custom_domain(window, cx);
                }
            },
        );
        let sub_route = cx.subscribe_in(
            &route_host_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.submit_custom_route_target(window, cx);
                }
            },
        );

        let (wake_tx, wake_rx) = mpsc::channel::<()>();
        engine.set_waker(Arc::new(move || {
            let _ = wake_tx.send(());
        }));

        let bg = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            loop {
                bg.timer(StdDuration::from_millis(250)).await;
                while wake_rx.try_recv().is_ok() {}
                let keep_going = this
                    .update(cx, |view, cx| {
                        view.sync_from_engine(cx);
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        })
        .detach();

        Self {
            engine,
            tray,
            last_synced_rev: 0,
            page: Page::Overview,
            route_focus: None,
            route_hop_view_proxy: false,
            route_collapse_city: false,
            route_map_viewport: MapViewport::default(),
            ai_tab: AiTab::Claude,
            history_window: HistoryWindow::H6,
            app_theme,
            floating,
            ping_chart: ChartInteraction::default(),
            spectrum_chart: ChartInteraction::default(),
            history_chart: ChartInteraction::default(),
            domain_name_input,
            domain_url_input,
            route_host_input,
            new_domain_direct: false,
            toast: None,
            toast_seq: 0,
            _subscriptions: vec![sub, sub_route],
        }
    }

    fn show_toast(&mut self, kind: AlertKind, msg: impl Into<String>, cx: &mut Context<Self>) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        let seq = self.toast_seq;
        self.toast = Some((kind, msg.into(), seq));
        cx.notify();

        let bg = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            bg.timer(StdDuration::from_secs(3)).await;
            let _ = this.update(cx, |view, cx| {
                if view.toast.as_ref().is_some_and(|(_, _, s)| *s == seq) {
                    view.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn sync_from_engine(&mut self, cx: &mut Context<Self>) {
        if let Some(tray) = &self.tray
            && tray.quit_requested.load(Ordering::SeqCst)
        {
            cx.quit();
            return;
        }

        let rev = self.engine.state.lock().unwrap().revision;
        if rev != self.last_synced_rev {
            self.last_synced_rev = rev;
            let snap = self.engine.state.lock().unwrap().clone();
            if let Some(tray) = &mut self.tray {
                tray.sync(&snap);
            }
            cx.notify();
        }
    }

    fn submit_custom_domain(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = self.domain_url_input.read(cx).value().to_string();
        if url.trim().is_empty() {
            return;
        }
        let name = self.domain_name_input.read(cx).value().to_string();
        let mode = if self.new_domain_direct {
            ProbeMode::Direct
        } else {
            ProbeMode::AutoProxy
        };
        self.domain_name_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.domain_url_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.engine
            .send(WorkerCommand::AddDomain { name, url, mode });
        self.show_toast(AlertKind::Info, "已添加自定义监控域名，正在立即探测…", cx);
    }

    fn submit_custom_route_target(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let host_or_url = self.route_host_input.read(cx).value().to_string();
        if host_or_url.trim().is_empty() {
            return;
        }
        self.route_host_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.engine.send(WorkerCommand::AddRouteTarget {
            name: String::new(),
            host_or_url: host_or_url.clone(),
        });
        self.show_toast(
            AlertKind::Info,
            format!("已添加 {}，正在探测全链路路由…", host_or_url.trim()),
            cx,
        );
    }
}

impl Render for NetworkDoctorView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let snap = self.engine.state.lock().unwrap().clone();
        let mono = mono_font_family();
        let pal = UiPalette::for_theme(self.app_theme);

        v_flex()
            .relative()
            .size_full()
            .text_color(pal.fg)
            .text_size(px(13.0))
            .overflow_hidden()
            .child(self.render_titlebar(&snap, mono.clone(), pal, cx))
            .child(self.render_telemetry_bar(&snap, mono.clone(), pal, cx))
            .child(
                div()
                    .id("main-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .bg(pal.canvas_bg)
                    .overflow_y_scroll()
                    .px(px(18.0))
                    .py(px(16.0))
                    .flex()
                    .flex_col()
                    .gap(px(14.0))
                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                        let mut changed = false;
                        if this.ping_chart.hover_x.is_some()
                            && this.ping_chart.norm_x(ev.position, 44.0, 14.0).is_none()
                        {
                            this.ping_chart.hover_x = None;
                            changed = true;
                        }
                        if this.spectrum_chart.hover_x.is_some()
                            && this
                                .spectrum_chart
                                .norm_x(ev.position, 42.0, 14.0)
                                .is_none()
                        {
                            this.spectrum_chart.hover_x = None;
                            changed = true;
                        }
                        if this.history_chart.hover_x.is_some()
                            && this.history_chart.norm_x(ev.position, 44.0, 12.0).is_none()
                        {
                            this.history_chart.hover_x = None;
                            changed = true;
                        }
                        if changed {
                            cx.notify();
                        }
                    }))
                    .when_some(snap.status_banner.clone(), |el, banner| {
                        el.child(alert_banner(AlertKind::Info, None, banner, pal))
                    })
                    .child(match self.page {
                        Page::Overview => self
                            .render_overview(&snap, mono.clone(), pal, cx)
                            .into_any_element(),
                        Page::Route => self
                            .render_route_topology(&snap, mono.clone(), pal, window, cx)
                            .into_any_element(),
                        Page::Spectrum => self
                            .render_spectrum(&snap, mono.clone(), pal, cx)
                            .into_any_element(),
                        Page::Watch24 => self
                            .render_watch24(&snap, mono.clone(), pal, window, cx)
                            .into_any_element(),
                        Page::AiDiag => self
                            .render_ai_diag(&snap, mono.clone(), pal, cx)
                            .into_any_element(),
                        Page::System => self
                            .render_system(&snap, mono.clone(), pal, cx)
                            .into_any_element(),
                    }),
            )
            .child(self.render_footer(&snap, mono, pal, cx))
            .when_some(self.toast.clone(), |el, (kind, msg, _)| {
                el.child(
                    div()
                        .absolute()
                        .top(px(56.0))
                        .right(px(18.0))
                        .child(toast_card(
                            kind,
                            msg,
                            pal,
                            cx.listener(|this, _, _, cx| {
                                this.toast = None;
                                cx.notify();
                            }),
                        )),
                )
            })
    }
}

impl NetworkDoctorView {
    /// Native macOS integrated titlebar with traffic-light clearance & Dark/Light toggle.
    fn render_titlebar(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let score_tone = score_badge_tone(snap.health.total);
        let next_theme = self.app_theme.toggle();

        let pin_btn = {
            let b = UiButton::new("btn-float", pal)
                .xsmall()
                .icon(if self.floating {
                    IconName::StarFill
                } else {
                    IconName::Star
                })
                .label(if self.floating { "已置顶" } else { "置顶" })
                .tooltip("切换窗口始终浮于其他应用之上")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.floating = !this.floating;
                    crate::tray::platform_set_floating(this.floating);
                    let msg = if this.floating {
                        "已开启浮窗置顶模式"
                    } else {
                        "已取消窗口置顶"
                    };
                    this.show_toast(AlertKind::Info, msg, cx);
                }));
            if self.floating {
                b.primary_outline()
            } else {
                b.ghost()
            }
        }
        .build();

        let theme_btn = UiButton::new("btn-theme", pal)
            .outline()
            .xsmall()
            .icon(if self.app_theme.is_dark() {
                IconName::Moon
            } else {
                IconName::Sun
            })
            .label(self.app_theme.label())
            .tooltip(format!(
                "当前：{} · 点击切换至 {}",
                self.app_theme.label(),
                next_theme.label()
            ))
            .on_click(cx.listener(|this, _, _, cx| {
                this.app_theme = this.app_theme.toggle();
                theme::apply_theme(this.app_theme, cx);
                crate::tray::platform_set_window_appearance(this.app_theme.is_dark());
                cx.notify();
            }))
            .build();

        let tray_btn = UiButton::new("btn-tray", pal)
            .ghost()
            .xsmall()
            .icon(IconName::EyeOff)
            .tooltip("藏入 macOS 顶部菜单栏托盘")
            .on_click(cx.listener(|this, _, _, _| {
                if let Some(tray) = &this.tray {
                    tray.hide_window();
                }
            }))
            .build();

        let main_tabs = segmented_tabs(
            "main-tabs",
            [
                "总览",
                "5GHz 频谱",
                "24h 守护",
                "路由线路",
                "AI 诊断",
                "本机 & DNS",
            ],
            self.page.index(),
            false,
            pal,
            {
                let view = cx.entity().downgrade();
                move |ix, _, cx| {
                    let _ = view.update(cx, |this, cx| {
                        let next = Page::from_index(ix);
                        this.page = next;
                        if next == Page::Route {
                            let need_run = {
                                let st = this.engine.state.lock().unwrap();
                                st.route_topology.last_run.is_none() && !st.route_topology.running
                            };
                            if need_run {
                                this.engine.send(WorkerCommand::RunRouteTrace);
                            }
                        }
                        cx.notify();
                    });
                }
            },
        );

        h_flex()
            .w_full()
            .h(px(48.0))
            .pl(px(78.0))
            .pr(px(14.0))
            .bg(pal.chrome_bg)
            .border_b_1()
            .border_color(pal.border)
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .child(
                h_flex()
                    .items_center()
                    .gap(px(9.0))
                    .flex_shrink_0()
                    .h_full()
                    .window_control_area(WindowControlArea::Drag)
                    .child(
                        div()
                            .w(px(24.0))
                            .h(px(24.0))
                            .rounded(px(6.0))
                            .bg(pal.primary.opacity(if pal.is_dark { 0.16 } else { 0.10 }))
                            .border_1()
                            .border_color(pal.primary.opacity(0.32))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon_svg(IconName::Network, 13.0, pal.primary)),
                    )
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::BOLD)
                            .whitespace_nowrap()
                            .child("Network Doctor"),
                    )
                    .child(dot_badge(
                        score_tone,
                        format!("{} · {}", snap.health.total, snap.health.grade),
                        Some(mono),
                        pal,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .window_control_area(WindowControlArea::Drag),
            )
            .child(main_tabs)
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .window_control_area(WindowControlArea::Drag),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap(px(5.0))
                    .flex_shrink_0()
                    .child(pin_btn)
                    .child(theme_btn)
                    .child(tray_btn),
            )
    }

    /// Crisp monospace live telemetry strip + primary diagnostic actions.
    fn render_telemetry_bar(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (wifi_tone, wifi_pill) = if snap.wifi.connected {
            (
                BadgeTone::Info,
                format!(
                    "{} · Ch{} · {}dBm",
                    snap.wifi.band.map(|b| b.label()).unwrap_or("Wi-Fi"),
                    snap.wifi.channel,
                    snap.wifi.rssi_dbm
                ),
            )
        } else if snap.gateway_ip.is_some() {
            (BadgeTone::Neutral, "有线网络".to_string())
        } else {
            (BadgeTone::Danger, "网络未连接".to_string())
        };

        let (wifi_bg, wifi_fg, wifi_border) = pal.badge_colors(wifi_tone);

        let pause_btn = {
            let b = UiButton::new("btn-pause", pal)
                .xsmall()
                .icon(if snap.paused {
                    IconName::Play
                } else {
                    IconName::Pause
                })
                .tooltip(if snap.paused {
                    "恢复实时探测"
                } else {
                    "暂停实时探测"
                })
                .on_click(cx.listener(|this, _, _, _| {
                    this.engine.send(WorkerCommand::TogglePause);
                }));
            if snap.paused {
                b.warning_outline()
            } else {
                b.ghost()
            }
        }
        .build();

        h_flex()
            .w_full()
            .px(px(18.0))
            .py(px(8.0))
            .bg(pal.telemetry_bg)
            .border_b_1()
            .border_color(pal.border)
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .child(
                h_flex()
                    .min_w_0()
                    .flex_1()
                    .items_center()
                    .gap(px(10.0))
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap(px(5.0))
                            .px(px(8.5))
                            .py(px(2.5))
                            .rounded_full()
                            .bg(wifi_bg)
                            .border_1()
                            .border_color(wifi_border)
                            .font_family(mono.clone())
                            .text_color(wifi_fg)
                            .text_size(px(11.0))
                            .font_weight(FontWeight::MEDIUM)
                            .child(icon_svg(IconName::Network, 12.0, wifi_fg))
                            .child(wifi_pill),
                    )
                    .child(div().w(px(1.0)).h(px(14.0)).bg(pal.border).flex_shrink_0())
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap(px(10.0))
                            .font_family(mono.clone())
                            .text_size(px(11.5))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.success)
                                    .whitespace_nowrap()
                                    .child(format!(
                                        "↓ {}",
                                        format_bytes_per_sec(snap.total_rx_bps)
                                    )),
                            )
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.cyan)
                                    .whitespace_nowrap()
                                    .child(format!(
                                        "↑ {}",
                                        format_bytes_per_sec(snap.total_tx_bps)
                                    )),
                            ),
                    )
                    .when_some(snap.gateway_ip.clone(), |el, gw| {
                        el.child(div().w(px(1.0)).h(px(14.0)).bg(pal.border).flex_shrink_0())
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap(px(5.0))
                                    .text_size(px(11.5))
                                    .text_color(pal.fg_muted)
                                    .child(div().flex_shrink_0().child("网关"))
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family(mono.clone())
                                            .text_color(pal.fg_secondary)
                                            .child(gw),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .child(format!("· {}", snap.router.brand)),
                                    ),
                            )
                    }),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        UiButton::new("btn-baseline", pal)
                            .outline()
                            .xsmall()
                            .label("存为基准")
                            .tooltip("保存优化前无线参数与 30 包延迟快照")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.engine.send(WorkerCommand::SaveBaseline);
                                this.show_toast(
                                    AlertKind::Success,
                                    "已保存当前状态为「优化前基准」快照",
                                    cx,
                                );
                            }))
                            .build(),
                    )
                    .child(
                        UiButton::new("btn-burst", pal)
                            .primary()
                            .xsmall()
                            .loading(snap.burst_running)
                            .label(if snap.burst_running {
                                "复测中…"
                            } else {
                                "30包复测"
                            })
                            .on_click(cx.listener(|this, _, _, _| {
                                this.engine.send(WorkerCommand::RunBurst30);
                            }))
                            .build(),
                    )
                    .child(
                        UiButton::new("btn-refresh", pal)
                            .outline()
                            .xsmall()
                            .icon(IconName::RefreshCw)
                            .label("刷新")
                            .on_click(cx.listener(|this, _, _, _| {
                                this.engine.send(WorkerCommand::RefreshAll);
                            }))
                            .build(),
                    )
                    .child(pause_btn),
            )
    }

    fn render_overview(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let blame_tone = match snap.blame.owner {
            BlameOwner::Healthy => BadgeTone::Success,
            BlameOwner::Offline => BadgeTone::Danger,
            _ => BadgeTone::Warning,
        };

        let verdict_kind = match snap.blame.owner {
            BlameOwner::Healthy => AlertKind::Success,
            BlameOwner::Offline => AlertKind::Error,
            _ => AlertKind::Warning,
        };

        let peak_warn = snap.gw_stats.max_ms.is_some_and(|v| v >= 25.0);
        let jitter_warn = snap.gw_stats.jitter_ms.is_some_and(|v| v >= 10.0);
        let loss_bad = snap.gw_stats.loss_pct > 0.0;

        v_flex()
            .w_full()
            .gap(px(14.0))
            // Row 1: Health Score + Three-Segment Latency Blame
            .child(
                h_flex()
                    .w_full()
                    .gap(px(14.0))
                    .items_stretch()
                    .child(
                        surface_card(pal)
                            .w(px(344.0))
                            .flex_shrink_0()
                            .flex_row()
                            .items_center()
                            .gap(px(14.0))
                            .child(charts::health_gauge(
                                snap.health.total,
                                snap.health.grade.clone(),
                                mono.clone(),
                                pal,
                            ))
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .flex_1()
                                    .gap(px(7.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("网络综合健康分"),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child(snap.health.summary.clone()),
                                    )
                                    .child(dim_row(
                                        "无线信号",
                                        snap.health.wifi_score,
                                        mono.clone(),
                                        pal,
                                    ))
                                    .child(dim_row(
                                        "内网稳定",
                                        snap.health.lan_score,
                                        mono.clone(),
                                        pal,
                                    ))
                                    .child(dim_row(
                                        "外网可达",
                                        snap.health.wan_score,
                                        mono.clone(),
                                        pal,
                                    )),
                            ),
                    )
                    .child(
                        surface_card(pal)
                            .min_w_0()
                            .flex_1()
                            .gap(px(12.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .child(section_heading(
                                        IconName::LayoutDashboard,
                                        pal.primary,
                                        "三段式「卡顿定责」链路图",
                                    ))
                                    .child(div().flex_shrink_0().child(dot_badge(
                                        blame_tone,
                                        snap.blame.owner.label(),
                                        None,
                                        pal,
                                    ))),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_stretch()
                                    .gap(px(6.0))
                                    .child(segment_box(&snap.blame.wifi_segment, mono.clone(), pal))
                                    .child(
                                        div().flex().items_center().flex_shrink_0().child(
                                            icon_svg(IconName::ArrowRight, 13.0, pal.fg_muted),
                                        ),
                                    )
                                    .child(segment_box(&snap.blame.isp_segment, mono.clone(), pal))
                                    .child(
                                        div().flex().items_center().flex_shrink_0().child(
                                            icon_svg(IconName::ArrowRight, 13.0, pal.fg_muted),
                                        ),
                                    )
                                    .child(segment_box(
                                        &snap.blame.overseas_segment,
                                        mono.clone(),
                                        pal,
                                    )),
                            )
                            .child(alert_banner(
                                verdict_kind,
                                None,
                                snap.blame.verdict.clone(),
                                pal,
                            )),
                    ),
            )
            // Row 2: Interactive Zoomable 30-Packet Gateway Ping Waveform
            .child(
                surface_card(pal)
                    .w_full()
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .child(section_heading(
                                IconName::ChartPie,
                                pal.primary,
                                "实时 30 包网关延迟波形",
                            ))
                            .child(self.render_zoom_controls(
                                "ping",
                                self.ping_chart.zoom,
                                pal,
                                |this| &mut this.ping_chart,
                                cx,
                            )),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.0))
                            .child(stat_chip(
                                "均值",
                                fmt_ms(snap.gw_stats.avg_ms),
                                pal.fg,
                                mono.clone(),
                                pal,
                            ))
                            .child(stat_chip(
                                "P95",
                                fmt_ms(snap.gw_stats.p95_ms),
                                pal.fg,
                                mono.clone(),
                                pal,
                            ))
                            .child(stat_chip(
                                "峰值",
                                fmt_ms(snap.gw_stats.max_ms),
                                if peak_warn { pal.warning } else { pal.fg },
                                mono.clone(),
                                pal,
                            ))
                            .child(stat_chip(
                                "抖动",
                                fmt_ms(snap.gw_stats.jitter_ms),
                                if jitter_warn { pal.warning } else { pal.fg },
                                mono.clone(),
                                pal,
                            ))
                            .child(stat_chip(
                                "丢包",
                                format!("{:.1}%", snap.gw_stats.loss_pct),
                                if loss_bad { pal.danger } else { pal.success },
                                mono.clone(),
                                pal,
                            )),
                    )
                    .child(
                        div()
                            .id("ping-chart-wrap")
                            .w_full()
                            .cursor_crosshair()
                            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                                if this.ping_chart.on_mouse_move(ev, 44.0, 14.0) {
                                    cx.notify();
                                }
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                    if this.ping_chart.on_mouse_down(ev) {
                                        cx.notify();
                                    }
                                }),
                            )
                            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                if this.ping_chart.on_scroll(ev, 44.0, 14.0) {
                                    cx.stop_propagation();
                                    cx.notify();
                                }
                            }))
                            .child(charts::ping_waveform_chart(
                                &snap.gw_samples,
                                snap.snapshots
                                    .baseline
                                    .as_ref()
                                    .map(|b| b.ping_series.as_slice()),
                                &self.ping_chart,
                                172.0,
                                mono.clone(),
                                pal,
                            )),
                    )
                    .when_some(snap.snapshots.baseline.as_ref(), |el, base| {
                        el.child(snapshot_compare_bar(
                            base,
                            snap.snapshots.after.as_ref(),
                            snap,
                            mono.clone(),
                            pal,
                        ))
                    }),
            )
            // Row 3: Plain-Chinese Diagnosis Cards + Live Wi-Fi Telemetry
            .child(
                h_flex()
                    .w_full()
                    .gap(px(14.0))
                    .items_stretch()
                    .child(
                        surface_card(pal)
                            .min_w_0()
                            .flex_1()
                            .gap(px(10.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(section_heading(
                                        IconName::CircleCheck,
                                        pal.success,
                                        "大白话体检病历",
                                    ))
                                    .child(soft_badge(
                                        BadgeTone::Neutral,
                                        format!("{} 项结论", snap.diagnoses.len()),
                                        Some(mono.clone()),
                                        pal,
                                    )),
                            )
                            .children(snap.diagnoses.iter().map(|d| {
                                let accent = pal.severity_color(d.severity);
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .rounded(px(8.0))
                                    .bg(pal.inset_bg)
                                    .border_1()
                                    .border_color(pal.border)
                                    .overflow_hidden()
                                    .child(div().w(px(3.5)).flex_shrink_0().bg(accent))
                                    .child(
                                        v_flex()
                                            .min_w_0()
                                            .flex_1()
                                            .px(px(12.0))
                                            .py(px(10.0))
                                            .gap(px(5.0))
                                            .child(
                                                h_flex()
                                                    .w_full()
                                                    .min_w_0()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .child(severity_badge(d.severity, pal)),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex_1()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .child(d.title.clone()),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w_full()
                                                    .text_size(px(12.0))
                                                    .text_color(pal.fg_secondary)
                                                    .child(d.detail.clone()),
                                            )
                                            .child(
                                                h_flex()
                                                    .w_full()
                                                    .min_w_0()
                                                    .items_start()
                                                    .gap(px(6.0))
                                                    .pt(px(2.0))
                                                    .text_size(px(11.5))
                                                    .child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(pal.primary)
                                                            .child("建议"),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .flex_1()
                                                            .text_color(pal.fg_muted)
                                                            .child(d.action.clone()),
                                                    ),
                                            ),
                                    )
                            })),
                    )
                    .child(
                        surface_card(pal)
                            .w(px(344.0))
                            .flex_shrink_0()
                            .gap(px(4.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .pb(px(6.0))
                                    .items_center()
                                    .justify_between()
                                    .child(section_heading(
                                        IconName::Network,
                                        pal.cyan,
                                        "实时无线与网卡参数",
                                    ))
                                    .child(soft_badge(
                                        BadgeTone::Primary,
                                        if snap.wifi.interface_name.is_empty() {
                                            "en0".to_string()
                                        } else {
                                            snap.wifi.interface_name.clone()
                                        },
                                        Some(mono.clone()),
                                        pal,
                                    )),
                            )
                            .when(snap.wifi.connected, |el| {
                                el.child(kv_row("SSID", &snap.wifi.ssid, false, None, pal))
                                    .child(kv_row(
                                        "频段 / 信道",
                                        &format!(
                                            "{} · Ch {} ({} MHz)",
                                            snap.wifi.band.map(|b| b.label()).unwrap_or("--"),
                                            snap.wifi.channel,
                                            snap.wifi.width_mhz
                                        ),
                                        true,
                                        Some(mono.clone()),
                                        pal,
                                    ))
                                    .child(kv_row(
                                        "信号 / 底噪 / SNR",
                                        &format!(
                                            "{} / {} dBm / {} dB",
                                            snap.wifi.rssi_dbm,
                                            snap.wifi.noise_dbm,
                                            snap.wifi.snr_db
                                        ),
                                        true,
                                        Some(mono.clone()),
                                        pal,
                                    ))
                                    .child(kv_row(
                                        "协商速率 / 模式",
                                        &format!(
                                            "{:.0} Mbps · {}",
                                            snap.wifi.tx_rate_mbps, snap.wifi.phy_mode
                                        ),
                                        true,
                                        Some(mono.clone()),
                                        pal,
                                    ))
                                    .child(kv_row(
                                        "国家码 / 加密",
                                        &format!(
                                            "{} · {}",
                                            if snap.wifi.country_code.is_empty() {
                                                "--"
                                            } else {
                                                &snap.wifi.country_code
                                            },
                                            snap.wifi.security
                                        ),
                                        true,
                                        Some(mono.clone()),
                                        pal,
                                    ))
                            })
                            .when(!snap.wifi.connected, |el| {
                                el.child(
                                    div()
                                        .w_full()
                                        .py(px(8.0))
                                        .text_size(px(12.0))
                                        .text_color(pal.fg_muted)
                                        .child(snap.wifi.note.clone().unwrap_or_else(|| {
                                            "当前未连接 Wi-Fi（或使用有线网络）".into()
                                        })),
                                )
                            })
                            .child(div().w_full().h(px(1.0)).bg(pal.border).my(px(4.0)))
                            .child(kv_row(
                                "默认网关",
                                snap.gateway_ip.as_deref().unwrap_or("未检测到"),
                                true,
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row("路由器识别", &snap.router.brand, false, None, pal))
                            .child(kv_row_last(
                                "网关延迟 (均/峰/抖)",
                                &format!(
                                    "{} / {} / {}",
                                    fmt_ms(snap.gw_stats.avg_ms),
                                    fmt_ms(snap.gw_stats.max_ms),
                                    fmt_ms(snap.gw_stats.jitter_ms)
                                ),
                                Some(mono),
                                pal,
                            )),
                    ),
            )
    }

    fn render_spectrum(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let admin_url = snap.router.admin_url.clone();

        v_flex()
            .w_full()
            .gap(px(14.0))
            .child(
                surface_card(pal)
                    .w_full()
                    .gap(px(12.0))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .truncate()
                                            .child("实时 5GHz 频谱占用（悬停读数 · ⌘+滚轮缩放）"),
                                    )
                                    .child(div().flex_shrink_0().child(dot_badge(
                                        BadgeTone::Success,
                                        format!(
                                            "推荐 Ch{} · {}MHz",
                                            snap.router.recommended_5g_channel,
                                            snap.router.recommended_width_mhz
                                        ),
                                        Some(mono.clone()),
                                        pal,
                                    ))),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        UiButton::new("spec-all", pal)
                                            .ghost()
                                            .xsmall()
                                            .label("全频段")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.spectrum_chart.reset();
                                                cx.notify();
                                            }))
                                            .build(),
                                    )
                                    .child(
                                        UiButton::new("spec-low", pal)
                                            .ghost()
                                            .xsmall()
                                            .label("36–64")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.spectrum_chart.focus_range(0.0, 0.56);
                                                cx.notify();
                                            }))
                                            .build(),
                                    )
                                    .child(
                                        UiButton::new("spec-high", pal)
                                            .ghost()
                                            .xsmall()
                                            .label("149–165")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.spectrum_chart.focus_range(0.58, 1.0);
                                                cx.notify();
                                            }))
                                            .build(),
                                    )
                                    .child(self.render_zoom_controls(
                                        "spec",
                                        self.spectrum_chart.zoom,
                                        pal,
                                        |this| &mut this.spectrum_chart,
                                        cx,
                                    ))
                                    .child(
                                        UiButton::new("btn-scan-wifi", pal)
                                            .primary()
                                            .xsmall()
                                            .loading(snap.scanning_wifi)
                                            .icon(IconName::RefreshCw)
                                            .label(if snap.scanning_wifi {
                                                "扫描中…"
                                            } else {
                                                "扫描频谱"
                                            })
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.engine.send(WorkerCommand::ScanWifiSpectrum);
                                            }))
                                            .build(),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("spectrum-chart-wrap")
                            .w_full()
                            .cursor_crosshair()
                            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                                if this.spectrum_chart.on_mouse_move(ev, 42.0, 14.0) {
                                    cx.notify();
                                }
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                    if this.spectrum_chart.on_mouse_down(ev) {
                                        cx.notify();
                                    }
                                }),
                            )
                            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                if this.spectrum_chart.on_scroll(ev, 42.0, 14.0) {
                                    cx.stop_propagation();
                                    cx.notify();
                                }
                            }))
                            .child(charts::wifi_5g_spectrum_chart(
                                &snap.nearby_aps,
                                snap.wifi.channel,
                                snap.wifi.width_mhz,
                                snap.wifi.rssi_dbm,
                                snap.router.recommended_5g_channel,
                                &self.spectrum_chart,
                                mono.clone(),
                                pal,
                            )),
                    )
                    .child(alert_banner(
                        AlertKind::Success,
                        None,
                        snap.router.channel_reason.clone(),
                        pal,
                    )),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap(px(14.0))
                    .items_stretch()
                    .child(
                        surface_card(pal)
                            .w(px(370.0))
                            .flex_shrink_0()
                            .gap(px(8.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .child(section_heading(
                                        IconName::Settings,
                                        pal.primary,
                                        "路由器 3 步调优向导",
                                    ))
                                    .child(div().flex_shrink_0().child(soft_badge(
                                        BadgeTone::Primary,
                                        snap.router.brand.clone(),
                                        None,
                                        pal,
                                    ))),
                            )
                            .child(kv_row(
                                "网关 MAC (OUI)",
                                snap.router.gateway_mac.as_deref().unwrap_or("未解析"),
                                true,
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row(
                                "管理后台入口",
                                &snap.router.admin_url,
                                true,
                                Some(mono.clone()),
                                pal,
                            ))
                            .when(!snap.router.mesh_nodes.is_empty(), |el| {
                                el.child(kv_row(
                                    "发现 Mesh / 从节点",
                                    &format!("{} 台", snap.router.mesh_nodes.len()),
                                    true,
                                    Some(mono.clone()),
                                    pal,
                                ))
                            })
                            .child(div().w_full().h(px(1.0)).bg(pal.border).my(px(2.0)))
                            .children(snap.router.steps.iter().enumerate().map(|(i, step)| {
                                let (bg, fg, border) = pal.badge_colors(BadgeTone::Primary);
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .items_start()
                                    .gap(px(9.0))
                                    .child(
                                        div()
                                            .w(px(20.0))
                                            .h(px(20.0))
                                            .mt(px(1.0))
                                            .flex_shrink_0()
                                            .rounded_full()
                                            .bg(bg)
                                            .border_1()
                                            .border_color(border)
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .font_family(mono.clone())
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(fg)
                                            .child(format!("{}", i + 1)),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .flex_1()
                                            .text_size(px(12.0))
                                            .text_color(pal.fg_secondary)
                                            .child(step.clone()),
                                    )
                            }))
                            .child(
                                h_flex()
                                    .gap(px(8.0))
                                    .pt(px(6.0))
                                    .child(
                                        UiButton::new("btn-copy-admin", pal)
                                            .outline()
                                            .xsmall()
                                            .icon(IconName::Copy)
                                            .label("复制后台地址")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    admin_url.clone(),
                                                ));
                                                this.show_toast(
                                                    AlertKind::Success,
                                                    format!("已复制 {admin_url}"),
                                                    cx,
                                                );
                                            }))
                                            .build(),
                                    )
                                    .child(
                                        UiButton::new("btn-reaudit", pal)
                                            .ghost()
                                            .xsmall()
                                            .icon(IconName::RefreshCw)
                                            .label("重新识别")
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.engine.send(WorkerCommand::RunSystemAudit);
                                            }))
                                            .build(),
                                    ),
                            ),
                    )
                    .child(
                        surface_card(pal)
                            .min_w_0()
                            .flex_1()
                            .gap(px(8.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(format!(
                                                "周边无线 AP 列表 ({})",
                                                snap.nearby_aps.len()
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child("按信号强度排序"),
                                    ),
                            )
                            .when(snap.nearby_aps.is_empty(), |el| {
                                el.child(
                                    div()
                                        .py(px(32.0))
                                        .text_center()
                                        .text_color(pal.fg_muted)
                                        .child(
                                            "点击上方「扫描频谱」调用 macOS CoreWLAN 扫描附近 AP",
                                        ),
                                )
                            })
                            .children(snap.nearby_aps.iter().take(16).map(|ap| {
                                let rssi_tone = if ap.rssi_dbm >= -60 {
                                    BadgeTone::Success
                                } else if ap.rssi_dbm >= -75 {
                                    BadgeTone::Warning
                                } else {
                                    BadgeTone::Neutral
                                };

                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .px(px(10.0))
                                    .py(px(7.0))
                                    .rounded(px(7.0))
                                    .bg(if ap.is_current {
                                        pal.primary.opacity(if pal.is_dark { 0.12 } else { 0.08 })
                                    } else {
                                        pal.inset_bg
                                    })
                                    .border_1()
                                    .border_color(if ap.is_current {
                                        pal.primary.opacity(0.42)
                                    } else {
                                        pal.border_subtle
                                    })
                                    .hover(|s| s.bg(pal.row_hover_bg))
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .child(
                                        h_flex()
                                            .min_w_0()
                                            .flex_1()
                                            .items_center()
                                            .gap(px(8.0))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .truncate()
                                                    .child(ap.ssid.clone()),
                                            )
                                            .when(ap.is_current, |el| {
                                                el.child(div().flex_shrink_0().child(soft_badge(
                                                    BadgeTone::Primary,
                                                    "当前",
                                                    None,
                                                    pal,
                                                )))
                                            })
                                            .child(div().flex_shrink_0().child(soft_badge(
                                                BadgeTone::Neutral,
                                                ap.band.label(),
                                                Some(mono.clone()),
                                                pal,
                                            )))
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .font_family(mono.clone())
                                                    .text_size(px(11.5))
                                                    .text_color(pal.fg_muted)
                                                    .whitespace_nowrap()
                                                    .child(format!(
                                                        "Ch {} · {}MHz",
                                                        ap.channel, ap.width_mhz
                                                    )),
                                            ),
                                    )
                                    .child(div().flex_shrink_0().child(soft_badge(
                                        rssi_tone,
                                        format!("{} dBm", ap.rssi_dbm),
                                        Some(mono.clone()),
                                        pal,
                                    )))
                            })),
                    ),
            )
    }

    fn render_watch24(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let cutoff = Local::now() - Duration::hours(self.history_window.hours());
        let filtered: Vec<_> = snap
            .history
            .iter()
            .filter(|p| p.timestamp >= cutoff)
            .cloned()
            .collect();

        let hist_tabs = segmented_tabs(
            "hist-window",
            ["1h", "6h", "24h"],
            self.history_window.index(),
            true,
            pal,
            {
                let view = cx.entity().downgrade();
                move |ix, _, cx| {
                    let _ = view.update(cx, |this, cx| {
                        this.history_window = HistoryWindow::from_index(ix);
                        this.history_chart.reset();
                        cx.notify();
                    });
                }
            },
        );

        let direct_switch = toggle_switch(
            "switch-direct",
            self.new_domain_direct,
            "强制直连（跳过系统代理）",
            pal,
            {
                let view = cx.entity().downgrade();
                move |checked, _, cx| {
                    let _ = view.update(cx, |this, cx| {
                        this.new_domain_direct = checked;
                        cx.notify();
                    });
                }
            },
        );

        v_flex()
            .w_full()
            .gap(px(14.0))
            .child(
                surface_card(pal)
                    .w_full()
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("24h 网关与公网延迟趋势（悬停读数 · ⌘+滚轮缩放）"),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(hist_tabs)
                                    .child(self.render_zoom_controls(
                                        "hist",
                                        self.history_chart.zoom,
                                        pal,
                                        |this| &mut this.history_chart,
                                        cx,
                                    ))
                                    .child(
                                        UiButton::new("btn-probe-doms", pal)
                                            .primary()
                                            .xsmall()
                                            .icon(IconName::RefreshCw)
                                            .label("立即探测")
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.engine.send(WorkerCommand::ProbeAllDomains);
                                            }))
                                            .build(),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("history-chart-wrap")
                            .w_full()
                            .cursor_crosshair()
                            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                                if this.history_chart.on_mouse_move(ev, 44.0, 12.0) {
                                    cx.notify();
                                }
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                    if this.history_chart.on_mouse_down(ev) {
                                        cx.notify();
                                    }
                                }),
                            )
                            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                if this.history_chart.on_scroll(ev, 44.0, 12.0) {
                                    cx.stop_propagation();
                                    cx.notify();
                                }
                            }))
                            .child(charts::history_trend_chart(
                                &filtered,
                                &self.history_chart,
                                mono.clone(),
                                pal,
                            )),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .text_size(px(11.5))
                            .child(
                                h_flex()
                                    .gap(px(16.0))
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .text_color(pal.fg_secondary)
                                            .child(
                                                div()
                                                    .w(px(8.0))
                                                    .h(px(8.0))
                                                    .rounded_full()
                                                    .bg(pal.trend_gw),
                                            )
                                            .child("网关均值延迟"),
                                    )
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .text_color(pal.fg_secondary)
                                            .child(
                                                div()
                                                    .w(px(8.0))
                                                    .h(px(8.0))
                                                    .rounded_full()
                                                    .bg(pal.trend_wan),
                                            )
                                            .child("国内公网 (223.5.5.5)"),
                                    ),
                            )
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_color(pal.fg_muted)
                                    .child(format!("采样点：{}", filtered.len())),
                            ),
                    ),
            )
            // Symmetric 2-column responsive CSS grid for domain cards
            .child(div().w_full().grid().grid_cols(2).gap(px(12.0)).children(
                snap.domains.iter().map(|dom| {
                    let dom_id = dom.target.id.clone();
                    let (status_dot, lat_tone, lat_label) = match (dom.last_ok, dom.last_latency_ms)
                    {
                        (Some(true), Some(ms)) => {
                            if ms < 400.0 {
                                (pal.success, BadgeTone::Success, format!("{ms:.0} ms"))
                            } else if ms < 1200.0 {
                                (pal.warning, BadgeTone::Warning, format!("{ms:.0} ms"))
                            } else {
                                (pal.danger, BadgeTone::Danger, format!("{ms:.0} ms"))
                            }
                        }
                        (Some(false), _) => (pal.danger, BadgeTone::Danger, "不可达".into()),
                        _ => (pal.fg_muted, BadgeTone::Neutral, "探测中".into()),
                    };

                    surface_card(pal)
                        .min_w_0()
                        .w_full()
                        .p(px(14.0))
                        .gap(px(8.0))
                        .child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .items_center()
                                .justify_between()
                                .gap(px(8.0))
                                .child(
                                    h_flex()
                                        .min_w_0()
                                        .flex_1()
                                        .items_center()
                                        .gap(px(7.0))
                                        .child(
                                            div()
                                                .w(px(7.0))
                                                .h(px(7.0))
                                                .rounded_full()
                                                .flex_shrink_0()
                                                .bg(status_dot),
                                        )
                                        .child(
                                            div()
                                                .min_w_0()
                                                .flex_1()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .truncate()
                                                .child(dom.target.name.clone()),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .items_center()
                                        .gap(px(6.0))
                                        .when_some(dom.last_cdn_pop.clone(), |el, pop| {
                                            el.child(soft_badge(
                                                BadgeTone::Purple,
                                                pop,
                                                Some(mono.clone()),
                                                pal,
                                            ))
                                        })
                                        .child(soft_badge(
                                            lat_tone,
                                            lat_label,
                                            Some(mono.clone()),
                                            pal,
                                        )),
                                ),
                        )
                        .child(charts::domain_uptime_strip(&dom.samples, pal))
                        .child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .items_center()
                                .justify_between()
                                .gap(px(8.0))
                                .text_size(px(11.5))
                                .text_color(pal.fg_muted)
                                .child(div().min_w_0().truncate().font_family(mono.clone()).child(
                                    format!(
                                        "可用 {:.1}% · 均 {} · 峰 {}",
                                        dom.uptime_pct,
                                        fmt_ms(dom.avg_ms),
                                        fmt_ms(dom.peak_ms)
                                    ),
                                ))
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(soft_badge(
                                            BadgeTone::Neutral,
                                            dom.target.mode.label(),
                                            None,
                                            pal,
                                        ))
                                        .when(!dom.target.builtin, |el| {
                                            let del_id = dom_id.clone();
                                            el.child(
                                                UiButton::new(
                                                    SharedString::from(format!("del-{del_id}")),
                                                    pal,
                                                )
                                                .ghost()
                                                .xsmall()
                                                .icon(IconName::Delete)
                                                .tooltip("删除该自定义域名")
                                                .on_click(cx.listener(move |this, _, _, _| {
                                                    this.engine.send(WorkerCommand::RemoveDomain(
                                                        del_id.clone(),
                                                    ));
                                                }))
                                                .build(),
                                            )
                                        }),
                                ),
                        )
                        .when_some(dom.last_error.clone(), |el, err| {
                            el.child(
                                div()
                                    .w_full()
                                    .truncate()
                                    .text_size(px(11.5))
                                    .text_color(pal.danger)
                                    .child(err),
                            )
                        })
                }),
            ))
            .child(
                h_flex()
                    .w_full()
                    .gap(px(14.0))
                    .items_stretch()
                    .child(
                        surface_card(pal)
                            .w(px(344.0))
                            .flex_shrink_0()
                            .gap(px(10.0))
                            .child(section_heading(
                                IconName::Plus,
                                pal.primary,
                                "添加自定义 24h 监控域名",
                            ))
                            .child(text_input_box(
                                "input-dom-name",
                                &self.domain_name_input,
                                window,
                                cx,
                                pal,
                            ))
                            .child(text_input_box(
                                "input-dom-url",
                                &self.domain_url_input,
                                window,
                                cx,
                                pal,
                            ))
                            .child(direct_switch)
                            .child(
                                UiButton::new("btn-add-dom", pal)
                                    .primary()
                                    .small()
                                    .icon(IconName::Plus)
                                    .label("添加并立即探测")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.submit_custom_domain(window, cx);
                                    }))
                                    .build(),
                            ),
                    )
                    .child(
                        surface_card(pal)
                            .min_w_0()
                            .flex_1()
                            .gap(px(8.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .whitespace_nowrap()
                                            .child(format!(
                                                "24h 异常事件日志 ({})",
                                                snap.events.len()
                                            )),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child("自动抓拍 ≥25ms 毛刺、丢包与不可达"),
                                    ),
                            )
                            .when(snap.events.is_empty(), |el| {
                                el.child(
                                    div()
                                        .py(px(32.0))
                                        .text_center()
                                        .text_color(pal.fg_muted)
                                        .child("过去 24 小时暂无异常事件，网络保持稳定"),
                                )
                            })
                            .children(snap.events.iter().take(12).map(|ev| {
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .px(px(10.0))
                                    .py(px(6.5))
                                    .rounded(px(7.0))
                                    .bg(pal.inset_bg)
                                    .border_1()
                                    .border_color(pal.border_subtle)
                                    .hover(|s| s.bg(pal.row_hover_bg))
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family(mono.clone())
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child(ev.timestamp.format("%H:%M:%S").to_string()),
                                    )
                                    .child(div().flex_shrink_0().child(severity_badge_custom(
                                        ev.severity,
                                        ev.category.clone(),
                                        pal,
                                    )))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .flex_1()
                                            .truncate()
                                            .text_size(px(12.0))
                                            .text_color(pal.fg_secondary)
                                            .child(ev.message.clone()),
                                    )
                            })),
                    ),
            )
    }

    fn render_ai_diag(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let report = match self.ai_tab {
            AiTab::Claude => &snap.claude_diag,
            AiTab::Gemini => &snap.gemini_diag,
        };
        let label = match self.ai_tab {
            AiTab::Claude => "Claude Code",
            AiTab::Gemini => "Gemini / Antigravity",
        };
        let icon = match self.ai_tab {
            AiTab::Claude => IconName::Bot,
            AiTab::Gemini => IconName::Globe,
        };

        let ai_tabs = segmented_tabs(
            "ai-sub-tabs",
            [
                "Claude Code 10 域名与防风控",
                "Gemini / Antigravity 12 域名与防送中",
            ],
            match self.ai_tab {
                AiTab::Claude => 0,
                AiTab::Gemini => 1,
            },
            false,
            pal,
            {
                let view = cx.entity().downgrade();
                move |ix, _, cx| {
                    let _ = view.update(cx, |this, cx| {
                        this.ai_tab = if ix == 0 {
                            AiTab::Claude
                        } else {
                            AiTab::Gemini
                        };
                        cx.notify();
                    });
                }
            },
        );

        v_flex()
            .w_full()
            .gap(px(14.0))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(ai_tabs)
                    .child(
                        UiButton::new("btn-run-ai", pal)
                            .primary()
                            .small()
                            .loading(report.running)
                            .icon(icon)
                            .label(if report.running {
                                "并发探测中…"
                            } else if self.ai_tab == AiTab::Claude {
                                "一键执行 Claude 诊断"
                            } else {
                                "一键执行 Gemini 诊断"
                            })
                            .on_click(cx.listener(|this, _, _, _| match this.ai_tab {
                                AiTab::Claude => this.engine.send(WorkerCommand::RunClaudeDiag),
                                AiTab::Gemini => this.engine.send(WorkerCommand::RunGeminiDiag),
                            }))
                            .build(),
                    ),
            )
            .child(self.render_ai_report(report, label, icon, mono, pal, cx))
    }

    fn render_ai_report(
        &self,
        report: &AiDiagReport,
        label: &str,
        icon: IconName,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        if report.probes.is_empty() && !report.running {
            return surface_card(pal)
                .w_full()
                .py(px(48.0))
                .items_center()
                .justify_center()
                .gap(px(10.0))
                .child(
                    div()
                        .w(px(44.0))
                        .h(px(44.0))
                        .rounded_full()
                        .bg(pal.primary.opacity(if pal.is_dark { 0.14 } else { 0.10 }))
                        .border_1()
                        .border_color(pal.primary.opacity(0.32))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon_svg(icon, 20.0, pal.primary)),
                )
                .child(
                    div()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("尚未执行 {label} 专项诊断")),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.fg_muted)
                        .child("点击右上方按钮并发探测核心 API、出口 IP 纯净度、CDN 机房、TUN 接管与 IPv6 泄露风险"),
                )
                .into_any_element();
        }

        let risk_tone = if report.risk_level.contains("高风险") {
            BadgeTone::Danger
        } else if report.risk_level.contains("中风险") {
            BadgeTone::Warning
        } else {
            BadgeTone::Success
        };
        let fix_cmd = report.fix_command.clone();
        let region = format!(
            "{} {}",
            report.egress_country.as_deref().unwrap_or("--"),
            report.egress_city.as_deref().unwrap_or("")
        )
        .trim()
        .to_string();
        let has_antigravity_loc =
            report.google_geo_country.is_some() || report.location_verdict.is_some();
        let google_loc_display = match (
            report.google_geo_country.as_deref(),
            report.google_geo_source.as_deref(),
        ) {
            (Some(gl), Some(src)) => {
                format!("{} ({src})", crate::collectors::probe::country_label_zh(gl))
            }
            (Some(gl), None) => crate::collectors::probe::country_label_zh(gl),
            (None, Some(src)) => format!("未识别 ({src})"),
            (None, None) => "未获取到".to_string(),
        };
        let api_gate_display = match report.location_supported {
            Some(true) => "通过地区校验 (API 支持)".to_string(),
            Some(false) => "FAILED_PRECONDITION (400 · 不支持)".to_string(),
            None => "未完成直测".to_string(),
        };
        let geo_match_display = match (
            report.egress_country.as_deref(),
            report.google_geo_country.as_deref(),
        ) {
            (Some(ext), Some(gl)) if ext.eq_ignore_ascii_case(gl) => {
                format!("一致 ({})", gl.to_ascii_uppercase())
            }
            (Some(ext), Some(gl)) => {
                format!(
                    "不一致：外部 {} ≠ Google {}",
                    ext.to_ascii_uppercase(),
                    gl.to_ascii_uppercase()
                )
            }
            _ => "--".to_string(),
        };

        v_flex()
            .w_full()
            .gap(px(14.0))
            .child(
                surface_card(pal)
                    .w_full()
                    .gap(px(12.0))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(format!("{label} 出口体检摘要")),
                                    )
                                    .child(dot_badge(
                                        risk_tone,
                                        report.risk_level.clone(),
                                        None,
                                        pal,
                                    ))
                                    .child(if report.tun_active {
                                        soft_badge(BadgeTone::Success, "TUN 已接管", None, pal)
                                    } else {
                                        soft_badge(BadgeTone::Warning, "未检测到 TUN", None, pal)
                                    })
                                    .child(if report.ipv6_leak {
                                        soft_badge(BadgeTone::Warning, "存在公网 IPv6", None, pal)
                                    } else {
                                        soft_badge(BadgeTone::Success, "无 IPv6 泄露", None, pal)
                                    }),
                            )
                            .when_some(report.last_run, |el, ts| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(mono.clone())
                                        .text_size(px(11.5))
                                        .text_color(pal.fg_muted)
                                        .child(format!("上次检测 {}", ts.format("%H:%M:%S"))),
                                )
                            }),
                    )
                    .child(
                        div()
                            .w_full()
                            .grid()
                            .grid_cols(3)
                            .gap(px(10.0))
                            .child(meta_tile(
                                "出口 IP",
                                report.egress_ip.as_deref().unwrap_or("未获取到"),
                                mono.clone(),
                                pal,
                            ))
                            .child(meta_tile("出口地区", &region, mono.clone(), pal))
                            .child(meta_tile(
                                "ASN / 运营商",
                                report.egress_org.as_deref().unwrap_or("--"),
                                mono.clone(),
                                pal,
                            )),
                    )
                    .when(has_antigravity_loc, |el| {
                        let verdict_kind = match report.location_supported {
                            Some(false) => AlertKind::Error,
                            Some(true) => {
                                if !report.tun_active || report.ipv6_leak {
                                    AlertKind::Warning
                                } else {
                                    AlertKind::Success
                                }
                            }
                            None => AlertKind::Info,
                        };
                        let title = report.location_error_code.clone().unwrap_or_else(|| {
                            "Antigravity / Google 视角 Location 与地区资格实测".to_string()
                        });
                        let body = report.location_verdict.clone().unwrap_or_default();
                        el.child(
                            div()
                                .w_full()
                                .grid()
                                .grid_cols(3)
                                .gap(px(10.0))
                                .child(meta_tile(
                                    "Antigravity / Google 判定位置",
                                    &google_loc_display,
                                    mono.clone(),
                                    pal,
                                ))
                                .child(meta_tile(
                                    "API 地区资格实测",
                                    &api_gate_display,
                                    mono.clone(),
                                    pal,
                                ))
                                .child(meta_tile(
                                    "内外 GeoIP 一致性",
                                    &geo_match_display,
                                    mono.clone(),
                                    pal,
                                )),
                        )
                        .child(alert_banner(
                            verdict_kind,
                            Some(title),
                            body,
                            pal,
                        ))
                    })
                    .children(report.findings.iter().map(|f| {
                        let msg = format!("{} —— {}", f.detail, f.action);
                        let kind = match f.severity {
                            Severity::Good => AlertKind::Success,
                            Severity::Warning => AlertKind::Warning,
                            Severity::Critical => AlertKind::Error,
                            Severity::Info => AlertKind::Info,
                        };
                        alert_banner(kind, Some(f.title.clone()), msg, pal)
                    })),
            )
            .child(
                surface_card(pal)
                    .w_full()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!("核心域名矩阵探测 ({} 端点)", report.probes.len())),
                    )
                    .children(report.probes.iter().map(|p| {
                        let (st_tone, st_lbl) = if p.note.contains("FAILED_PRECONDITION") {
                            (BadgeTone::Danger, "地区不支持 400")
                        } else if p.note.contains("/sorry") {
                            (BadgeTone::Danger, "Google /sorry")
                        } else if p.cf_blocked {
                            (BadgeTone::Danger, "CF 403 盾")
                        } else if p.ok {
                            (BadgeTone::Success, "连通")
                        } else {
                            (BadgeTone::Danger, "失败")
                        };
                        let lat_color = match p.latency_ms {
                            Some(ms) if ms < 400.0 => pal.success,
                            Some(ms) if ms < 1200.0 => pal.warning,
                            Some(_) => pal.danger,
                            None => pal.fg_muted,
                        };
                        h_flex()
                            .w_full()
                            .min_w_0()
                            .px(px(10.0))
                            .py(px(7.0))
                            .rounded(px(7.0))
                            .bg(pal.inset_bg)
                            .border_1()
                            .border_color(pal.border_subtle)
                            .hover(|s| s.bg(pal.row_hover_bg))
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .flex_1()
                                    .items_center()
                                    .gap(px(8.0))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .child(soft_badge(st_tone, st_lbl, None, pal)),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .flex_1()
                                            .font_family(mono.clone())
                                            .font_weight(FontWeight::MEDIUM)
                                            .truncate()
                                            .child(p.host.clone()),
                                    )
                                    .child(
                                        div()
                                            .w(px(120.0))
                                            .flex_shrink_0()
                                            .truncate()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child(p.role.clone()),
                                    )
                                    .when_some(p.cdn_pop.clone(), |el, pop| {
                                        el.child(div().flex_shrink_0().child(soft_badge(
                                            BadgeTone::Purple,
                                            pop,
                                            Some(mono.clone()),
                                            pal,
                                        )))
                                    }),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .items_center()
                                    .gap(px(10.0))
                                    .text_size(px(11.5))
                                    .child(
                                        div()
                                            .max_w(px(160.0))
                                            .truncate()
                                            .text_color(pal.fg_muted)
                                            .child(p.note.clone()),
                                    )
                                    .child(
                                        div()
                                            .w(px(62.0))
                                            .text_right()
                                            .font_family(mono.clone())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(lat_color)
                                            .child(fmt_ms(p.latency_ms)),
                                    ),
                            )
                    })),
            )
            .when(!fix_cmd.is_empty(), |el| {
                let copy_str = fix_cmd.clone();
                el.child(
                    surface_card(pal)
                        .w_full()
                        .gap(px(8.0))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .child(section_heading(
                                    IconName::SquareTerminal,
                                    pal.primary,
                                    "推荐终端环境变量 / 加固建议",
                                ))
                                .child(
                                    UiButton::new("btn-copy-ai-fix", pal)
                                        .outline()
                                        .xsmall()
                                        .icon(IconName::Copy)
                                        .label("一键复制命令")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_str.clone(),
                                            ));
                                            this.show_toast(
                                                AlertKind::Success,
                                                "已复制优化环境变量命令到剪贴板",
                                                cx,
                                            );
                                        }))
                                        .build(),
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .p(px(12.0))
                                .rounded(px(8.0))
                                .bg(pal.well_bg)
                                .border_1()
                                .border_color(pal.border)
                                .font_family(mono)
                                .text_size(px(11.5))
                                .text_color(pal.fg_secondary)
                                .child(fix_cmd),
                        ),
                )
            })
            .into_any_element()
    }

    fn render_system(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let max_dns = snap
            .dns_benchmarks
            .iter()
            .filter_map(|d| d.rtt_ms)
            .fold(40.0f64, f64::max);

        v_flex()
            .w_full()
            .gap(px(14.0))
            .child(
                h_flex()
                    .w_full()
                    .gap(px(14.0))
                    .items_stretch()
                    .child(
                        surface_card(pal)
                            .min_w_0()
                            .flex_1()
                            .gap(px(10.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(section_heading(
                                        IconName::Globe,
                                        pal.primary,
                                        "UDP DNS 响应测速对比",
                                    ))
                                    .child(
                                        UiButton::new("btn-dns-bench", pal)
                                            .primary()
                                            .xsmall()
                                            .loading(snap.dns_running)
                                            .icon(IconName::RefreshCw)
                                            .label(if snap.dns_running {
                                                "测速中…"
                                            } else {
                                                "重新测速"
                                            })
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.engine.send(WorkerCommand::RunDnsBenchmark);
                                            }))
                                            .build(),
                                    ),
                            )
                            .children(snap.dns_benchmarks.iter().enumerate().map(|(idx, dns)| {
                                let server = dns.server.clone();
                                let rtt_col = match dns.rtt_ms {
                                    Some(ms) if ms < 25.0 => pal.success,
                                    Some(ms) if ms < 60.0 => pal.warning,
                                    Some(_) => pal.danger,
                                    None => pal.fg_muted,
                                };
                                v_flex()
                                    .w_full()
                                    .gap(px(5.0))
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(6.0))
                                            .child(
                                                h_flex()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .overflow_hidden()
                                                    .child(
                                                        div()
                                                            .w(px(96.0))
                                                            .flex_shrink_0()
                                                            .truncate()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .child(dns.name.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .truncate()
                                                            .font_family(mono.clone())
                                                            .text_size(px(11.5))
                                                            .text_color(pal.fg_muted)
                                                            .child(dns.server.clone()),
                                                    )
                                                    .when(dns.is_system, |el| {
                                                        el.child(
                                                            div().flex_shrink_0().child(soft_badge(
                                                                BadgeTone::Primary,
                                                                "当前",
                                                                None,
                                                                pal,
                                                            )),
                                                        )
                                                    })
                                                    .when(idx == 0 && dns.ok, |el| {
                                                        el.child(
                                                            div().flex_shrink_0().child(soft_badge(
                                                                BadgeTone::Success,
                                                                "最快",
                                                                None,
                                                                pal,
                                                            )),
                                                        )
                                                    }),
                                            )
                                            .child(
                                                h_flex()
                                                    .flex_shrink_0()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .font_family(mono.clone())
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_size(px(11.5))
                                                            .text_color(rtt_col)
                                                            .whitespace_nowrap()
                                                            .child(fmt_ms(dns.rtt_ms)),
                                                    )
                                                    .when(dns.ok, |el| {
                                                        el.child(
                                                            UiButton::new(
                                                                SharedString::from(format!(
                                                                    "copy-dns-{idx}"
                                                                )),
                                                                pal,
                                                            )
                                                            .ghost()
                                                            .xsmall()
                                                            .icon(IconName::Copy)
                                                            .tooltip("复制 DNS 切换命令")
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    let cmd = format!(
                                                                        "sudo networksetup -setdnsservers Wi-Fi {} 223.5.5.5",
                                                                        server
                                                                    );
                                                                    cx.write_to_clipboard(
                                                                        ClipboardItem::new_string(
                                                                            cmd.clone(),
                                                                        ),
                                                                    );
                                                                    this.show_toast(
                                                                        AlertKind::Success,
                                                                        format!("已复制：{cmd}"),
                                                                        cx,
                                                                    );
                                                                },
                                                            ))
                                                            .build(),
                                                        )
                                                    }),
                                            ),
                                    )
                                    .child(charts::dns_latency_bar(dns.rtt_ms, max_dns, pal))
                            })),
                    )
                    .child(
                        surface_card(pal)
                            .w(px(370.0))
                            .flex_shrink_0()
                            .gap(px(4.0))
                            .child(
                                h_flex()
                                    .w_full()
                                    .pb(px(6.0))
                                    .items_center()
                                    .justify_between()
                                    .child(section_heading(
                                        IconName::Settings2,
                                        pal.cyan,
                                        "macOS 代理 / DNS / 首选 Wi-Fi",
                                    ))
                                    .child(
                                        UiButton::new("btn-sys-audit", pal)
                                            .ghost()
                                            .xsmall()
                                            .icon(IconName::RefreshCw)
                                            .label("复查")
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.engine.send(WorkerCommand::RunSystemAudit);
                                            }))
                                            .build(),
                                    ),
                            )
                            .child(kv_row_colored(
                                "HTTP 代理",
                                snap.proxy.http_proxy.as_deref().unwrap_or("未开启"),
                                if snap.proxy.http_proxy.is_some() {
                                    pal.primary
                                } else {
                                    pal.fg_muted
                                },
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row_colored(
                                "HTTPS 代理",
                                snap.proxy.https_proxy.as_deref().unwrap_or("未开启"),
                                if snap.proxy.https_proxy.is_some() {
                                    pal.primary
                                } else {
                                    pal.fg_muted
                                },
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row_colored(
                                "SOCKS 代理",
                                snap.proxy.socks_proxy.as_deref().unwrap_or("未开启"),
                                if snap.proxy.socks_proxy.is_some() {
                                    pal.primary
                                } else {
                                    pal.fg_muted
                                },
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row_colored(
                                "TUN 虚拟网卡",
                                &if snap.proxy.tun_interfaces.is_empty() {
                                    "未检测到".to_string()
                                } else {
                                    snap.proxy.tun_interfaces.join(", ")
                                },
                                if snap.proxy.tun_interfaces.is_empty() {
                                    pal.fg_muted
                                } else {
                                    pal.success
                                },
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row(
                                "当前系统 DNS",
                                &if snap.proxy.system_dns.is_empty() {
                                    "自动 (DHCP)".to_string()
                                } else {
                                    snap.proxy.system_dns.join(", ")
                                },
                                true,
                                Some(mono.clone()),
                                pal,
                            ))
                            .child(kv_row_colored(
                                "公网 IPv6",
                                &if snap.proxy.ipv6_addresses.is_empty() {
                                    "无（安全）".to_string()
                                } else {
                                    format!("{} 个全局地址", snap.proxy.ipv6_addresses.len())
                                },
                                if snap.proxy.ipv6_addresses.is_empty() {
                                    pal.success
                                } else {
                                    pal.warning
                                },
                                None,
                                pal,
                            ))
                            .when(!snap.proxy.preferred_wifi_order.is_empty(), |el| {
                                el.child(div().w_full().h(px(1.0)).bg(pal.border).my(px(4.0)))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(pal.fg_muted)
                                            .child("首选 Wi-Fi 顺序"),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .truncate()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_secondary)
                                            .child(snap.proxy.preferred_wifi_order.join(" → ")),
                                    )
                            }),
                    ),
            )
            .child(
                surface_card(pal)
                    .w_full()
                    .gap(px(8.0))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(section_heading(
                                IconName::HardDrive,
                                pal.cyan,
                                &format!("本机活跃网络接口 ({})", snap.interfaces.len()),
                            ))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.fg_muted)
                                    .child("每秒实时刷新收发速率与累计流量"),
                            ),
                    )
                    .children(snap.interfaces.iter().map(|iface| {
                        let ip_str = if iface.ips.is_empty() {
                            "无 IP".to_string()
                        } else {
                            iface.ips.join(" · ")
                        };
                        h_flex()
                            .w_full()
                            .min_w_0()
                            .px(px(12.0))
                            .py(px(8.5))
                            .rounded(px(7.0))
                            .bg(pal.inset_bg)
                            .border_1()
                            .border_color(pal.border_subtle)
                            .hover(|s| s.bg(pal.row_hover_bg))
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                v_flex()
                                    .w(px(136.0))
                                    .flex_shrink_0()
                                    .gap(px(2.0))
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .font_family(mono.clone())
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .child(iface.name.clone()),
                                            )
                                            .when(iface.is_tun, |el| {
                                                el.child(soft_badge(
                                                    BadgeTone::Info,
                                                    "TUN",
                                                    Some(mono.clone()),
                                                    pal,
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(px(11.0))
                                            .text_color(pal.fg_muted)
                                            .child(iface.mac.clone()),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .flex_1()
                                    .gap(px(2.0))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .w_full()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(px(12.0))
                                            .child(ip_str),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(px(11.0))
                                            .text_color(pal.fg_muted)
                                            .child(format!(
                                                "累计 ↓ {} · ↑ {} · 错包 RX {} / TX {}",
                                                format_bytes_total(iface.total_rx_bytes),
                                                format_bytes_total(iface.total_tx_bytes),
                                                iface.rx_errors,
                                                iface.tx_errors
                                            )),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .w(px(120.0))
                                    .flex_shrink_0()
                                    .items_end()
                                    .gap(px(2.0))
                                    .font_family(mono.clone())
                                    .text_size(px(11.5))
                                    .child(
                                        div()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.success)
                                            .whitespace_nowrap()
                                            .child(format!(
                                                "↓ {}",
                                                format_bytes_per_sec(iface.rx_bytes_per_sec)
                                            )),
                                    )
                                    .child(
                                        div()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.cyan)
                                            .whitespace_nowrap()
                                            .child(format!(
                                                "↑ {}",
                                                format_bytes_per_sec(iface.tx_bytes_per_sec)
                                            )),
                                    ),
                            )
                    })),
            )
    }

    fn render_zoom_controls(
        &self,
        prefix: &'static str,
        zoom: f32,
        pal: UiPalette,
        picker: fn(&mut Self) -> &mut ChartInteraction,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        h_flex()
            .flex_shrink_0()
            .items_center()
            .gap(px(2.0))
            .child(
                UiButton::new(SharedString::from(format!("{prefix}-zout")), pal)
                    .ghost()
                    .xsmall()
                    .icon(IconName::Minus)
                    .tooltip("缩小图表")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        picker(this).zoom_by(1.0 / 1.35, 0.5);
                        cx.notify();
                    }))
                    .build(),
            )
            .child(
                UiButton::new(SharedString::from(format!("{prefix}-zreset")), pal)
                    .ghost()
                    .xsmall()
                    .label(format!("{zoom:.1}×"))
                    .tooltip("点击重置缩放为 1.0×")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        picker(this).reset();
                        cx.notify();
                    }))
                    .build(),
            )
            .child(
                UiButton::new(SharedString::from(format!("{prefix}-zin")), pal)
                    .ghost()
                    .xsmall()
                    .icon(IconName::Plus)
                    .tooltip("放大图表（或 ⌘+滚轮）")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        picker(this).zoom_by(1.35, 0.5);
                        cx.notify();
                    }))
                    .build(),
            )
    }

    /// End-to-end AI service & custom domain routing topology ("路由线路").
    fn render_route_topology(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let rt = &snap.route_topology;
        let targets = &snap.route_targets;

        // Dynamic target filter pills ("全部对比" + every built-in & custom domain)
        let mut filter_bar = h_flex().items_center().gap(px(5.0)).flex_wrap().child({
            let all_btn = UiButton::new("route-filter-all", pal)
                .xsmall()
                .label("全部对比")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.route_focus = None;
                    this.route_hop_view_proxy = false;
                    cx.notify();
                }));
            if self.route_focus.is_none() {
                all_btn.primary_outline().build()
            } else {
                all_btn.ghost().build()
            }
        });
        for (idx, t) in targets.iter().enumerate() {
            let tid = t.id.clone();
            let is_active = self.route_focus.as_deref() == Some(t.id.as_str());
            let short = t
                .name
                .split_whitespace()
                .next()
                .unwrap_or(&t.name)
                .to_string();
            let btn = UiButton::new(SharedString::from(format!("route-filter-{idx}")), pal)
                .xsmall()
                .label(short)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.route_focus = if this.route_focus.as_deref() == Some(tid.as_str()) {
                        None
                    } else {
                        Some(tid.clone())
                    };
                    this.route_hop_view_proxy = false;
                    cx.notify();
                }));
            filter_bar = filter_bar.child(if is_active {
                btn.primary_outline().build()
            } else {
                btn.ghost().build()
            });
        }

        let trace_btn = UiButton::new("btn-route-trace", pal)
            .primary()
            .xsmall()
            .icon(IconName::RefreshCw)
            .loading(rt.running)
            .label(if rt.running {
                "正在探测全链路…"
            } else {
                "立即探测全链路"
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.engine.send(WorkerCommand::RunRouteTrace);
                this.show_toast(
                    AlertKind::Info,
                    "正在并发执行本地位置识别、逐跳路径追踪与全目标路由探测…",
                    cx,
                );
            }))
            .build();

        // Custom domain input bar + one-click presets
        let add_btn = UiButton::new("btn-route-add", pal)
            .primary()
            .small()
            .icon(IconName::Plus)
            .label("添加并探测")
            .on_click(cx.listener(|this, _, window, cx| {
                this.submit_custom_route_target(window, cx);
            }))
            .build();

        let preset_btn =
            |id: &'static str, name: &'static str, host: &'static str, cx: &mut Context<Self>| {
                UiButton::new(id, pal)
                    .outline()
                    .xsmall()
                    .label(format!("+ {name}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.engine.send(WorkerCommand::AddRouteTarget {
                            name: name.to_string(),
                            host_or_url: host.to_string(),
                        });
                        this.show_toast(
                            AlertKind::Info,
                            format!("已添加 {name} ({host})，正在探测完整路由…"),
                            cx,
                        );
                    }))
                    .build()
            };

        let custom_domain_bar = surface_card(pal).py(px(10.0)).gap(px(8.0)).child(
            h_flex()
                .w_full()
                .items_center()
                .gap(px(8.0))
                .flex_wrap()
                .child(div().flex_1().min_w(px(240.0)).child(text_input_box(
                    "input-route-host",
                    &self.route_host_input,
                    window,
                    cx,
                    pal,
                )))
                .child(add_btn)
                .child(preset_btn(
                    "preset-route-github",
                    "GitHub",
                    "github.com",
                    cx,
                ))
                .child(preset_btn(
                    "preset-route-cursor",
                    "Cursor",
                    "cursor.com",
                    cx,
                ))
                .child(preset_btn(
                    "preset-route-cf",
                    "Cloudflare",
                    "www.cloudflare.com",
                    cx,
                )),
        );

        let wifi_label = if snap.wifi.connected {
            format!(
                "{} · Ch{} · {}dBm",
                if snap.wifi.ssid.is_empty() {
                    "Wi-Fi"
                } else {
                    &snap.wifi.ssid
                },
                snap.wifi.channel,
                snap.wifi.rssi_dbm
            )
        } else if snap.gateway_ip.is_some() {
            "有线以太网接入".to_string()
        } else {
            "未连接网络".to_string()
        };

        let ok_count = rt.services.iter().filter(|s| s.ok).count();
        let total_svcs = rt.services.len().max(targets.len());
        let fastest = rt
            .services
            .iter()
            .filter_map(|s| {
                s.total_ms
                    .map(|ms| (s.name.split_whitespace().next().unwrap_or(&s.name), ms))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1));

        let local_title = match (&rt.local_geo.city, &rt.local_geo.country) {
            (Some(c), Some(cc)) => format!("{c} ({cc})"),
            (Some(c), None) => c.clone(),
            _ => snap
                .gw_stats
                .avg_ms
                .map(|ms| format!("LAN {ms:.1} ms"))
                .unwrap_or_else(|| "等待识别位置".to_string()),
        };
        let local_sub = match (&rt.local_geo.ip, &rt.local_geo.isp) {
            (Some(ip), Some(isp)) => format!("{ip} · {isp}"),
            (Some(ip), None) => format!("{ip} · {wifi_label}"),
            _ => format!(
                "{} · 网关 {}",
                wifi_label,
                snap.gateway_ip.as_deref().unwrap_or("--")
            ),
        };

        let egress_loc = match (&rt.egress_geo.city, &rt.egress_geo.country) {
            (Some(c), Some(cc)) => format!("{c} ({cc})"),
            (None, Some(cc)) => cc.clone(),
            _ => "等待探测".to_string(),
        };
        let egress_sub = rt
            .egress_geo
            .ip
            .clone()
            .map(|ip| {
                if let Some(ref isp) = rt.egress_geo.isp {
                    format!("{ip} · {isp}")
                } else {
                    ip
                }
            })
            .unwrap_or_else(|| "点击「立即探测全链路」获取出口 IP 与 ASN".to_string());

        let kpi_card = |label: &str, value: String, sub: String, tone: BadgeTone| {
            let (_, fg, _) = pal.badge_colors(tone);
            surface_card(pal)
                .flex_1()
                .min_w(px(170.0))
                .gap(px(4.0))
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(pal.fg_muted)
                        .child(label.to_string()),
                )
                .child(
                    div()
                        .text_size(px(15.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(fg)
                        .truncate()
                        .child(value),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(pal.fg_secondary)
                        .truncate()
                        .child(sub),
                )
        };

        let transit_title = if !rt.transit_mode.is_empty() {
            rt.transit_mode.clone()
        } else if !rt.backbone_tag.is_empty() {
            rt.backbone_tag.clone()
        } else {
            "等待识别".to_string()
        };
        let transit_sub = if let Some(ref entry) = rt.proxy_entry_geo {
            let eip = entry.ip.as_deref().unwrap_or("--");
            let rtt = rt
                .proxy_entry_rtt_ms
                .map(|ms| format!(" · {ms:.0}ms"))
                .unwrap_or_default();
            let isp = entry
                .isp
                .as_deref()
                .map(|s| format!(" · {s}"))
                .unwrap_or_default();
            format!("入口 {eip}{rtt}{isp}")
        } else if !rt.proxy_mode.is_empty() {
            format!("{} · {}", rt.proxy_mode, rt.backbone_tag)
        } else {
            "自动探测代理中转入口 / TUN / CN2 / 9929 / CMI".to_string()
        };

        let kpi_strip = h_flex()
            .w_full()
            .gap(px(10.0))
            .flex_wrap()
            .child(kpi_card(
                "本机真实位置 (国内直连)",
                local_title,
                local_sub,
                BadgeTone::Info,
            ))
            .child(kpi_card(
                "中转入口与骨干线路",
                transit_title,
                transit_sub,
                BadgeTone::Purple,
            ))
            .child(kpi_card(
                "海外统一落地",
                egress_loc,
                egress_sub,
                BadgeTone::Primary,
            ))
            .child(kpi_card(
                "目标服务可达总览",
                if rt.services.is_empty() {
                    format!("-- / {total_svcs}")
                } else {
                    format!("{ok_count} / {total_svcs} 畅通")
                },
                fastest
                    .map(|(name, ms)| format!("最快：{name} ({ms:.0} ms)"))
                    .unwrap_or_else(|| "支持内置 AI 服务与任意自定义域名".to_string()),
                if !rt.services.is_empty() && ok_count == total_svcs {
                    BadgeTone::Success
                } else if ok_count > 0 {
                    BadgeTone::Warning
                } else {
                    BadgeTone::Neutral
                },
            ));

        let focused_svc = self
            .route_focus
            .as_deref()
            .and_then(|id| rt.services.iter().find(|s| s.id == id));
        let has_direct_hops = focused_svc.is_some_and(|s| !s.hops.is_empty());
        let show_direct_view = has_direct_hops && !self.route_hop_view_proxy;

        let flow_chart = charts::route_flow_topology_chart(
            rt,
            targets,
            wifi_label,
            snap.gateway_ip.clone(),
            snap.gw_stats.avg_ms,
            self.route_focus.as_deref(),
            mono.clone(),
            {
                let view = cx.entity().downgrade();
                move |id, _, cx| {
                    let _ = view.update(cx, |this, cx| {
                        this.route_focus = if this.route_focus.as_deref() == Some(id.as_str()) {
                            None
                        } else {
                            Some(id)
                        };
                        this.route_hop_view_proxy = false;
                        cx.notify();
                    });
                }
            },
        );

        let egress_latlon = rt.egress_geo.lat.zip(rt.egress_geo.lon);
        let effective_pacific_core = self.route_map_viewport.pacific_core
            && egress_latlon.is_none_or(|(la, lo)| is_in_pacific_core(la, lo));
        let local_world = project_map(
            rt.local_geo.lat.unwrap_or(39.90),
            rt.local_geo.lon.unwrap_or(116.41),
            effective_pacific_core,
        );
        let egress_world = egress_latlon
            .map(|(la, lo)| project_map(la, lo, effective_pacific_core))
            .unwrap_or(local_world);
        let egress_focus_label = format!(
            "聚焦落地区 ({})",
            rt.egress_geo
                .city
                .as_deref()
                .or(rt.egress_geo.country.as_deref())
                .unwrap_or("落地")
        );

        let global_map = div()
            .id("route-global-map-wrap")
            .w_full()
            .cursor_crosshair()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                    if this.route_map_viewport.on_mouse_down(ev) {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                if this.route_map_viewport.on_mouse_move(ev) {
                    cx.notify();
                }
            }))
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                if this.route_map_viewport.on_scroll(ev) {
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .child(charts::route_global_map_chart(
                rt,
                self.route_focus.as_deref(),
                show_direct_view,
                &self.route_map_viewport,
                mono.clone(),
            ));

        let pac_btn = UiButton::new("rmap-pacific-core", pal)
            .xsmall()
            .label("太平洋核心")
            .tooltip("3× 放大亚太到北美核心走廊（默认）")
            .on_click(cx.listener(|this, _, _, cx| {
                this.route_map_viewport.set_mode(true);
                cx.notify();
            }));
        let world_btn = UiButton::new("rmap-world", pal)
            .xsmall()
            .label("全球视野")
            .tooltip("切换为完整 360° 全球视图")
            .on_click(cx.listener(|this, _, _, cx| {
                this.route_map_viewport.set_mode(false);
                cx.notify();
            }));

        let map_controls = h_flex()
            .flex_shrink_0()
            .items_center()
            .gap(px(4.0))
            .flex_wrap()
            .child(if effective_pacific_core {
                pac_btn.primary_outline().build()
            } else {
                pac_btn.ghost().build()
            })
            .child(
                UiButton::new("rmap-egress", pal)
                    .outline()
                    .xsmall()
                    .label(egress_focus_label)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.route_map_viewport
                            .focus_point(egress_world.0, egress_world.1, 2.4);
                        cx.notify();
                    }))
                    .build(),
            )
            .child(
                UiButton::new("rmap-pair", pal)
                    .ghost()
                    .xsmall()
                    .label("本机→落地")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.route_map_viewport
                            .focus_pair(local_world, egress_world);
                        cx.notify();
                    }))
                    .build(),
            )
            .child(if !effective_pacific_core {
                world_btn.primary_outline().build()
            } else {
                world_btn.ghost().build()
            })
            .child(
                UiButton::new("rmap-zout", pal)
                    .ghost()
                    .xsmall()
                    .icon(IconName::Minus)
                    .tooltip("缩小地图")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.route_map_viewport.zoom_by(1.0 / 1.35, 0.5, 0.5);
                        cx.notify();
                    }))
                    .build(),
            )
            .child(
                UiButton::new("rmap-zreset", pal)
                    .ghost()
                    .xsmall()
                    .label(format!("{:.1}×", self.route_map_viewport.zoom))
                    .tooltip("点击重置当前模式默认缩放 (1.0×)")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.route_map_viewport.reset();
                        cx.notify();
                    }))
                    .build(),
            )
            .child(
                UiButton::new("rmap-zin", pal)
                    .ghost()
                    .xsmall()
                    .icon(IconName::Plus)
                    .tooltip("放大地图（或 ⌘+滚轮）")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.route_map_viewport.zoom_by(1.35, 0.5, 0.5);
                        cx.notify();
                    }))
                    .build(),
            );

        // Service comparison rows
        let visible_services: Vec<_> = rt
            .services
            .iter()
            .filter(|s| {
                self.route_focus.is_none() || self.route_focus.as_deref() == Some(s.id.as_str())
            })
            .collect();

        let mut svc_table = v_flex().w_full().gap(px(6.0)).child(
            h_flex()
                .w_full()
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(6.0))
                .bg(pal.inset_bg)
                .text_size(px(11.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.fg_muted)
                .child(div().w(px(140.0)).child("目标服务"))
                .child(div().flex_1().min_w_0().child("入口域名 & DNS / 真实 IP"))
                .child(div().w(px(130.0)).child("接入通道"))
                .child(div().w(px(185.0)).child("边缘落点 & 出站 BGP 参考"))
                .child(div().w(px(98.0)).child("端到端延迟"))
                .child(div().w(px(185.0)).child("路由与地区结论")),
        );

        if visible_services.is_empty() {
            svc_table = svc_table.child(
                div()
                    .px(px(12.0))
                    .py(px(16.0))
                    .text_size(px(12.0))
                    .text_color(pal.fg_muted)
                    .child(if rt.running {
                        "正在并发探测本地位置、逐跳路由与公开 BGP 骨干参考，请稍候 3–6 秒…"
                    } else {
                        "尚未执行路由线路探测，请点击右上角「立即探测全链路」。"
                    }),
            );
        } else {
            for (idx, svc) in visible_services.iter().enumerate() {
                let ip_line = match &svc.resolved_ip {
                    Some(ip) if svc.is_fake_ip => format!("{ip} (Fake-IP)"),
                    Some(ip) => ip.clone(),
                    None => "未解析".to_string(),
                };
                let pop_line = match (&svc.cdn_pop, &svc.edge_city) {
                    (Some(pop), Some(city)) => format!("{pop} · {city}"),
                    (Some(pop), None) => pop.clone(),
                    (None, Some(city)) => city.clone(),
                    (None, None) => "--".to_string(),
                };
                let bgp_line = svc.bgp_as_path.as_ref().map(|b| {
                    let chain: Vec<&str> = b.hops.iter().map(|n| n.name.as_str()).collect();
                    format!("BGP估算：{}", chain.join(" → "))
                });
                let ms_line = match (svc.total_ms, svc.direct_ms) {
                    (Some(ms), Some(dms)) => format!("{ms:.0}ms (直连 {dms:.0}ms)"),
                    (Some(ms), None) => format!("{ms:.0} ms"),
                    (None, _) => "超时".to_string(),
                };
                let remove_id = svc.id.clone();
                let is_custom = !svc.builtin;

                svc_table = svc_table.child(
                    h_flex()
                        .w_full()
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(px(7.0))
                        .bg(pal.inset_bg.opacity(0.55))
                        .border_1()
                        .border_color(pal.border_subtle)
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(12.0))
                        .child(
                            v_flex()
                                .w(px(140.0))
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .truncate()
                                        .child(svc.name.clone()),
                                )
                                .when_some(svc.google_gl.clone(), |el, gl| {
                                    el.child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(px(10.5))
                                            .text_color(pal.fg_muted)
                                            .child(format!("Google GL: {gl}")),
                                    )
                                }),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(px(11.5))
                                        .truncate()
                                        .child(svc.host.clone()),
                                )
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(px(10.5))
                                        .text_color(pal.fg_muted)
                                        .truncate()
                                        .child(ip_line),
                                ),
                        )
                        .child(
                            div()
                                .w(px(130.0))
                                .flex_shrink_0()
                                .text_size(px(11.0))
                                .text_color(pal.fg_secondary)
                                .truncate()
                                .child(svc.via_mode.clone()),
                        )
                        .child(
                            v_flex()
                                .w(px(185.0))
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(px(11.0))
                                        .text_color(pal.cyan)
                                        .truncate()
                                        .child(pop_line),
                                )
                                .when_some(bgp_line, |el, bl| {
                                    el.child(
                                        div()
                                            .text_size(px(10.0))
                                            .text_color(pal.fg_muted)
                                            .truncate()
                                            .child(bl),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .w(px(98.0))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(11.5))
                                .child(ms_line),
                        )
                        .child(
                            h_flex()
                                .w(px(185.0))
                                .flex_shrink_0()
                                .items_center()
                                .justify_between()
                                .gap(px(4.0))
                                .child(div().min_w_0().flex_1().child(dot_badge(
                                    severity_tone(svc.severity),
                                    svc.verdict.clone(),
                                    None,
                                    pal,
                                )))
                                .when(is_custom, |el| {
                                    el.child(
                                        UiButton::new(
                                            SharedString::from(format!("btn-del-route-{idx}")),
                                            pal,
                                        )
                                        .ghost()
                                        .xsmall()
                                        .icon(IconName::Delete)
                                        .tooltip("移除该自定义路由检测目标")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if this.route_focus.as_deref()
                                                == Some(remove_id.as_str())
                                            {
                                                this.route_focus = None;
                                                this.route_hop_view_proxy = false;
                                            }
                                            this.engine.send(WorkerCommand::RemoveRouteTarget(
                                                remove_id.clone(),
                                            ));
                                            cx.notify();
                                        }))
                                        .build(),
                                    )
                                }),
                        ),
                );
            }
        }

        // Dual-path hop selection: Proxy underlay vs Direct physical comparison
        let hops_slice: &[RouteHop] = if show_direct_view {
            focused_svc.map(|s| s.hops.as_slice()).unwrap_or(&[])
        } else {
            &rt.underlay_hops
        };

        let relay_city = rt
            .proxy_entry_geo
            .as_ref()
            .and_then(|g| g.city.as_deref().or(g.country.as_deref()))
            .unwrap_or("代理入口");
        let egress_city_str = match (&rt.egress_geo.city, &rt.egress_geo.country) {
            (Some(c), Some(cc)) => format!("{c} ({cc})"),
            (None, Some(cc)) => cc.clone(),
            (Some(c), None) => c.clone(),
            _ => "海外落地".to_string(),
        };

        let (hops_title, hops_callout): (String, String) = if show_direct_view
            && let Some(svc) = focused_svc
        {
            (
                format!("逐跳路由明细 · 物理直连对照 ({})", svc.name),
                format!(
                    "绕开代理的物理网卡直连路径（不经过 {relay_city} 中转与 {egress_city_str} 落地）：展示从本机直达 {} 真实机房的 {} 跳路由；想看走代理前半段及出站 BGP 参考，请切换「代理前半段」。",
                    svc.host,
                    svc.hops.len()
                ),
            )
        } else if let Some(ref entry) = rt.proxy_entry_geo
            && let Some(ref eip) = entry.ip
        {
            (
                format!("逐跳路由明细 · 代理前半段 (至 {relay_city} {eip})"),
                format!(
                    "当前走代理时的可观测前半段（本机 → {relay_city} 中转入口 {eip}）；进入中转入口后封装为加密专线直达 {egress_city_str}，隧道内部机房跳数对外部不可见。"
                ),
            )
        } else {
            (
                "逐跳路由明细".to_string(),
                "展示本机物理网卡逐跳路径、延迟抖动与丢包状态（已自动识别企业内网与中间路由器限速）。"
                    .to_string(),
            )
        };

        // Smart direct-route optimization tip when physical direct RTT beats proxy RTT by >= 15ms
        let direct_advice: Option<(String, String)> = focused_svc.and_then(|svc| {
            let direct_rtt = svc.direct_ms?;
            let proxy_rtt = svc.total_ms?;
            if direct_rtt + 15.0 < proxy_rtt {
                let saved = proxy_rtt - direct_rtt;
                let msg = format!(
                    "绕开代理物理直连 {} 仅需 {:.0} ms，比当前代理通道（{:.0} ms）快 {:.0} ms，建议在代理规则中为 {} 配置 DIRECT 直连。",
                    svc.name, direct_rtt, proxy_rtt, saved, svc.host
                );
                Some((svc.host.clone(), msg))
            } else {
                None
            }
        });

        // Dual-path switcher + city collapse buttons
        let mut hop_controls = h_flex().items_center().gap(px(5.0)).flex_wrap();
        if has_direct_hops && let Some(svc) = focused_svc {
            let proxy_btn = UiButton::new("btn-hop-view-proxy", pal)
                .xsmall()
                .label(format!("代理前半段 ({}跳)", rt.underlay_hops.len()))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.route_hop_view_proxy = true;
                    cx.notify();
                }));
            let direct_btn = UiButton::new("btn-hop-view-direct", pal)
                .xsmall()
                .label(format!(
                    "物理直连对照 ({} · {}跳)",
                    svc.name,
                    svc.hops.len()
                ))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.route_hop_view_proxy = false;
                    cx.notify();
                }));
            hop_controls = hop_controls
                .child(if !show_direct_view {
                    proxy_btn.primary_outline().build()
                } else {
                    proxy_btn.ghost().build()
                })
                .child(if show_direct_view {
                    direct_btn.primary_outline().build()
                } else {
                    direct_btn.ghost().build()
                });
        }
        let collapse_btn = UiButton::new("btn-hop-collapse", pal)
            .xsmall()
            .label(if self.route_collapse_city {
                "展开全部跃点"
            } else {
                "按城市折叠"
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.route_collapse_city = !this.route_collapse_city;
                cx.notify();
            }));
        hop_controls = hop_controls.child(if self.route_collapse_city {
            collapse_btn.primary_outline().build()
        } else {
            collapse_btn.outline().build()
        });

        let max_hop_ms = hops_slice
            .iter()
            .filter_map(|h| h.rtt_ms)
            .fold(30.0f64, f64::max);

        let mut hops_table = v_flex().w_full().gap(px(5.0)).child(
            h_flex()
                .w_full()
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(6.0))
                .bg(pal.inset_bg)
                .text_size(px(11.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.fg_muted)
                .child(div().w(px(54.0)).child("Hop"))
                .child(div().w(px(136.0)).child("跃点 IP"))
                .child(div().w(px(124.0)).child("城市 / 地区"))
                .child(div().flex_1().min_w_0().child("ASN / 运营商"))
                .child(div().w(px(142.0)).child("阶段 / 标签"))
                .child(div().w(px(102.0)).child("丢包状态"))
                .child(div().w(px(185.0)).child("延迟 (最优/峰值 · ±抖动)")),
        );

        let hop_group_key = |h: &RouteHop| -> String {
            if h.ip.is_none() {
                "__timeout__".to_string()
            } else if h.is_private || h.hop == 1 {
                "本机局域网 / 企业内网".to_string()
            } else if h.is_fake_ip {
                "虚拟 TUN 网卡".to_string()
            } else {
                match (&h.city, &h.country) {
                    (Some(c), Some(cc)) => {
                        let base = c
                            .trim_end_matches("湾仔")
                            .trim_end_matches("九龙")
                            .trim_start_matches("Central ")
                            .trim();
                        format!("{} · {cc}", if base.is_empty() { c.as_str() } else { base })
                    }
                    (Some(c), None) => c.clone(),
                    (None, Some(cc)) => cc.clone(),
                    _ => "--".to_string(),
                }
            }
        };

        if hops_slice.is_empty() {
            hops_table = hops_table.child(
                div()
                    .px(px(12.0))
                    .py(px(14.0))
                    .text_size(px(12.0))
                    .text_color(pal.fg_muted)
                    .child(if rt.running {
                        "正在追踪逐跳路径并解析节点归属…"
                    } else {
                        "暂无逐跳路由数据，点击「立即探测全链路」开始追踪。"
                    }),
            );
        } else if self.route_collapse_city {
            // Group consecutive hops sharing the same city / private zone
            struct HopGroup<'a> {
                key: String,
                title: String,
                items: Vec<(usize, &'a RouteHop)>,
            }
            let mut groups: Vec<HopGroup<'_>> = Vec::new();
            for (idx, h) in hops_slice.iter().enumerate() {
                let key = hop_group_key(h);
                let title = if key == "__timeout__" {
                    "禁 ICMP 中间节点".to_string()
                } else {
                    key.clone()
                };
                if let Some(last) = groups.last_mut()
                    && last.key == key
                {
                    last.items.push((idx, h));
                } else {
                    groups.push(HopGroup {
                        key,
                        title,
                        items: vec![(idx, h)],
                    });
                }
            }
            for (gi, g) in groups.into_iter().enumerate() {
                let first_h = g.items.first().map(|(_, h)| h.hop).unwrap_or(0);
                let last_h = g.items.last().map(|(_, h)| h.hop).unwrap_or(0);
                let hop_span = if first_h == last_h {
                    format!("#{first_h:02}")
                } else {
                    format!("#{first_h:02}–#{last_h:02}")
                };
                let ips: Vec<&str> = g
                    .items
                    .iter()
                    .filter_map(|(_, h)| h.ip.as_deref())
                    .collect();
                let ip_summary = match ips.as_slice() {
                    [] => "* (不响应探测)".to_string(),
                    [only] => (*only).to_string(),
                    [first, .., last] => format!("{first} … {last}"),
                };
                let min_rtt = g
                    .items
                    .iter()
                    .filter_map(|(_, h)| h.rtt_ms)
                    .reduce(f64::min);
                let max_rtt = g
                    .items
                    .iter()
                    .filter_map(|(_, h)| h.rtt_ms)
                    .reduce(f64::max);
                let rtt_summary = match (min_rtt, max_rtt) {
                    (Some(a), Some(b)) if (b - a).abs() >= 0.3 => format!("{a:.1} – {b:.1} ms"),
                    (Some(a), _) => format!("{a:.1} ms"),
                    _ => "--".to_string(),
                };
                let asn_summary = g
                    .items
                    .iter()
                    .find_map(|(_, h)| h.asn.as_deref())
                    .unwrap_or("--")
                    .to_string();
                let tag_summary = g
                    .items
                    .iter()
                    .find_map(|(_, h)| h.carrier_tag.as_deref())
                    .unwrap_or("")
                    .to_string();
                let any_loss = g.items.iter().any(|(_, h)| {
                    h.loss_pct
                        .unwrap_or(if h.ip.is_some() { 0.0 } else { 100.0 })
                        > 0.0
                });
                let all_rl = g.items.iter().all(|(idx, h)| {
                    let l = h
                        .loss_pct
                        .unwrap_or(if h.ip.is_some() { 0.0 } else { 100.0 });
                    l == 0.0 || is_hop_rate_limited(hops_slice, *idx)
                });
                let (loss_tone, loss_label) = if !any_loss {
                    (BadgeTone::Success, "0%".to_string())
                } else if all_rl {
                    (BadgeTone::Neutral, "限速 (正常)".to_string())
                } else {
                    (BadgeTone::Warning, "有丢包".to_string())
                };
                let is_priv = g.items.first().is_some_and(|(_, h)| h.is_private);

                hops_table = hops_table.child(
                    h_flex()
                        .id(SharedString::from(format!("hop-grp-{gi}")))
                        .w_full()
                        .px(px(10.0))
                        .py(px(7.0))
                        .rounded(px(6.0))
                        .bg(pal.inset_bg.opacity(0.70))
                        .border_1()
                        .border_color(pal.border_subtle)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.row_hover_bg))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.route_collapse_city = false;
                            cx.notify();
                        }))
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(11.5))
                        .child(
                            div()
                                .w(px(54.0))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.primary)
                                .child(hop_span),
                        )
                        .child(
                            div()
                                .w(px(136.0))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .truncate()
                                .child(format!("{ip_summary} ({}跳)", g.items.len())),
                        )
                        .child(
                            div()
                                .w(px(124.0))
                                .flex_shrink_0()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.fg)
                                .truncate()
                                .child(g.title),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(pal.fg_muted)
                                .truncate()
                                .child(asn_summary),
                        )
                        .child(
                            h_flex()
                                .w(px(142.0))
                                .flex_shrink_0()
                                .items_center()
                                .gap(px(5.0))
                                .flex_wrap()
                                .when(!tag_summary.is_empty(), |el| {
                                    el.child(soft_badge(
                                        if is_priv {
                                            BadgeTone::Neutral
                                        } else {
                                            BadgeTone::Info
                                        },
                                        tag_summary,
                                        None,
                                        pal,
                                    ))
                                }),
                        )
                        .child(
                            div()
                                .w(px(102.0))
                                .flex_shrink_0()
                                .child(soft_badge(loss_tone, loss_label, None, pal)),
                        )
                        .child(
                            div()
                                .w(px(185.0))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(px(11.0))
                                .text_color(pal.fg_secondary)
                                .child(rtt_summary),
                        ),
                );
            }
        } else {
            let group_keys: Vec<String> = hops_slice.iter().map(&hop_group_key).collect();
            for (idx, hop) in hops_slice.iter().enumerate() {
                let loc = match (&hop.city, &hop.country) {
                    (Some(c), Some(cc)) => format!("{c} · {cc}"),
                    (Some(c), None) => c.clone(),
                    (None, Some(cc)) => cc.clone(),
                    (None, None) if hop.is_private || hop.hop == 1 => {
                        "本机局域网 / 企业内网".to_string()
                    }
                    (None, None) if hop.is_fake_ip => "虚拟 TUN 网卡".to_string(),
                    _ => "中间节点 (不响应探测)".to_string(),
                };
                let role_hint = if hop.ip.is_none() || hop.is_private {
                    None
                } else if idx + 1 == hops_slice.len() {
                    Some("终点机房")
                } else {
                    let prev_same = idx > 0 && group_keys[idx - 1] == group_keys[idx];
                    let next_same =
                        idx + 1 < group_keys.len() && group_keys[idx + 1] == group_keys[idx];
                    match (prev_same, next_same) {
                        (false, true) => Some("入境对接"),
                        (true, true) => Some("同城转发"),
                        (true, false) => Some("出海核心"),
                        (false, false) => None,
                    }
                };
                let tag_tone = match hop.carrier_tag.as_deref() {
                    Some("CN2 GIA/GT" | "联通 9929") => BadgeTone::Success,
                    Some("TUN Fake-IP") => BadgeTone::Purple,
                    Some("移动 CMI") => BadgeTone::Info,
                    Some("电信 163" | "联通 169") => BadgeTone::Warning,
                    _ => BadgeTone::Neutral,
                };
                let loss_val = hop
                    .loss_pct
                    .unwrap_or(if hop.ip.is_some() { 0.0 } else { 100.0 });
                let rate_limited = is_hop_rate_limited(hops_slice, idx);
                let rtt_text = match (hop.rtt_ms, hop.best_ms, hop.worst_ms, hop.stdev_ms) {
                    (Some(avg), Some(best), Some(wrst), Some(sd))
                        if (wrst - best).abs() >= 0.2 || sd >= 0.1 =>
                    {
                        format!("{avg:.1} ({best:.0}/{wrst:.0} ±{sd:.1})")
                    }
                    (Some(avg), _, _, _) => format!("{avg:.1} ms"),
                    _ => "*".to_string(),
                };

                let carrier_badge = hop.carrier_tag.clone();
                let role_tone = if role_hint == Some("终点机房") {
                    BadgeTone::Info
                } else {
                    BadgeTone::Neutral
                };

                hops_table = hops_table.child(
                    h_flex()
                        .w_full()
                        .px(px(10.0))
                        .py(px(6.5))
                        .rounded(px(6.0))
                        .bg(pal.inset_bg.opacity(0.45))
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(11.5))
                        .child(
                            div()
                                .w(px(54.0))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_color(pal.fg_muted)
                                .child(format!("#{:02}", hop.hop)),
                        )
                        .child(
                            div()
                                .w(px(136.0))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_color(if hop.ip.is_some() {
                                    pal.fg
                                } else {
                                    pal.fg_muted
                                })
                                .child(hop.ip.clone().unwrap_or_else(|| "* (禁 ICMP)".to_string())),
                        )
                        .child(
                            div()
                                .w(px(124.0))
                                .flex_shrink_0()
                                .text_color(pal.fg_secondary)
                                .truncate()
                                .child(loc),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(pal.fg_muted)
                                .truncate()
                                .child(hop.asn.clone().unwrap_or_else(|| "--".to_string())),
                        )
                        .child(
                            h_flex()
                                .w(px(142.0))
                                .flex_shrink_0()
                                .items_center()
                                .gap(px(5.0))
                                .flex_wrap()
                                .when_some(carrier_badge, |el, tag| {
                                    el.child(soft_badge(tag_tone, tag, None, pal))
                                })
                                .when_some(role_hint, |el, role| {
                                    el.child(soft_badge(role_tone, role, None, pal))
                                }),
                        )
                        .child(div().w(px(102.0)).flex_shrink_0().child(if rate_limited {
                            soft_badge(
                                BadgeTone::Neutral,
                                format!("限速 ({loss_val:.0}%)"),
                                Some(mono.clone()),
                                pal,
                            )
                        } else if loss_val >= 50.0 {
                            soft_badge(
                                BadgeTone::Danger,
                                format!("{loss_val:.0}%"),
                                Some(mono.clone()),
                                pal,
                            )
                        } else if loss_val > 0.0 {
                            soft_badge(
                                BadgeTone::Warning,
                                format!("{loss_val:.0}%"),
                                Some(mono.clone()),
                                pal,
                            )
                        } else {
                            soft_badge(BadgeTone::Success, "0%", Some(mono.clone()), pal)
                        }))
                        .child(
                            h_flex()
                                .w(px(185.0))
                                .flex_shrink_0()
                                .items_center()
                                .gap(px(8.0))
                                .child(
                                    div().w(px(52.0)).child(charts::dns_latency_bar(
                                        hop.rtt_ms, max_hop_ms, pal,
                                    )),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .font_family(mono.clone())
                                        .text_size(px(10.5))
                                        .text_color(pal.fg_secondary)
                                        .truncate()
                                        .child(rtt_text),
                                ),
                        ),
                );
            }
        }

        // Append encrypted proxy tunnel bridge row when viewing proxy underlay hops
        if !show_direct_view
            && let Some(ref entry) = rt.proxy_entry_geo
            && let (Some(eip), Some(eg_ip)) = (entry.ip.as_deref(), rt.egress_geo.ip.as_deref())
            && eip != eg_ip
        {
            let dest_hint = focused_svc
                .map(|s| format!(" → {} ({})", s.name, fmt_ms(s.total_ms)))
                .unwrap_or_else(|| " → 目标 AI 服务 / 域名".to_string());
            hops_table = hops_table.child(
                h_flex()
                    .w_full()
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(6.0))
                    .bg(pal.warning.opacity(if pal.is_dark { 0.09 } else { 0.12 }))
                    .border_1()
                    .border_color(pal.warning.opacity(0.45))
                    .items_center()
                    .gap(px(8.0))
                    .text_size(px(11.5))
                    .child(
                        div()
                            .w(px(54.0))
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.warning)
                            .child("⇢"),
                    )
                    .child(
                        div()
                            .w(px(136.0))
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .text_color(pal.warning)
                            .truncate()
                            .child(format!("{eip} ⇢ {eg_ip}")),
                    )
                    .child(
                        div()
                            .w(px(124.0))
                            .flex_shrink_0()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.warning)
                            .truncate()
                            .child(format!("{relay_city} ⇢ {egress_city_str}")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(pal.fg_secondary)
                            .truncate()
                            .child(format!("代理加密专线隧道（机房内部跳不可透视）{dest_hint}")),
                    )
                    .child(div().w(px(142.0)).flex_shrink_0().child(soft_badge(
                        BadgeTone::Warning,
                        "加密专线",
                        None,
                        pal,
                    )))
                    .child(div().w(px(102.0)).flex_shrink_0().child(soft_badge(
                        BadgeTone::Success,
                        "连通",
                        None,
                        pal,
                    )))
                    .child(
                        div()
                            .w(px(185.0))
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .text_color(pal.warning)
                            .child(
                                focused_svc
                                    .map(|s| fmt_ms(s.total_ms))
                                    .unwrap_or_else(|| "--".to_string()),
                            ),
                    ),
            );
        }

        // Public BGP AS-Path inference section (dynamically adapts to any egress country/ASN: TW, KR, US, JP, EU...)
        let bgp_targets: Vec<_> = match focused_svc {
            Some(s) if s.bgp_as_path.is_some() => vec![s],
            None => rt
                .services
                .iter()
                .filter(|s| s.bgp_as_path.is_some())
                .collect(),
            _ => Vec::new(),
        };
        let bgp_section = (!bgp_targets.is_empty()).then(|| {
            let eg_asn = rt.egress_geo.asn.as_deref().unwrap_or("--");
            let mut panel = v_flex()
                .w_full()
                .mt(px(6.0))
                .p(px(12.0))
                .gap(px(10.0))
                .rounded(px(10.0))
                .bg(pal.well_bg)
                .border_1()
                .border_color(pal.border_strong)
                .child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .flex_wrap()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .child(format!(
                                    "出站段国际骨干路径参考（当前落地：{egress_city_str} · {eg_asn} ⇢ 目标服务）"
                                )),
                        )
                        .child(soft_badge(
                            BadgeTone::Warning,
                            "公开 BGP 推演 · 仅供参考",
                            None,
                            pal,
                        )),
                )
                .child(alert_banner(
                    AlertKind::Warning,
                    Some("可能与代理服务器实际出站路由不同（仅供参考）".to_string()),
                    format!(
                        "由于本机无法穿透远程代理服务器探测后段路由器，以下运营商层级路径基于全球公开 BGP 路由表（RIPEstat）及当前落地运营商（{eg_asn}）公开互联关系推演，代理商实际路由策略或私有专线可能与此不同。"
                    ),
                    pal,
                ));

            for svc in bgp_targets {
                let Some(ref b) = svc.bgp_as_path else {
                    continue;
                };
                let mut chain_row = h_flex().w_full().items_center().gap(px(6.0)).flex_wrap();
                for (ni, node) in b.hops.iter().enumerate() {
                    if ni > 0 {
                        chain_row = chain_row.child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .text_color(pal.primary)
                                .child("⇢"),
                        );
                    }
                    let border_c = if ni == 0 {
                        pal.cyan.opacity(0.65)
                    } else if ni + 1 == b.hops.len() {
                        pal.warning.opacity(0.65)
                    } else {
                        pal.primary.opacity(0.45)
                    };
                    chain_row = chain_row.child(
                        v_flex()
                            .min_w(px(148.0))
                            .px(px(10.0))
                            .py(px(7.0))
                            .gap(px(2.0))
                            .rounded(px(8.0))
                            .bg(pal.inset_bg)
                            .border_1()
                            .border_color(border_c)
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(pal.fg)
                                            .child(node.asn.clone()),
                                    )
                                    .child(soft_badge(
                                        BadgeTone::Neutral,
                                        node.role.clone(),
                                        None,
                                        pal,
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(pal.fg_secondary)
                                    .child(node.name.clone()),
                            )
                            .when_some(node.city.clone(), |el, city| {
                                el.child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(pal.fg_muted)
                                        .child(city),
                                )
                            }),
                    );
                }

                panel = panel.child(
                    v_flex()
                        .w_full()
                        .pt(px(8.0))
                        .gap(px(6.0))
                        .border_t_1()
                        .border_color(pal.border_subtle)
                        .child(
                            h_flex()
                                .w_full()
                                .justify_between()
                                .items_center()
                                .flex_wrap()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(format!("{} ({})", svc.name, svc.host)),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(pal.fg_muted)
                                        .child(format!(
                                            "{} · 来源：{}",
                                            b.match_type, b.rrc_location
                                        )),
                                ),
                        )
                        .child(chain_row),
                );
            }
            panel
        });

        v_flex()
            .w_full()
            .gap(px(14.0))
            // Header bar
            .child(
                h_flex()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .flex_wrap()
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.0))
                            .flex_wrap()
                            .child(section_heading(
                                IconName::Globe,
                                pal.primary,
                                "全链路路由拓扑 · AI 服务 & 自定义域名",
                            ))
                            .child(filter_bar),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.0))
                            .when_some(rt.last_run, |el, ts| {
                                el.child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(px(11.0))
                                        .text_color(pal.fg_muted)
                                        .child(format!("实测于 {}", ts.format("%H:%M:%S"))),
                                )
                            })
                            .child(trace_btn),
                    ),
            )
            .child(custom_domain_bar)
            .child(kpi_strip)
            // Card 1: Zoomable Global Dot-Matrix Arc Map (Hero, net.zuoluo.tv style)
            .child(
                surface_card(pal)
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .w_full()
                            .justify_between()
                            .items_center()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                v_flex()
                                    .gap(px(2.0))
                                    .child(section_heading(
                                        IconName::Globe,
                                        pal.primary,
                                        "全球链路一览 · 可缩放地理路径",
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child("默认 3× 太平洋核心视角（欧洲等节点自动切全图）· ⌘+滚轮缩放 · 左键拖拽 · 双击复位"),
                                    ),
                            )
                            .child(map_controls),
                    )
                    .child(global_map),
            )
            // Card 2: End-to-End Flow Topology
            .child(
                surface_card(pal)
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .w_full()
                            .justify_between()
                            .items_center()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                v_flex()
                                    .gap(px(2.0))
                                    .child(section_heading(
                                        IconName::Network,
                                        pal.cyan,
                                        "一张图看全貌 · 端到端流量走向",
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(pal.fg_muted)
                                            .child("境内/境外分区展示；点击右侧服务或底部物理直连卡片可聚焦其逐跳路径与 BGP 骨干参考"),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(soft_badge(BadgeTone::Info, "本机/局域网", None, pal))
                                    .child(soft_badge(BadgeTone::Purple, "代理/中转", None, pal))
                                    .child(soft_badge(BadgeTone::Warning, "Antigravity", None, pal))
                                    .child(soft_badge(BadgeTone::Primary, "Claude", None, pal))
                                    .child(soft_badge(BadgeTone::Success, "Codex / 自定义", None, pal)),
                            ),
                    )
                    .child(flow_chart),
            )
            // Card 3: Service comparison table
            .child(
                surface_card(pal)
                    .gap(px(10.0))
                    .child(section_heading(
                        IconName::Bot,
                        pal.primary,
                        "全目标线路明细对比（支持随时增删自定义域名）",
                    ))
                    .child(svc_table),
            )
            // Card 4: Hop-by-hop Trace + Dual-Path Switcher + City Grouping + Public BGP Backbone Reference
            .child(
                surface_card(pal)
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .w_full()
                            .justify_between()
                            .items_center()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(section_heading(
                                IconName::SquareTerminal,
                                pal.cyan,
                                &hops_title,
                            ))
                            .child(hop_controls),
                    )
                    .when_some(direct_advice, |el, (host_copy, msg)| {
                        el.child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap(px(8.0))
                                .child(div().flex_1().min_w_0().child(alert_banner(
                                    AlertKind::Success,
                                    Some("发现更优物理直连路径".to_string()),
                                    msg,
                                    pal,
                                )))
                                .child(
                                    UiButton::new("btn-copy-direct-rule", pal)
                                        .outline()
                                        .xsmall()
                                        .icon(IconName::Copy)
                                        .label("复制直连规则")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let rule = format!("DOMAIN-SUFFIX,{host_copy},DIRECT");
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                rule.clone(),
                                            ));
                                            this.show_toast(
                                                AlertKind::Success,
                                                format!("已复制直连规则：{rule}"),
                                                cx,
                                            );
                                        }))
                                        .build(),
                                ),
                        )
                    })
                    .child(alert_banner(AlertKind::Info, None, hops_callout, pal))
                    .child(hops_table)
                    .when_some(bgp_section, |el, sec| el.child(sec)),
            )
    }

    fn render_footer(
        &self,
        snap: &TelemetryState,
        mono: SharedString,
        pal: UiPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let version_tag = crate::model::app_version_tag();
        let about_summary = crate::model::app_about_summary();
        let version_btn = UiButton::new("btn-footer-version", pal)
            .outline()
            .xsmall()
            .label(version_tag)
            .tooltip(format!("{about_summary} · 点击复制版本信息"))
            .on_click(cx.listener(|this, _, _, cx| {
                let summary = crate::model::app_about_summary();
                cx.write_to_clipboard(ClipboardItem::new_string(summary.clone()));
                this.show_toast(AlertKind::Info, format!("{summary}（已复制）"), cx);
            }))
            .build();

        h_flex()
            .w_full()
            .h(px(30.0))
            .px(px(18.0))
            .bg(pal.chrome_bg)
            .border_t_1()
            .border_color(pal.border)
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .text_size(px(11.0))
            .text_color(pal.fg_muted)
            .child(
                h_flex()
                    .min_w_0()
                    .items_center()
                    .gap(px(7.0))
                    .overflow_hidden()
                    .child(
                        div()
                            .w(px(7.0))
                            .h(px(7.0))
                            .rounded_full()
                            .flex_shrink_0()
                            .bg(pal.primary),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.fg_secondary)
                            .child(self.app_theme.label()),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .child("· 纯 Rust · GPUI Kit Metal GPU 加速 · 100% 本地隐私零上传"),
                    ),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap(px(8.0))
                    .child(div().font_family(mono).whitespace_nowrap().child(format!(
                        "{} · 更新于 {}",
                        if self.floating {
                            "浮窗置顶中"
                        } else {
                            "普通窗口"
                        },
                        snap.updated_at.format("%H:%M:%S")
                    )))
                    .child(version_btn),
            )
    }
}

fn surface_card(pal: UiPalette) -> gpui_kit::Div {
    v_flex()
        .p(px(15.0))
        .rounded(px(10.0))
        .bg(pal.card_bg)
        .border_1()
        .border_color(pal.border)
        .when(!pal.is_dark, |el| el.shadow_xs())
}

fn section_heading(icon: IconName, icon_color: Hsla, title: &str) -> impl IntoElement {
    h_flex()
        .min_w_0()
        .items_center()
        .gap(px(7.0))
        .child(icon_svg(icon, 15.0, icon_color))
        .child(
            div()
                .text_size(px(13.5))
                .font_weight(FontWeight::SEMIBOLD)
                .truncate()
                .child(title.to_string()),
        )
}

fn soft_badge(
    tone: BadgeTone,
    label: impl Into<SharedString>,
    mono: Option<SharedString>,
    pal: UiPalette,
) -> gpui_kit::Div {
    let (bg, fg, border) = pal.badge_colors(tone);
    div()
        .px(px(8.0))
        .py(px(2.0))
        .rounded_full()
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(px(11.0))
        .line_height(px(14.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .whitespace_nowrap()
        .when_some(mono, |el, f| el.font_family(f))
        .child(label.into())
}

fn dot_badge(
    tone: BadgeTone,
    label: impl Into<SharedString>,
    mono: Option<SharedString>,
    pal: UiPalette,
) -> gpui_kit::Div {
    let (bg, fg, border) = pal.badge_colors(tone);
    h_flex()
        .px(px(8.0))
        .py(px(2.0))
        .gap(px(5.0))
        .items_center()
        .rounded_full()
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(px(11.0))
        .line_height(px(14.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(fg)
        .whitespace_nowrap()
        .when_some(mono, |el, f| el.font_family(f))
        .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(fg))
        .child(label.into())
}

fn score_badge_tone(score: u8) -> BadgeTone {
    if score >= 85 {
        BadgeTone::Success
    } else if score >= 60 {
        BadgeTone::Warning
    } else {
        BadgeTone::Danger
    }
}

fn severity_tone(sev: Severity) -> BadgeTone {
    match sev {
        Severity::Good => BadgeTone::Success,
        Severity::Warning => BadgeTone::Warning,
        Severity::Critical => BadgeTone::Danger,
        Severity::Info => BadgeTone::Info,
    }
}

fn severity_badge(sev: Severity, pal: UiPalette) -> gpui_kit::Div {
    let lbl = match sev {
        Severity::Good => "正常",
        Severity::Warning => "建议优化",
        Severity::Critical => "需处理",
        Severity::Info => "提示",
    };
    severity_badge_custom(sev, lbl, pal)
}

fn severity_badge_custom(
    sev: Severity,
    label: impl Into<SharedString>,
    pal: UiPalette,
) -> gpui_kit::Div {
    soft_badge(severity_tone(sev), label, None, pal)
}

fn stat_chip(
    label: &str,
    value: String,
    value_color: Hsla,
    mono: SharedString,
    pal: UiPalette,
) -> impl IntoElement {
    h_flex()
        .flex_shrink_0()
        .items_center()
        .gap(px(4.0))
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(5.0))
        .bg(pal.inset_bg)
        .border_1()
        .border_color(pal.border_subtle)
        .text_size(px(11.0))
        .child(div().text_color(pal.fg_muted).child(label.to_string()))
        .child(
            div()
                .font_family(mono)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(value_color)
                .child(value),
        )
}

fn meta_tile(label: &str, value: &str, mono: SharedString, pal: UiPalette) -> impl IntoElement {
    v_flex()
        .min_w_0()
        .px(px(11.0))
        .py(px(8.0))
        .rounded(px(7.0))
        .bg(pal.inset_bg)
        .border_1()
        .border_color(pal.border_subtle)
        .gap(px(3.0))
        .child(
            div()
                .text_size(px(10.5))
                .text_color(pal.fg_muted)
                .child(label.to_string()),
        )
        .child(
            div()
                .w_full()
                .truncate()
                .font_family(mono)
                .text_size(px(12.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.fg)
                .child(value.to_string()),
        )
}

fn dim_row(label: &str, score: u8, mono: SharedString, pal: UiPalette) -> impl IntoElement {
    let color = pal.score_color(score);
    v_flex()
        .w_full()
        .gap(px(3.0))
        .child(
            h_flex()
                .w_full()
                .justify_between()
                .text_size(px(11.0))
                .child(div().text_color(pal.fg_muted).child(label.to_string()))
                .child(
                    div()
                        .font_family(mono)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color)
                        .child(format!("{score}")),
                ),
        )
        .child(progress_bar(score, color, pal))
}

fn segment_box(seg: &SegmentStatus, mono: SharedString, pal: UiPalette) -> impl IntoElement {
    let accent = pal.severity_color(seg.severity);
    let lat_text = seg
        .latency_ms
        .map(|v| format!("{v:.1} ms"))
        .unwrap_or_else(|| "--".into());

    h_flex()
        .min_w_0()
        .flex_1()
        .rounded(px(8.0))
        .bg(pal.inset_bg)
        .border_1()
        .border_color(pal.border)
        .overflow_hidden()
        .child(div().w(px(3.0)).flex_shrink_0().bg(accent))
        .child(
            v_flex()
                .min_w_0()
                .flex_1()
                .px(px(10.0))
                .py(px(9.0))
                .gap(px(4.0))
                .child(
                    div()
                        .w_full()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(11.5))
                        .text_color(pal.fg)
                        .child(seg.title.clone()),
                )
                .child(
                    div()
                        .font_family(mono)
                        .text_size(px(16.0))
                        .line_height(px(19.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(accent)
                        .child(lat_text),
                )
                .child(
                    div()
                        .w_full()
                        .truncate()
                        .text_size(px(10.5))
                        .text_color(pal.fg_muted)
                        .child(seg.subtitle.clone()),
                )
                .child(
                    div()
                        .w_full()
                        .truncate()
                        .text_size(px(11.0))
                        .text_color(pal.fg_secondary)
                        .child(seg.detail.clone()),
                ),
        )
}

fn snapshot_compare_bar(
    base: &BaselineSnapshot,
    after: Option<&BaselineSnapshot>,
    live: &TelemetryState,
    mono: SharedString,
    pal: UiPalette,
) -> impl IntoElement {
    let cur_avg = after
        .map(|a| a.ping_stats.avg_ms)
        .unwrap_or(live.gw_stats.avg_ms);
    let cur_max = after
        .map(|a| a.ping_stats.max_ms)
        .unwrap_or(live.gw_stats.max_ms);
    let cur_jit = after
        .map(|a| a.ping_stats.jitter_ms)
        .unwrap_or(live.gw_stats.jitter_ms);
    let cur_ch = after.map(|a| a.channel).unwrap_or(live.wifi.channel);

    h_flex()
        .w_full()
        .min_w_0()
        .px(px(10.0))
        .py(px(8.0))
        .rounded(px(7.0))
        .bg(pal.inset_bg)
        .border_1()
        .border_color(pal.border)
        .items_center()
        .gap(px(10.0))
        .text_size(px(11.5))
        .child(div().flex_shrink_0().child(soft_badge(
            BadgeTone::Primary,
            "优化前后对比",
            None,
            pal,
        )))
        .child(
            div()
                .min_w_0()
                .truncate()
                .font_family(mono.clone())
                .text_color(pal.fg_secondary)
                .child(format!(
                    "基准 ({} Ch{})：均 {} · 峰 {} · 抖 {}",
                    base.captured_at.format("%H:%M"),
                    base.channel,
                    fmt_ms(base.ping_stats.avg_ms),
                    fmt_ms(base.ping_stats.max_ms),
                    fmt_ms(base.ping_stats.jitter_ms),
                )),
        )
        .child(
            div()
                .flex_shrink_0()
                .child(icon_svg(IconName::ArrowRight, 13.0, pal.fg_muted)),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .font_family(mono)
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.cyan)
                .child(format!(
                    "{} (Ch{})：均 {} · 峰 {} · 抖 {}",
                    if after.is_some() { "复测" } else { "实时" },
                    cur_ch,
                    fmt_ms(cur_avg),
                    fmt_ms(cur_max),
                    fmt_ms(cur_jit),
                )),
        )
}

fn kv_row_inner(
    key: &str,
    val: &str,
    val_color: Hsla,
    mono: Option<SharedString>,
    with_border: bool,
    pal: UiPalette,
) -> impl IntoElement {
    h_flex()
        .w_full()
        .min_w_0()
        .when(with_border, |el| {
            el.py(px(5.0)).border_b_1().border_color(pal.border_subtle)
        })
        .when(!with_border, |el| el.pt(px(5.0)))
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .text_size(px(12.0))
        .child(
            div()
                .flex_shrink_0()
                .text_color(pal.fg_muted)
                .child(key.to_string()),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .font_weight(FontWeight::MEDIUM)
                .text_color(val_color)
                .when_some(mono, |el, f| el.font_family(f))
                .child(val.to_string()),
        )
}

fn kv_row(
    key: &str,
    val: &str,
    use_mono: bool,
    mono: Option<SharedString>,
    pal: UiPalette,
) -> impl IntoElement {
    kv_row_inner(
        key,
        val,
        pal.fg,
        use_mono.then_some(mono).flatten(),
        true,
        pal,
    )
}

fn kv_row_last(
    key: &str,
    val: &str,
    mono: Option<SharedString>,
    pal: UiPalette,
) -> impl IntoElement {
    kv_row_inner(key, val, pal.fg, mono, false, pal)
}

fn kv_row_colored(
    key: &str,
    val: &str,
    val_color: Hsla,
    mono: Option<SharedString>,
    pal: UiPalette,
) -> impl IntoElement {
    kv_row_inner(key, val, val_color, mono, true, pal)
}

fn fmt_ms(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.1}ms"))
        .unwrap_or_else(|| "--".to_string())
}
