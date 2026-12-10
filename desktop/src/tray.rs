use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::engine::WakeFn;
use crate::model::{TelemetryState, WorkerCommand, app_version_tag, format_bytes_per_sec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthBucket {
    Unknown,
    Good,
    Warning,
    Critical,
}

impl HealthBucket {
    fn from_score(score: u8, connected: bool) -> Self {
        if !connected && score == 0 {
            Self::Unknown
        } else if score >= 80 {
            Self::Good
        } else if score >= 55 {
            Self::Warning
        } else {
            Self::Critical
        }
    }

    fn rgba(self) -> (u8, u8, u8) {
        match self {
            Self::Good => (34, 197, 94),
            Self::Warning => (245, 158, 11),
            Self::Critical => (239, 68, 68),
            Self::Unknown => (148, 163, 184),
        }
    }
}

fn render_wifi_icon(bucket: HealthBucket) -> Icon {
    const SIZE: u32 = 22;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    let (r, g, b) = bucket.rgba();
    let cx = 10.5f32;
    let cy = 16.5f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - cx;
            let dy = cy - y as f32;
            let dist = (dx * dx + dy * dy).sqrt();
            let angle_deg = dy.atan2(dx).to_degrees();
            let mut alpha = 0.0f32;

            if dist <= 2.3 {
                alpha = alpha.max(((2.3 - dist) / 0.8).clamp(0.0, 1.0));
            }
            if (42.0..=138.0).contains(&angle_deg) {
                for radius in [5.5f32, 9.2, 12.9] {
                    let edge = (dist - radius).abs();
                    if edge <= 1.35 {
                        alpha = alpha.max(((1.35 - edge) / 0.65).clamp(0.0, 1.0));
                    }
                }
            }
            if alpha > 0.01 {
                let idx = ((y * SIZE + x) * 4) as usize;
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    Icon::from_rgba(rgba, SIZE, SIZE).expect("valid RGBA tray icon")
}

pub struct TrayController {
    tray: TrayIcon,
    status_item: MenuItem,
    blame_item: MenuItem,
    traffic_item: MenuItem,
    pause_item: MenuItem,
    last_bucket: HealthBucket,
    last_title: String,
    last_status: String,
    last_blame: String,
    last_traffic: String,
    last_pause: bool,
    last_tooltip: String,
    pub window_hidden: Arc<AtomicBool>,
    pub quit_requested: Arc<AtomicBool>,
}

impl TrayController {
    pub fn init(
        cmd_tx: mpsc::Sender<WorkerCommand>,
        waker: Arc<Mutex<Option<WakeFn>>>,
    ) -> Option<Self> {
        let menu = Menu::new();

        let version_tag = app_version_tag();
        let status_item = MenuItem::with_id(
            MenuId::new("status"),
            format!("Network Doctor {version_tag} · 初始化中…"),
            false,
            None,
        );
        let blame_item =
            MenuItem::with_id(MenuId::new("blame"), "链路定责：正在采集延迟…", false, None);
        let traffic_item = MenuItem::with_id(
            MenuId::new("traffic"),
            "实时流量：↓ 0 B/s  ↑ 0 B/s",
            false,
            None,
        );

        let show_item = MenuItem::with_id(MenuId::new("show"), "显示主诊断面板", true, None);
        let hide_item = MenuItem::with_id(MenuId::new("hide"), "隐藏窗口到托盘", true, None);
        let refresh_item = MenuItem::with_id(MenuId::new("refresh"), "立即全面体检", true, None);
        let burst_item = MenuItem::with_id(MenuId::new("burst"), "30 包网关复测", true, None);
        let scan_item = MenuItem::with_id(MenuId::new("scan"), "扫描 5GHz 周边频谱", true, None);
        let pause_item = MenuItem::with_id(MenuId::new("pause"), "暂停实时 Ping", true, None);
        let about_item = MenuItem::with_id(
            MenuId::new("about"),
            format!("关于 Network Doctor ({version_tag})"),
            true,
            None,
        );
        let quit_item = MenuItem::with_id(MenuId::new("quit"), "退出 Network Doctor", true, None);

        let _ = menu.append(&status_item);
        let _ = menu.append(&blame_item);
        let _ = menu.append(&traffic_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&show_item);
        let _ = menu.append(&hide_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&refresh_item);
        let _ = menu.append(&burst_item);
        let _ = menu.append(&scan_item);
        let _ = menu.append(&pause_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&about_item);
        let _ = menu.append(&quit_item);

        let icon = render_wifi_icon(HealthBucket::Unknown);
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_icon(icon)
            .with_title("ND")
            .with_tooltip(format!("Network Doctor {version_tag} · 本地实时网络诊断"))
            .build()
            .ok()?;

        let window_hidden = Arc::new(AtomicBool::new(false));
        let quit_requested = Arc::new(AtomicBool::new(false));

        {
            let hidden = Arc::clone(&window_hidden);
            let waker_c = Arc::clone(&waker);
            TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    if hidden.load(Ordering::Relaxed) {
                        platform_show_window();
                        hidden.store(false, Ordering::Relaxed);
                    } else {
                        platform_hide_window();
                        hidden.store(true, Ordering::Relaxed);
                    }
                    if let Some(w) = waker_c.lock().unwrap().as_ref() {
                        (w)();
                    }
                }
            }));
        }

        {
            let hidden = Arc::clone(&window_hidden);
            let quit = Arc::clone(&quit_requested);
            let waker_c = Arc::clone(&waker);
            MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
                match event.id.0.as_str() {
                    "show" => {
                        platform_show_window();
                        hidden.store(false, Ordering::Relaxed);
                    }
                    "hide" => {
                        platform_hide_window();
                        hidden.store(true, Ordering::Relaxed);
                    }
                    "refresh" => {
                        let _ = cmd_tx.send(WorkerCommand::RefreshAll);
                    }
                    "burst" => {
                        let _ = cmd_tx.send(WorkerCommand::RunBurst30);
                        platform_show_window();
                        hidden.store(false, Ordering::Relaxed);
                    }
                    "scan" => {
                        let _ = cmd_tx.send(WorkerCommand::ScanWifiSpectrum);
                    }
                    "pause" => {
                        let _ = cmd_tx.send(WorkerCommand::TogglePause);
                    }
                    "about" => {
                        platform_show_window();
                        hidden.store(false, Ordering::Relaxed);
                        let _ = cmd_tx.send(WorkerCommand::ShowAboutVersion);
                    }
                    "quit" => {
                        quit.store(true, Ordering::SeqCst);
                        if hidden.load(Ordering::Relaxed) {
                            std::process::exit(0);
                        }
                    }
                    _ => {}
                }
                if let Some(w) = waker_c.lock().unwrap().as_ref() {
                    (w)();
                }
            }));
        }

        Some(Self {
            tray,
            status_item,
            blame_item,
            traffic_item,
            pause_item,
            last_bucket: HealthBucket::Unknown,
            last_title: "ND".into(),
            last_status: String::new(),
            last_blame: String::new(),
            last_traffic: String::new(),
            last_pause: false,
            last_tooltip: String::new(),
            window_hidden,
            quit_requested,
        })
    }

    pub fn sync(&mut self, st: &TelemetryState) {
        let connected = st.wifi.connected || st.gateway_ip.is_some();
        let bucket = HealthBucket::from_score(st.health.total, connected);
        if bucket != self.last_bucket {
            self.last_bucket = bucket;
            let _ = self.tray.set_icon(Some(render_wifi_icon(bucket)));
        }

        let title = if !connected && st.health.total == 0 {
            "离线".to_string()
        } else if let Some(gw) = st.gw_stats.avg_ms {
            format!("{} · {:.0}ms", st.health.total, gw)
        } else {
            format!("{}", st.health.total)
        };

        if title != self.last_title {
            self.last_title = title.clone();
            self.tray.set_title(Some(&title));
        }

        let wifi_desc = if st.wifi.connected {
            format!(
                "{} · Ch{} · {}dBm",
                st.wifi.band.map(|b| b.label()).unwrap_or("Wi-Fi"),
                st.wifi.channel,
                st.wifi.rssi_dbm
            )
        } else if st.gateway_ip.is_some() {
            "有线网络".to_string()
        } else {
            "未连接".to_string()
        };

        let status_text = format!(
            "健康分 {}/100 ({}) · {}",
            st.health.total, st.health.grade, wifi_desc
        );
        if status_text != self.last_status {
            self.last_status = status_text.clone();
            self.status_item.set_text(status_text);
        }

        let blame_text = format!("定责：{}", st.blame.owner.label());
        if blame_text != self.last_blame {
            self.last_blame = blame_text.clone();
            self.blame_item.set_text(blame_text);
        }

        let traffic_text = format!(
            "流量：↓ {}  ↑ {}",
            format_bytes_per_sec(st.total_rx_bps),
            format_bytes_per_sec(st.total_tx_bps)
        );
        if traffic_text != self.last_traffic {
            self.last_traffic = traffic_text.clone();
            self.traffic_item.set_text(traffic_text);
        }

        if st.paused != self.last_pause {
            self.last_pause = st.paused;
            self.pause_item.set_text(if st.paused {
                "恢复实时 Ping"
            } else {
                "暂停实时 Ping"
            });
        }

        let tooltip = format!(
            "Network Doctor {} · 健康分 {}/100\n{}\n{}",
            app_version_tag(),
            st.health.total,
            wifi_desc,
            st.blame.verdict
        );
        if tooltip != self.last_tooltip {
            self.last_tooltip = tooltip.clone();
            let _ = self.tray.set_tooltip(Some(tooltip));
        }
    }

    pub fn hide_window(&self) {
        platform_hide_window();
        self.window_hidden.store(true, Ordering::Relaxed);
    }
}

#[cfg(target_os = "macos")]
pub fn platform_hide_window() {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;

    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        for win in app.windows().iter() {
            if win.canBecomeMainWindow() {
                win.orderOut(None);
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn platform_show_window() {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;

    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        app.unhide(None);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
        for win in app.windows().iter() {
            if win.canBecomeMainWindow() {
                if win.isMiniaturized() {
                    win.deminiaturize(None);
                }
                win.makeKeyAndOrderFront(None);
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn platform_set_floating(floating: bool) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSFloatingWindowLevel, NSNormalWindowLevel};

    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        for win in app.windows().iter() {
            if win.canBecomeMainWindow() {
                win.setLevel(if floating {
                    NSFloatingWindowLevel
                } else {
                    NSNormalWindowLevel
                });
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn platform_set_window_appearance(dark: bool) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{
        NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua,
        NSApplication,
    };

    if let Some(mtm) = MainThreadMarker::new() {
        let name = unsafe {
            if dark {
                NSAppearanceNameDarkAqua
            } else {
                NSAppearanceNameAqua
            }
        };
        if let Some(appearance) = NSAppearance::appearanceNamed(name) {
            let app = NSApplication::sharedApplication(mtm);
            for win in app.windows().iter() {
                if win.canBecomeMainWindow() {
                    win.setAppearance(Some(&appearance));
                }
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub fn platform_set_floating(_floating: bool) {}

#[cfg(not(target_os = "macos"))]
pub fn platform_set_window_appearance(_dark: bool) {}

#[cfg(not(target_os = "macos"))]
pub fn platform_hide_window() {}

#[cfg(not(target_os = "macos"))]
pub fn platform_show_window() {}
