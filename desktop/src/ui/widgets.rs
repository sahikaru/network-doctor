use std::rc::Rc;

use gpui_kit::assets::{IconName, icon_assets};
use gpui_kit::base::input::{Input as BaseInput, InputState};
use gpui_kit::base::{h_flex, v_flex};
use gpui_kit::{
    App, AppContext, ClickEvent, Context, ElementId, Entity, Focusable, FontWeight, Hsla,
    IntoElement, MouseButton, Render, SharedString, Window, div, prelude::*, px, relative, svg,
};

use crate::ui::theme::{BadgeTone, UiPalette};

// Zero-copy selective Lucide icon embedding: embeds only the 28 SVGs actually
// used by this app instead of the full 106-icon `Assets` bundle.
icon_assets!(
    pub AppAssets,
    [
        ArrowRight,
        Bot,
        ChartPie,
        CircleCheck,
        CircleX,
        Close,
        Copy,
        Delete,
        EyeOff,
        Globe,
        HardDrive,
        Info,
        LayoutDashboard,
        LoaderCircle,
        Minus,
        Moon,
        Network,
        Pause,
        Play,
        Plus,
        RefreshCw,
        Settings,
        Settings2,
        SquareTerminal,
        Star,
        StarFill,
        Sun,
        TriangleAlert,
    ]
);

pub fn icon_svg(icon: IconName, size: f32, color: Hsla) -> impl IntoElement {
    svg()
        .path(icon.path())
        .flex_shrink_0()
        .size(px(size))
        .text_color(color)
}

struct SimpleTooltip {
    text: SharedString,
    pal: UiPalette,
}

impl Render for SimpleTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .m(px(6.0))
            .px(px(8.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .bg(self.pal.hud_bg)
            .border_1()
            .border_color(self.pal.border_strong)
            .shadow_md()
            .text_size(px(11.5))
            .text_color(self.pal.fg)
            .child(self.text.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Outline,
    Ghost,
    PrimaryOutline,
    WarningOutline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtnSize {
    XSmall,
    Small,
}

pub struct UiButton {
    id: ElementId,
    pal: UiPalette,
    kind: BtnKind,
    size: BtnSize,
    icon: Option<IconName>,
    label: Option<SharedString>,
    tooltip: Option<SharedString>,
    loading: bool,
    on_click: Option<Rc<dyn Fn(&ClickEvent, &mut Window, &mut App) + 'static>>,
}

impl UiButton {
    pub fn new(id: impl Into<ElementId>, pal: UiPalette) -> Self {
        Self {
            id: id.into(),
            pal,
            kind: BtnKind::Outline,
            size: BtnSize::XSmall,
            icon: None,
            label: None,
            tooltip: None,
            loading: false,
            on_click: None,
        }
    }

    pub fn primary(mut self) -> Self {
        self.kind = BtnKind::Primary;
        self
    }

    pub fn outline(mut self) -> Self {
        self.kind = BtnKind::Outline;
        self
    }

    pub fn ghost(mut self) -> Self {
        self.kind = BtnKind::Ghost;
        self
    }

    pub fn primary_outline(mut self) -> Self {
        self.kind = BtnKind::PrimaryOutline;
        self
    }

    pub fn warning_outline(mut self) -> Self {
        self.kind = BtnKind::WarningOutline;
        self
    }

    pub fn xsmall(mut self) -> Self {
        self.size = BtnSize::XSmall;
        self
    }

    pub fn small(mut self) -> Self {
        self.size = BtnSize::Small;
        self
    }

    pub fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn label(mut self, label: impl Into<SharedString>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }

    pub fn tooltip(mut self, tip: impl Into<SharedString>) -> Self {
        self.tooltip = Some(tip.into());
        self
    }

    pub fn on_click(
        mut self,
        handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_click = Some(Rc::new(handler));
        self
    }

    pub fn build(self) -> impl IntoElement {
        let pal = self.pal;
        let (bg, hover_bg, active_bg, fg, border) = match self.kind {
            BtnKind::Primary => (
                pal.primary,
                pal.primary_hover,
                pal.primary_active,
                pal.primary_fg,
                pal.primary,
            ),
            BtnKind::Outline => (
                if pal.is_dark {
                    pal.inset_bg
                } else {
                    pal.card_bg
                },
                pal.row_hover_bg,
                pal.row_active_bg,
                pal.fg,
                pal.border,
            ),
            BtnKind::Ghost => (
                gpui_kit::transparent_black(),
                pal.row_hover_bg,
                pal.row_active_bg,
                pal.fg_secondary,
                gpui_kit::transparent_black(),
            ),
            BtnKind::PrimaryOutline => (
                pal.primary.opacity(if pal.is_dark { 0.14 } else { 0.10 }),
                pal.primary.opacity(if pal.is_dark { 0.22 } else { 0.16 }),
                pal.primary.opacity(0.28),
                pal.primary,
                pal.primary.opacity(0.45),
            ),
            BtnKind::WarningOutline => (
                pal.warning.opacity(if pal.is_dark { 0.14 } else { 0.12 }),
                pal.warning.opacity(0.22),
                pal.warning.opacity(0.30),
                pal.warning,
                pal.warning.opacity(0.48),
            ),
        };

        let icon_only = self.label.is_none();
        let (h, px_pad, text_sz, icon_sz) = match self.size {
            BtnSize::XSmall => (
                px(24.0),
                if icon_only { px(5.0) } else { px(8.5) },
                px(11.5),
                12.5,
            ),
            BtnSize::Small => (
                px(28.0),
                if icon_only { px(6.0) } else { px(11.0) },
                px(12.0),
                13.5,
            ),
        };

        let shown_icon = if self.loading {
            Some(IconName::LoaderCircle)
        } else {
            self.icon
        };
        let loading = self.loading;

        h_flex()
            .id(self.id)
            .flex_shrink_0()
            .h(h)
            .px(px_pad)
            .gap(px(4.5))
            .items_center()
            .justify_center()
            .rounded(px(6.0))
            .bg(bg)
            .border_1()
            .border_color(border)
            .text_size(text_sz)
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg)
            .cursor_pointer()
            .when(loading, |el| el.opacity(0.75))
            .when(!loading, |el| {
                el.hover(move |s| s.bg(hover_bg))
                    .active(move |s| s.bg(active_bg))
            })
            .when_some(shown_icon, |el, ic| el.child(icon_svg(ic, icon_sz, fg)))
            .when_some(self.label, |el, lbl| {
                el.child(div().whitespace_nowrap().child(lbl))
            })
            .when_some(self.on_click, |el, cb| {
                el.on_click(move |ev, window, cx| {
                    if !loading {
                        cb(ev, window, cx);
                    }
                })
            })
            .when_some(self.tooltip, |el, tip| {
                el.tooltip(move |_window, cx| {
                    let t = tip.clone();
                    cx.new(move |_| SimpleTooltip { text: t, pal }).into()
                })
            })
    }
}

/// Crisp segmented tab control styled for Dracula (Dark) & GitHub Primer (Light).
pub fn segmented_tabs<const N: usize>(
    id_prefix: &'static str,
    labels: [&'static str; N],
    selected: usize,
    compact: bool,
    pal: UiPalette,
    on_select: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let cb = Rc::new(on_select);
    let (h, px_pad, text_sz) = if compact {
        (px(22.0), px(8.0), px(11.0))
    } else {
        (px(25.0), px(11.0), px(12.0))
    };
    let active_bg = if pal.is_dark {
        pal.row_active_bg
    } else {
        pal.hud_bg
    };

    h_flex()
        .flex_shrink_0()
        .p(px(2.5))
        .gap(px(2.0))
        .rounded(px(7.0))
        .bg(pal.tab_track_bg)
        .border_1()
        .border_color(pal.border)
        .items_center()
        .children(labels.into_iter().enumerate().map(move |(ix, label)| {
            let is_sel = ix == selected;
            let cb = Rc::clone(&cb);
            h_flex()
                .id(SharedString::from(format!("{id_prefix}-{ix}")))
                .h(h)
                .px(px_pad)
                .items_center()
                .justify_center()
                .rounded(px(5.0))
                .cursor_pointer()
                .text_size(text_sz)
                .whitespace_nowrap()
                .when(is_sel, |el| {
                    el.bg(active_bg)
                        .text_color(pal.fg)
                        .font_weight(FontWeight::SEMIBOLD)
                        .when(!pal.is_dark, |el| el.shadow_xs())
                        .when(pal.is_dark, |el| el.border_1().border_color(pal.border))
                })
                .when(!is_sel, |el| {
                    el.text_color(pal.fg_muted)
                        .font_weight(FontWeight::MEDIUM)
                        .hover(move |s| s.text_color(pal.fg))
                })
                .on_click(move |_, window, cx| cb(ix, window, cx))
                .child(label)
        }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    Info,
    Success,
    Warning,
    Error,
}

impl AlertKind {
    fn tone(self) -> BadgeTone {
        match self {
            Self::Info => BadgeTone::Info,
            Self::Success => BadgeTone::Success,
            Self::Warning => BadgeTone::Warning,
            Self::Error => BadgeTone::Danger,
        }
    }

    fn icon(self) -> IconName {
        match self {
            Self::Info => IconName::Info,
            Self::Success => IconName::CircleCheck,
            Self::Warning => IconName::TriangleAlert,
            Self::Error => IconName::CircleX,
        }
    }
}

/// Lightweight tinted alert banner (no markdown/html5ever dependency).
pub fn alert_banner(
    kind: AlertKind,
    title: Option<String>,
    message: String,
    pal: UiPalette,
) -> impl IntoElement {
    let (bg, fg, border) = pal.badge_colors(kind.tone());
    h_flex()
        .w_full()
        .min_w_0()
        .px(px(11.0))
        .py(px(8.0))
        .gap(px(8.0))
        .items_start()
        .rounded(px(7.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .child(div().mt(px(2.0)).child(icon_svg(kind.icon(), 14.0, fg)))
        .child(
            v_flex()
                .min_w_0()
                .flex_1()
                .gap(px(2.0))
                .when_some(title, |el, t| {
                    el.child(
                        div()
                            .w_full()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(12.0))
                            .text_color(fg)
                            .child(t),
                    )
                })
                .child(
                    div()
                        .w_full()
                        .text_size(px(12.0))
                        .text_color(if pal.is_dark { pal.fg_secondary } else { fg })
                        .child(message),
                ),
        )
}

/// Lightweight themed toggle switch.
pub fn toggle_switch(
    id: &'static str,
    checked: bool,
    label: &'static str,
    pal: UiPalette,
    on_toggle: impl Fn(bool, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let track_bg = if checked {
        pal.primary
    } else {
        pal.border_strong
    };
    let thumb_bg = if checked && pal.is_dark {
        pal.primary_fg
    } else {
        gpui_kit::rgb(0xffffff).into()
    };

    h_flex()
        .id(id)
        .items_center()
        .gap(px(8.0))
        .cursor_pointer()
        .on_click(move |_, window, cx| on_toggle(!checked, window, cx))
        .child(
            h_flex()
                .w(px(34.0))
                .h(px(18.0))
                .px(px(2.0))
                .rounded_full()
                .bg(track_bg)
                .items_center()
                .when(checked, |el| el.justify_end())
                .when(!checked, |el| el.justify_start())
                .child(div().w(px(14.0)).h(px(14.0)).rounded_full().bg(thumb_bg)),
        )
        .child(
            div()
                .text_size(px(12.0))
                .text_color(pal.fg_secondary)
                .child(label),
        )
}

/// Sleek 6px rounded linear progress bar.
pub fn progress_bar(value: u8, color: Hsla, pal: UiPalette) -> impl IntoElement {
    let pct = (value as f32 / 100.0).clamp(0.0, 1.0);
    let track = if pal.is_dark {
        pal.well_bg
    } else {
        pal.border_subtle
    };
    div()
        .w_full()
        .h(px(6.0))
        .rounded_full()
        .bg(track)
        .overflow_hidden()
        .child(div().h_full().w(relative(pct)).rounded_full().bg(color))
}

/// Styled single-line input box backed by `gpui_base::Input` (full macOS Chinese IME).
pub fn text_input_box(
    id: &'static str,
    state: &Entity<InputState>,
    window: &Window,
    cx: &App,
    pal: UiPalette,
) -> impl IntoElement {
    let focus_handle = state.read(cx).focus_handle(cx);
    let focused = focus_handle.is_focused(window);
    let bg = if pal.is_dark {
        pal.well_bg
    } else {
        pal.card_bg
    };

    div()
        .id(id)
        .w_full()
        .h(px(30.0))
        .px(px(9.0))
        .rounded(px(6.0))
        .bg(bg)
        .border_1()
        .border_color(if focused { pal.primary } else { pal.border })
        .flex()
        .items_center()
        .text_size(px(12.0))
        .text_color(pal.fg)
        .cursor_text()
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            window.focus(&focus_handle, cx);
        })
        .child(div().w_full().min_w_0().child(BaseInput::new(state)))
}

/// Floating toast card displayed at the top-right corner of the window.
pub fn toast_card(
    kind: AlertKind,
    message: String,
    pal: UiPalette,
    on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (_, fg, border) = pal.badge_colors(kind.tone());

    h_flex()
        .max_w(px(360.0))
        .px(px(12.0))
        .py(px(9.0))
        .gap(px(8.0))
        .items_center()
        .rounded(px(8.0))
        .bg(pal.hud_bg)
        .border_1()
        .border_color(border)
        .shadow_lg()
        .child(icon_svg(kind.icon(), 15.0, fg))
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(px(12.0))
                .text_color(pal.fg)
                .child(message),
        )
        .child(
            h_flex()
                .id("toast-dismiss")
                .w(px(20.0))
                .h(px(20.0))
                .rounded(px(4.0))
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(move |s| s.bg(pal.row_hover_bg))
                .on_click(on_close)
                .child(icon_svg(IconName::Close, 12.0, pal.fg_muted)),
        )
}
