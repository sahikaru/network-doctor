use gpui_kit::base::{
    ScrollbarMode, ScrollbarStyles, ScrollbarTheme, Theme as BaseTheme, ThemeAppearance,
};
use gpui_kit::{App, Hsla, SharedString, px, rgb, rgba};

use crate::model::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Dark,
    Light,
}

impl AppTheme {
    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeTone {
    Primary,
    Neutral,
    Success,
    Warning,
    Danger,
    Info,
    Purple,
}

pub fn mono_font_family() -> SharedString {
    #[cfg(target_os = "macos")]
    {
        SharedString::new_static("Menlo")
    }
    #[cfg(target_os = "windows")]
    {
        SharedString::new_static("Consolas")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        SharedString::new_static("DejaVu Sans Mono")
    }
}

/// Apply Dark (Dracula palette) or Light (GitHub Primer palette) tokens directly
/// onto `gpui-base`'s global theme so native `Input` selection/caret/placeholder
/// and scrollbars stay in lockstep with custom surfaces and GPU charts.
pub fn apply_theme(app_theme: AppTheme, cx: &mut App) {
    let pal = UiPalette::for_theme(app_theme);
    let base = BaseTheme::global_mut(cx);
    base.appearance = if app_theme.is_dark() {
        ThemeAppearance::Dark
    } else {
        ThemeAppearance::Light
    };

    let c = &mut base.tokens.colors;
    c.background = pal.card_bg;
    c.foreground = pal.fg;
    c.surface = pal.hud_bg;
    c.surface_foreground = pal.fg;
    c.primary = pal.primary;
    c.primary_foreground = pal.primary_fg;
    c.secondary = pal.inset_bg;
    c.secondary_foreground = pal.fg;
    c.muted = pal.inset_bg;
    c.muted_foreground = pal.fg_muted;
    c.accent = pal.row_hover_bg;
    c.accent_foreground = pal.fg;
    c.destructive = pal.danger;
    c.destructive_foreground = pal.primary_fg;
    c.border = pal.border;
    c.input = pal.border;
    c.ring = pal.primary;
    c.selection = pal.primary.opacity(0.28);

    base.tokens.radius.sm = px(4.0);
    base.tokens.radius.md = px(6.0);
    base.tokens.radius.lg = px(8.0);
    base.tokens.radius.xl = px(10.0);

    let thumb = if pal.is_dark {
        Hsla::from(rgb(0x44475a)).opacity(0.85)
    } else {
        Hsla::from(rgb(0x818b98)).opacity(0.45)
    };
    let thumb_hover = if pal.is_dark {
        Hsla::from(rgb(0x6272a4))
    } else {
        Hsla::from(rgb(0x59636e)).opacity(0.75)
    };
    let track = pal.canvas_bg.opacity(0.0);

    base.scrollbar = ScrollbarTheme::new()
        .with_mode(ScrollbarMode::Scrolling)
        .with_styles(
            ScrollbarStyles::default()
                .track(move |s| s.bg(track))
                .track_hover(move |s| s.bg(track))
                .track_active(move |s| s.bg(track))
                .thumb(move |s| s.bg(thumb).radius(px(4.0)))
                .thumb_hover(move |s| s.bg(thumb_hover).radius(px(4.0)))
                .thumb_active(move |s| s.bg(thumb_hover).radius(px(4.0))),
        );

    cx.refresh_windows();
}

/// Unified color & surface tokens: Dracula (Dark) / GitHub Primer (Light).
#[derive(Debug, Clone, Copy)]
pub struct UiPalette {
    pub is_dark: bool,
    /// Titlebar & status footer surface.
    pub chrome_bg: Hsla,
    /// Live telemetry strip background.
    pub telemetry_bg: Hsla,
    /// Scrollable workspace backdrop behind cards.
    pub canvas_bg: Hsla,
    /// Elevated primary card surface (`#282A36` / `#FFFFFF`).
    pub card_bg: Hsla,
    /// Subtle nested panel / row surface (`#303344` / `#F6F8FA`).
    pub inset_bg: Hsla,
    /// Hover highlight for list rows & ghost buttons.
    pub row_hover_bg: Hsla,
    /// Pressed/active highlight for subtle buttons.
    pub row_active_bg: Hsla,
    /// Recessed plot, segmented track & terminal code well (`#191A21` / `#F6F8FA`).
    pub well_bg: Hsla,
    /// Segmented tab bar track background.
    pub tab_track_bg: Hsla,
    /// Standard 1px structural hairline border (`#44475A` / `#D1D9E0`).
    pub border: Hsla,
    /// Softer internal divider (`#36394B` / `#E5EAF0`).
    pub border_subtle: Hsla,
    /// Stronger active / HUD border (`#6272A4` / `#818B98`).
    pub border_strong: Hsla,
    /// Primary text ink (`#F8F8F2` / `#1F2328`).
    pub fg: Hsla,
    /// Secondary body copy (`#D4D7E8` / `#3D444D`).
    pub fg_secondary: Hsla,
    /// Muted captions & metadata (`#96A1C8` / `#59636E`).
    pub fg_muted: Hsla,
    /// Signature primary accent (`#BD93F9` Purple / `#0969DA` Blue).
    pub primary: Hsla,
    pub primary_hover: Hsla,
    pub primary_active: Hsla,
    /// High-contrast foreground on solid primary fills.
    pub primary_fg: Hsla,
    /// Secondary technical accent (`#8BE9FD` Cyan / `#0A7EA4` Teal).
    pub cyan: Hsla,
    /// Highlight pink (`#FF79C6` / `#BF3989`).
    pub pink: Hsla,
    /// Healthy / success (`#50FA7B` / `#1A7F37`).
    pub success: Hsla,
    /// Warning / attention (`#FFB86C` / `#9A6700`).
    pub warning: Hsla,
    /// Critical / danger (`#FF5555` / `#CF222E`).
    pub danger: Hsla,
    /// Floating hover HUD & toast background.
    pub hud_bg: Hsla,
    /// Chart horizontal gridline color.
    pub chart_grid: Hsla,
    /// Ping waveform gradient start.
    pub wave_from: Hsla,
    /// Ping waveform gradient end.
    pub wave_to: Hsla,
    /// 24h gateway trend line.
    pub trend_gw: Hsla,
    /// 24h public WAN trend line.
    pub trend_wan: Hsla,
    /// 25ms spike threshold line.
    pub spike_line: Hsla,
    /// Harmonized 5GHz neighbor AP lobe palette.
    pub spectrum_neighbors: [Hsla; 5],
}

impl UiPalette {
    pub fn for_theme(theme: AppTheme) -> Self {
        match theme {
            AppTheme::Dark => Self::dark(),
            AppTheme::Light => Self::light(),
        }
    }

    /// Official open-source Dracula palette with calibrated macOS frosted-glass translucency.
    pub fn dark() -> Self {
        Self {
            is_dark: true,
            chrome_bg: rgba(0x1e1f29bd).into(),
            telemetry_bg: rgba(0x181923a3).into(),
            canvas_bg: rgba(0x1b1c268f).into(),
            card_bg: rgba(0x282a3696).into(),
            inset_bg: rgba(0x34374a75).into(),
            row_hover_bg: rgba(0x44475a8f).into(),
            row_active_bg: rgba(0x44475ab8).into(),
            well_bg: rgba(0x14151e8c).into(),
            tab_track_bg: rgba(0x14151e7a).into(),
            border: rgba(0x6272a466).into(),
            border_subtle: rgba(0x6272a43d).into(),
            border_strong: rgba(0x7c8cc48c).into(),
            fg: rgb(0xf8f8f2).into(),
            fg_secondary: rgb(0xd8dbe9).into(),
            fg_muted: rgb(0xa5b0d6).into(),
            primary: rgb(0xbd93f9).into(),
            primary_hover: rgb(0xcaa6fb).into(),
            primary_active: rgb(0xa97cf5).into(),
            primary_fg: rgb(0x1e1f29).into(),
            cyan: rgb(0x8be9fd).into(),
            pink: rgb(0xff79c6).into(),
            success: rgb(0x50fa7b).into(),
            warning: rgb(0xffb86c).into(),
            danger: rgb(0xff5555).into(),
            hud_bg: rgba(0x1e1f29ec).into(),
            chart_grid: rgba(0x6272a44a).into(),
            wave_from: rgb(0xbd93f9).into(),
            wave_to: rgb(0x8be9fd).into(),
            trend_gw: rgb(0xbd93f9).into(),
            trend_wan: rgb(0xffb86c).into(),
            spike_line: rgb(0xffb86c).into(),
            spectrum_neighbors: [
                rgb(0x8be9fd).into(), // Cyan
                rgb(0xff79c6).into(), // Pink
                rgb(0xffb86c).into(), // Orange
                rgb(0xf1fa8c).into(), // Yellow
                rgb(0x9580ff).into(), // Bright Lavender
            ],
        }
    }

    /// Official open-source GitHub Primer palette with calibrated macOS frosted-glass translucency.
    pub fn light() -> Self {
        Self {
            is_dark: false,
            chrome_bg: rgba(0xffffffbd).into(),
            telemetry_bg: rgba(0xf4f7faa8).into(),
            canvas_bg: rgba(0xeef2f696).into(),
            card_bg: rgba(0xffffff9e).into(),
            inset_bg: rgba(0xf2f5f98f).into(),
            row_hover_bg: rgba(0xdde4ed80).into(),
            row_active_bg: rgba(0xcfd8e39e).into(),
            well_bg: rgba(0xeef2f69e).into(),
            tab_track_bg: rgba(0xd8e0e97a).into(),
            border: rgba(0x7c8a9b52).into(),
            border_subtle: rgba(0x7c8a9b30).into(),
            border_strong: rgba(0x6876867a).into(),
            fg: rgb(0x1f2328).into(),
            fg_secondary: rgb(0x363d46).into(),
            fg_muted: rgb(0x505a65).into(),
            primary: rgb(0x0969da).into(),
            primary_hover: rgb(0x0860ca).into(),
            primary_active: rgb(0x0757ba).into(),
            primary_fg: rgb(0xffffff).into(),
            cyan: rgb(0x0a7ea4).into(),
            pink: rgb(0xbf3989).into(),
            success: rgb(0x1a7f37).into(),
            warning: rgb(0x9a6700).into(),
            danger: rgb(0xcf222e).into(),
            hud_bg: rgba(0xffffffed).into(),
            chart_grid: rgba(0x7c8a9b38).into(),
            wave_from: rgb(0x0969da).into(),
            wave_to: rgb(0x0a7ea4).into(),
            trend_gw: rgb(0x0969da).into(),
            trend_wan: rgb(0xbc4c00).into(),
            spike_line: rgb(0xbf8700).into(),
            spectrum_neighbors: [
                rgb(0x8250df).into(), // Done Purple
                rgb(0xbc4c00).into(), // Severe Orange
                rgb(0xbf3989).into(), // Sponsors Pink
                rgb(0xbf8700).into(), // Attention Gold
                rgb(0x0a7ea4).into(), // Technical Teal
            ],
        }
    }

    pub fn score_color(&self, score: u8) -> Hsla {
        if score >= 85 {
            self.success
        } else if score >= 60 {
            self.warning
        } else {
            self.danger
        }
    }

    pub fn severity_color(&self, sev: Severity) -> Hsla {
        match sev {
            Severity::Good => self.success,
            Severity::Warning => self.warning,
            Severity::Critical => self.danger,
            Severity::Info => self.cyan,
        }
    }

    /// Soft tinted semantic colors `(bg, fg, border)` for pills & alert banners.
    pub fn badge_colors(&self, tone: BadgeTone) -> (Hsla, Hsla, Hsla) {
        if self.is_dark {
            match tone {
                BadgeTone::Primary => (
                    self.primary.opacity(0.16),
                    self.primary,
                    self.primary.opacity(0.38),
                ),
                BadgeTone::Neutral => (
                    Hsla::from(rgb(0x44475a)).opacity(0.60),
                    self.fg_secondary,
                    self.border_strong.alpha(0.45),
                ),
                BadgeTone::Success => (
                    self.success.opacity(0.13),
                    self.success,
                    self.success.opacity(0.35),
                ),
                BadgeTone::Warning => (
                    self.warning.opacity(0.14),
                    self.warning,
                    self.warning.opacity(0.38),
                ),
                BadgeTone::Danger => (
                    self.danger.opacity(0.15),
                    self.danger,
                    self.danger.opacity(0.40),
                ),
                BadgeTone::Info => (self.cyan.opacity(0.13), self.cyan, self.cyan.opacity(0.35)),
                BadgeTone::Purple => (self.pink.opacity(0.14), self.pink, self.pink.opacity(0.38)),
            }
        } else {
            match tone {
                BadgeTone::Primary => (
                    rgba(0xddf4ffcc).into(),
                    rgb(0x0969da).into(),
                    Hsla::from(rgb(0x54aeff)).opacity(0.55),
                ),
                BadgeTone::Neutral => (rgba(0xe8edf3cc).into(), rgb(0x505a65).into(), self.border),
                BadgeTone::Success => (
                    rgba(0xdafbe1cc).into(),
                    rgb(0x1a7f37).into(),
                    Hsla::from(rgb(0x4ac26b)).opacity(0.55),
                ),
                BadgeTone::Warning => (
                    rgba(0xfff8c5cc).into(),
                    rgb(0x9a6700).into(),
                    Hsla::from(rgb(0xd4a72c)).opacity(0.58),
                ),
                BadgeTone::Danger => (
                    rgba(0xffebe9cc).into(),
                    rgb(0xcf222e).into(),
                    Hsla::from(rgb(0xff8182)).opacity(0.55),
                ),
                BadgeTone::Info => (
                    rgba(0xddf4ffcc).into(),
                    rgb(0x0550ae).into(),
                    Hsla::from(rgb(0x54aeff)).opacity(0.50),
                ),
                BadgeTone::Purple => (
                    rgba(0xfbefffcc).into(),
                    rgb(0x8250df).into(),
                    Hsla::from(rgb(0xc297ff)).opacity(0.60),
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_and_light_labels_and_palettes_are_valid() {
        assert_eq!(AppTheme::Dark.label(), "Dark");
        assert_eq!(AppTheme::Light.label(), "Light");
        assert_eq!(AppTheme::Dark.toggle(), AppTheme::Light);
        assert_eq!(AppTheme::Light.toggle(), AppTheme::Dark);

        for mode in [AppTheme::Dark, AppTheme::Light] {
            let pal = UiPalette::for_theme(mode);
            assert_eq!(pal.is_dark, mode.is_dark());
            for surface in [
                pal.chrome_bg,
                pal.telemetry_bg,
                pal.canvas_bg,
                pal.card_bg,
                pal.inset_bg,
                pal.well_bg,
            ] {
                assert!(
                    surface.a > 0.3 && surface.a < 0.9,
                    "surface should be translucent"
                );
            }
            for tone in [
                BadgeTone::Primary,
                BadgeTone::Neutral,
                BadgeTone::Success,
                BadgeTone::Warning,
                BadgeTone::Danger,
                BadgeTone::Info,
                BadgeTone::Purple,
            ] {
                let (bg, fg, border) = pal.badge_colors(tone);
                assert!(bg.a > 0.0 && fg.a > 0.0 && border.a > 0.0);
            }
        }
    }
}
