use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use gpui_kit::{
    App, Bounds, FontWeight, Hsla, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent,
    PathBuilder, Pixels, Point, ScrollDelta, ScrollEvent, SharedString, Window, canvas, div,
    linear_color_stop, linear_gradient, point, prelude::*, px, quad, size,
};

use crate::model::{DomainProbeRecord, HistoryPoint, NearbyAp, PingSample, WifiBand};
use crate::ui::theme::UiPalette;

/// Interactive zoom, pan, and hover state shared by waveform & spectrum charts.
#[derive(Debug, Clone)]
pub struct ChartInteraction {
    /// Zoom factor in [1.0, 6.0].
    pub zoom: f32,
    /// Normalized left edge of visible window in [0.0, 1.0 - 1.0/zoom].
    pub pan: f32,
    /// Normalized cursor X within the visible plot area [0.0, 1.0].
    pub hover_x: Option<f32>,
    /// Drag anchor (window x px, pan at drag start).
    pub drag_anchor: Option<(f32, f32)>,
    /// Last painted canvas bounds (window coordinates).
    pub bounds: Rc<Cell<Bounds<Pixels>>>,
}

impl Default for ChartInteraction {
    fn default() -> Self {
        Self {
            zoom: 1.0,
            pan: 0.0,
            hover_x: None,
            drag_anchor: None,
            bounds: Rc::new(Cell::new(Bounds::default())),
        }
    }
}

impl ChartInteraction {
    pub fn visible_range(&self) -> (f32, f32) {
        let span = (1.0 / self.zoom.clamp(1.0, 6.0)).clamp(0.16, 1.0);
        let start = self.pan.clamp(0.0, (1.0 - span).max(0.0));
        (start, (start + span).min(1.0))
    }

    pub fn reset(&mut self) {
        self.zoom = 1.0;
        self.pan = 0.0;
        self.drag_anchor = None;
    }

    pub fn zoom_by(&mut self, factor: f32, anchor_norm: f32) {
        let old_zoom = self.zoom;
        let new_zoom = (old_zoom * factor).clamp(1.0, 6.0);
        if (new_zoom - old_zoom).abs() < 1e-4 {
            return;
        }
        let old_span = 1.0 / old_zoom;
        let new_span = 1.0 / new_zoom;
        let data_at_cursor = self.pan + anchor_norm.clamp(0.0, 1.0) * old_span;
        self.zoom = new_zoom;
        self.pan = (data_at_cursor - anchor_norm.clamp(0.0, 1.0) * new_span)
            .clamp(0.0, (1.0 - new_span).max(0.0));
    }

    pub fn focus_range(&mut self, start: f32, end: f32) {
        let span = (end - start).clamp(0.16, 1.0);
        self.zoom = (1.0 / span).clamp(1.0, 6.0);
        self.pan = start.clamp(0.0, (1.0 - span).max(0.0));
    }

    pub fn norm_x(&self, pos: Point<Pixels>, pad_l: f32, pad_r: f32) -> Option<f32> {
        let b = self.bounds.get();
        let w: f32 = b.size.width.into();
        let h: f32 = b.size.height.into();
        if w <= pad_l + pad_r + 2.0 || h <= 2.0 {
            return None;
        }
        let ox: f32 = b.origin.x.into();
        let oy: f32 = b.origin.y.into();
        let px_x: f32 = pos.x.into();
        let px_y: f32 = pos.y.into();
        if px_x < ox || px_x > ox + w || px_y < oy || px_y > oy + h {
            return None;
        }
        let plot_w = (w - pad_l - pad_r).max(1.0);
        Some(((px_x - ox - pad_l) / plot_w).clamp(0.0, 1.0))
    }

    pub fn on_mouse_move(&mut self, ev: &MouseMoveEvent, pad_l: f32, pad_r: f32) -> bool {
        let inside = self.norm_x(ev.position, pad_l, pad_r);
        let mut changed = self.hover_x != inside;
        self.hover_x = inside;

        if ev.pressed_button == Some(MouseButton::Left) {
            let cur_x: f32 = ev.position.x.into();
            if let Some((start_x, start_pan)) = self.drag_anchor {
                let b = self.bounds.get();
                let plot_w = (f32::from(b.size.width) - pad_l - pad_r).max(1.0);
                let span = 1.0 / self.zoom.clamp(1.0, 6.0);
                let dx_norm = (cur_x - start_x) / plot_w;
                let new_pan = (start_pan - dx_norm * span).clamp(0.0, (1.0 - span).max(0.0));
                if (new_pan - self.pan).abs() > 1e-4 {
                    self.pan = new_pan;
                    changed = true;
                }
            }
        } else if self.drag_anchor.is_some() {
            self.drag_anchor = None;
        }
        changed
    }

    pub fn on_mouse_down(&mut self, ev: &MouseDownEvent) -> bool {
        if ev.click_count >= 2 {
            self.reset();
            return true;
        }
        self.drag_anchor = Some((ev.position.x.into(), self.pan));
        false
    }

    pub fn on_scroll(&mut self, ev: &ScrollEvent, pad_l: f32, pad_r: f32) -> bool {
        let Some(anchor) = self.norm_x(ev.position, pad_l, pad_r) else {
            return false;
        };
        let (dx, dy) = match ev.delta {
            ScrollDelta::Pixels(p) => (f32::from(p.x), f32::from(p.y)),
            ScrollDelta::Lines(p) => (p.x * 24.0, p.y * 24.0),
        };

        // Cmd / Ctrl / Alt + vertical wheel zooms smoothly around cursor
        if ev.modifiers.platform || ev.modifiers.control || ev.modifiers.alt {
            if dy.abs() > 0.5 {
                let factor = if dy > 0.0 { 1.18 } else { 1.0 / 1.18 };
                self.zoom_by(factor, anchor);
                return true;
            }
        }

        // Horizontal trackpad gesture pans when zoomed
        if self.zoom > 1.01 && dx.abs() > 1.0 {
            let b = self.bounds.get();
            let plot_w = (f32::from(b.size.width) - pad_l - pad_r).max(1.0);
            let span = 1.0 / self.zoom;
            let shift = (-dx / plot_w) * span * 1.4;
            let new_pan = (self.pan + shift).clamp(0.0, (1.0 - span).max(0.0));
            if (new_pan - self.pan).abs() > 1e-4 {
                self.pan = new_pan;
                return true;
            }
        }
        false
    }
}

/// Smooth Catmull-Rom interpolation helper for silky GPU waveforms.
fn smooth_curve(points: &[(f32, f32)], subdivisions: usize) -> Vec<(f32, f32)> {
    if points.len() < 3 || subdivisions <= 1 {
        return points.to_vec();
    }
    let mut out = Vec::with_capacity(points.len() * subdivisions);
    for i in 0..points.len() - 1 {
        let p0 = if i == 0 { points[0] } else { points[i - 1] };
        let p1 = points[i];
        let p2 = points[i + 1];
        let p3 = if i + 2 >= points.len() {
            points[points.len() - 1]
        } else {
            points[i + 2]
        };
        for s in 0..subdivisions {
            let t = s as f32 / subdivisions as f32;
            let t2 = t * t;
            let t3 = t2 * t;
            let x = 0.5
                * ((2.0 * p1.0)
                    + (-p0.0 + p2.0) * t
                    + (2.0 * p0.0 - 5.0 * p1.0 + 4.0 * p2.0 - p3.0) * t2
                    + (-p0.0 + 3.0 * p1.0 - 3.0 * p2.0 + p3.0) * t3);
            let y = 0.5
                * ((2.0 * p1.1)
                    + (-p0.1 + p2.1) * t
                    + (2.0 * p0.1 - 5.0 * p1.1 + 4.0 * p2.1 - p3.1) * t2
                    + (-p0.1 + 3.0 * p1.1 - 3.0 * p2.1 + p3.1) * t3);
            // Clamp Y within local segment neighborhood so spline never overshoots below 0ms
            let min_y = p1.1.min(p2.1);
            let max_y = p1.1.max(p2.1);
            out.push((x, y.clamp(min_y - 3.0, max_y + 3.0)));
        }
    }
    out.push(*points.last().unwrap());
    out
}

/// Crisp GPU circular health gauge tailored to Dracula (Dark) and GitHub (Light).
pub fn health_gauge(
    score: u8,
    grade: String,
    mono_font: SharedString,
    pal: UiPalette,
) -> impl IntoElement {
    let color = pal.score_color(score);
    let track = if pal.is_dark {
        pal.border.alpha(0.42)
    } else {
        pal.border.alpha(0.32)
    };
    let halo_alpha = if pal.is_dark { 0.16 } else { 0.09 };

    let ring = canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx: &mut App| {
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let ox: f32 = bounds.origin.x.into();
            let oy: f32 = bounds.origin.y.into();
            let cx = ox + w / 2.0;
            let cy = oy + h / 2.0;
            let r = (w.min(h) / 2.0) - 9.5;
            let segs = 96usize;

            let mut bg_pb = PathBuilder::stroke(px(8.0));
            for i in 0..=segs {
                let a =
                    -std::f32::consts::FRAC_PI_2 + (i as f32 / segs as f32) * std::f32::consts::TAU;
                let pt = point(px(cx + r * a.cos()), px(cy + r * a.sin()));
                if i == 0 {
                    bg_pb.move_to(pt);
                } else {
                    bg_pb.line_to(pt);
                }
            }
            if let Ok(path) = bg_pb.build() {
                window.paint_path(path, track);
            }

            let frac = (score as f32 / 100.0).clamp(0.0, 1.0);
            let lit = ((segs as f32) * frac).round() as usize;
            if lit >= 1 {
                let mut glow_pb = PathBuilder::stroke(px(13.5));
                let mut fg_pb = PathBuilder::stroke(px(8.0));
                for i in 0..=lit {
                    let a = -std::f32::consts::FRAC_PI_2
                        + (i as f32 / segs as f32) * std::f32::consts::TAU;
                    let pt = point(px(cx + r * a.cos()), px(cy + r * a.sin()));
                    if i == 0 {
                        glow_pb.move_to(pt);
                        fg_pb.move_to(pt);
                    } else {
                        glow_pb.line_to(pt);
                        fg_pb.line_to(pt);
                    }
                }
                if let Ok(path) = glow_pb.build() {
                    window.paint_path(path, color.opacity(halo_alpha));
                }
                if let Ok(path) = fg_pb.build() {
                    window.paint_path(path, color);
                }
            }
        },
    )
    .size_full();

    div()
        .relative()
        .w(px(116.0))
        .h(px(116.0))
        .flex_shrink_0()
        .child(ring)
        .child(
            div()
                .absolute()
                .inset_0()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(2.0))
                .child(
                    div()
                        .font_family(mono_font)
                        .text_size(px(28.0))
                        .line_height(px(30.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(pal.fg)
                        .child(format!("{score}")),
                )
                .child(
                    div()
                        .px(px(7.0))
                        .py(px(1.0))
                        .rounded_full()
                        .bg(color.opacity(if pal.is_dark { 0.14 } else { 0.12 }))
                        .text_size(px(10.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color)
                        .child(grade),
                ),
        )
}

/// Interactive Zoomable & Hoverable 30-Packet Gateway Ping Waveform Chart.
pub fn ping_waveform_chart(
    samples: &VecDeque<PingSample>,
    baseline: Option<&[Option<f64>]>,
    state: &ChartInteraction,
    height: f32,
    mono_font: SharedString,
    pal: UiPalette,
) -> impl IntoElement {
    let curr: Vec<(u64, String, Option<f64>)> = samples
        .iter()
        .map(|s| (s.seq, s.timestamp.format("%H:%M:%S").to_string(), s.rtt_ms))
        .collect();
    let base: Vec<Option<f64>> = baseline.map(|b| b.to_vec()).unwrap_or_default();
    let (vis_start, vis_end) = state.visible_range();
    let hover_x = state.hover_x;
    let bounds_cell = Rc::clone(&state.bounds);

    let mut max_ms = 30.0f64;
    for (_, _, v) in &curr {
        if let Some(ms) = v {
            max_ms = max_ms.max(*ms);
        }
    }
    for v in base.iter().flatten() {
        max_ms = max_ms.max(*v);
    }
    max_ms = (max_ms * 1.18).ceil().max(30.0);

    let slots = curr.len().max(base.len()).max(2);
    let hovered_info: Option<(String, String, Option<String>)> = hover_x.and_then(|hx| {
        if curr.is_empty() {
            return None;
        }
        let data_norm = vis_start + hx * (vis_end - vis_start);
        let idx = ((data_norm * (slots - 1) as f32).round() as usize).min(curr.len() - 1);
        let (seq, ts, rtt) = &curr[idx];
        let val_str = rtt
            .map(|v| format!("{v:.1} ms"))
            .unwrap_or_else(|| "超时丢包".into());
        let base_delta = base
            .get(idx)
            .and_then(|b| *b)
            .zip(*rtt)
            .map(|(b, c)| format!("基准 {b:.1}ms ({:+.1}ms)", c - b));
        Some((format!("#{seq} · {ts}"), val_str, base_delta))
    });

    let is_empty = curr.is_empty();
    let has_base = !base.is_empty();
    let zoom_tag = format!("{:.1}×", state.zoom);

    let plot = canvas(
        move |bounds, _, _| {
            bounds_cell.set(bounds);
        },
        move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx: &mut App| {
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            if w <= 20.0 || h <= 20.0 {
                return;
            }
            let ox: f32 = bounds.origin.x.into();
            let oy: f32 = bounds.origin.y.into();
            let pad_l = 44.0f32;
            let pad_r = 14.0f32;
            let pad_t = 16.0f32;
            let pad_b = 22.0f32;
            let plot_w = (w - pad_l - pad_r).max(1.0);
            let plot_h = (h - pad_t - pad_b).max(1.0);
            let y_base = oy + pad_t + plot_h;

            let y_of = |ms: f64| -> f32 {
                let norm = (ms / max_ms).clamp(0.0, 1.0) as f32;
                oy + pad_t + plot_h * (1.0 - norm)
            };
            let x_of = |idx: usize| -> f32 {
                let u = idx as f32 / (slots - 1).max(1) as f32;
                let v = (u - vis_start) / (vis_end - vis_start).max(1e-4);
                ox + pad_l + plot_w * v
            };

            // Horizontal gridlines
            for frac in [0.0, 0.5, 1.0] {
                let y = y_of(max_ms * frac);
                let mut pb = PathBuilder::stroke(px(1.0));
                pb.move_to(point(px(ox + pad_l), px(y)));
                pb.line_to(point(px(ox + w - pad_r), px(y)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, pal.chart_grid);
                }
            }

            // 25ms dashed spike threshold line
            let y25 = y_of(25.0);
            let mut dx = ox + pad_l;
            while dx < ox + w - pad_r {
                let nx = (dx + 6.0).min(ox + w - pad_r);
                let mut pb = PathBuilder::stroke(px(1.0));
                pb.move_to(point(px(dx), px(y25)));
                pb.line_to(point(px(nx), px(y25)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, pal.spike_line.opacity(0.68));
                }
                dx += 11.0;
            }

            let left_clip = ox + pad_l - 2.0;
            let right_clip = ox + w - pad_r + 2.0;

            // Baseline comparison curve
            if base.len() >= 2 {
                let bpts: Vec<(f32, f32)> = base
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.map(|ms| (x_of(i), y_of(ms))))
                    .filter(|(x, _)| *x >= left_clip - 40.0 && *x <= right_clip + 40.0)
                    .collect();
                let smooth = smooth_curve(&bpts, 5);
                if smooth.len() >= 2 {
                    let mut pb = PathBuilder::stroke(px(1.7));
                    for (idx, &(x, y)) in smooth.iter().enumerate() {
                        let pt = point(px(x.clamp(ox + pad_l, ox + w - pad_r)), px(y));
                        if idx == 0 {
                            pb.move_to(pt);
                        } else {
                            pb.line_to(pt);
                        }
                    }
                    if let Ok(path) = pb.build() {
                        window.paint_path(path, pal.danger.opacity(0.78));
                    }
                }
            }

            // Live smooth waveform + vertical gradient fill
            let raw_pts: Vec<(usize, f32, f32, f64)> = curr
                .iter()
                .enumerate()
                .filter_map(|(i, (_, _, v))| v.map(|ms| (i, x_of(i), y_of(ms), ms)))
                .collect();

            let vis_pts: Vec<(f32, f32)> = raw_pts
                .iter()
                .filter(|(_, x, _, _)| *x >= left_clip - 60.0 && *x <= right_clip + 60.0)
                .map(|(_, x, y, _)| (*x, *y))
                .collect();

            if vis_pts.len() >= 2 {
                let smooth = smooth_curve(&vis_pts, 6);
                let clamped: Vec<(f32, f32)> = smooth
                    .into_iter()
                    .map(|(x, y)| {
                        (
                            x.clamp(ox + pad_l, ox + w - pad_r),
                            y.clamp(oy + pad_t, y_base),
                        )
                    })
                    .collect();

                let fill_top = if pal.is_dark { 0.28 } else { 0.16 };
                let mut area = PathBuilder::fill();
                area.move_to(point(px(clamped[0].0), px(y_base)));
                for &(x, y) in &clamped {
                    area.line_to(point(px(x), px(y)));
                }
                area.line_to(point(px(clamped.last().unwrap().0), px(y_base)));
                area.close();
                if let Ok(path) = area.build() {
                    window.paint_path(
                        path,
                        linear_gradient(
                            180.0,
                            linear_color_stop(pal.wave_from.opacity(fill_top), 0.0),
                            linear_color_stop(pal.wave_to.opacity(0.02), 1.0),
                        ),
                    );
                }

                let mut glow = PathBuilder::stroke(px(4.8));
                let mut line = PathBuilder::stroke(px(2.1));
                for (i, &(x, y)) in clamped.iter().enumerate() {
                    let pt = point(px(x), px(y));
                    if i == 0 {
                        glow.move_to(pt);
                        line.move_to(pt);
                    } else {
                        glow.line_to(pt);
                        line.line_to(pt);
                    }
                }
                if pal.is_dark
                    && let Ok(path) = glow.build()
                {
                    window.paint_path(path, pal.wave_from.opacity(0.18));
                }
                if let Ok(path) = line.build() {
                    window.paint_path(
                        path,
                        linear_gradient(
                            90.0,
                            linear_color_stop(pal.wave_from, 0.0),
                            linear_color_stop(pal.wave_to, 1.0),
                        ),
                    );
                }
            }

            // Sample dots & loss bars within visible window
            for (i, (_, _, v)) in curr.iter().enumerate() {
                let x = x_of(i);
                if x < ox + pad_l - 1.0 || x > ox + w - pad_r + 1.0 {
                    continue;
                }
                match v {
                    Some(ms) => {
                        let y = y_of(*ms);
                        let dot_col = if *ms >= 25.0 {
                            pal.warning
                        } else {
                            pal.wave_to
                        };
                        window.paint_quad(quad(
                            Bounds::new(point(px(x - 2.5), px(y - 2.5)), size(px(5.0), px(5.0))),
                            px(2.5),
                            dot_col,
                            px(0.0),
                            gpui_kit::transparent_black(),
                            gpui_kit::BorderStyle::Solid,
                        ));
                    }
                    None => {
                        window.paint_quad(quad(
                            Bounds::new(
                                point(px(x - 1.0), px(oy + pad_t)),
                                size(px(2.0), px(plot_h)),
                            ),
                            px(1.0),
                            pal.danger.opacity(0.75),
                            px(0.0),
                            gpui_kit::transparent_black(),
                            gpui_kit::BorderStyle::Solid,
                        ));
                    }
                }
            }

            // Interactive hover crosshair + crisp focus ring
            if let Some(hx) = hover_x
                && !curr.is_empty()
            {
                let data_norm = vis_start + hx * (vis_end - vis_start);
                let idx = ((data_norm * (slots - 1) as f32).round() as usize).min(curr.len() - 1);
                let cx = x_of(idx).clamp(ox + pad_l, ox + w - pad_r);

                let mut ch = PathBuilder::stroke(px(1.0));
                ch.move_to(point(px(cx), px(oy + pad_t)));
                ch.line_to(point(px(cx), px(y_base)));
                if let Ok(path) = ch.build() {
                    window.paint_path(path, pal.fg.opacity(0.32));
                }

                if let Some(ms) = curr[idx].2 {
                    let cy = y_of(ms);
                    window.paint_quad(quad(
                        Bounds::new(point(px(cx - 5.5), px(cy - 5.5)), size(px(11.0), px(11.0))),
                        px(5.5),
                        pal.wave_to.opacity(0.24),
                        px(1.5),
                        pal.wave_to,
                        gpui_kit::BorderStyle::Solid,
                    ));
                }
            }
        },
    )
    .size_full();

    div()
        .relative()
        .w_full()
        .h(px(height))
        .rounded_lg()
        .bg(pal.well_bg)
        .border_1()
        .border_color(pal.border)
        .overflow_hidden()
        .child(plot)
        .child(
            div()
                .absolute()
                .left(px(6.0))
                .top(px(10.0))
                .bottom(px(18.0))
                .flex()
                .flex_col()
                .justify_between()
                .font_family(mono_font.clone())
                .text_size(px(10.0))
                .text_color(pal.fg_muted)
                .child(format!("{max_ms:.0}ms"))
                .child(format!("{:.0}ms", max_ms / 2.0))
                .child("0ms"),
        )
        .child(
            div()
                .absolute()
                .right(px(12.0))
                .top(px(6.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .text_size(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .text_color(pal.spike_line)
                        .child(div().w(px(8.0)).h(px(1.5)).bg(pal.spike_line))
                        .child("25ms 毛刺线"),
                )
                .when(state.zoom > 1.01, |el| {
                    el.child(
                        div()
                            .px(px(6.0))
                            .py(px(1.0))
                            .rounded_full()
                            .bg(pal.primary.opacity(0.16))
                            .border_1()
                            .border_color(pal.primary.opacity(0.35))
                            .font_family(mono_font.clone())
                            .text_color(pal.primary)
                            .child(format!("缩放 {zoom_tag} · 拖拽平移")),
                    )
                }),
        )
        .when_some(hovered_info, |el, (title, val, base_delta)| {
            el.child(
                div()
                    .absolute()
                    .left(px(52.0))
                    .top(px(8.0))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded_md()
                    .bg(pal.hud_bg)
                    .border_1()
                    .border_color(pal.border_strong)
                    .shadow_md()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .font_family(mono_font.clone())
                    .text_size(px(11.0))
                    .child(div().text_color(pal.fg_muted).child(title))
                    .child(
                        div()
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.wave_to)
                            .child(val),
                    )
                    .when_some(base_delta, |el, bd| {
                        el.child(div().text_color(pal.fg_muted).child(bd))
                    }),
            )
        })
        .when(is_empty, |el| {
            el.child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(pal.fg_muted)
                    .child("等待网关 Ping 数据…"),
            )
        })
        .child(
            div()
                .absolute()
                .left(px(44.0))
                .right(px(12.0))
                .bottom(px(4.0))
                .flex()
                .items_center()
                .justify_between()
                .text_size(px(10.0))
                .text_color(pal.fg_muted)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .child(div().w(px(7.0)).h(px(7.0)).rounded_full().bg(pal.wave_from))
                                .child("实时网关延迟"),
                        )
                        .when(has_base, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div().w(px(7.0)).h(px(7.0)).rounded_full().bg(pal.danger),
                                    )
                                    .child("优化前基准"),
                            )
                        }),
                )
                .child("悬停读数 · ⌘+滚轮缩放 · 双击重置"),
        )
}

/// Interactive Zoomable & Hoverable 5GHz Wi-Fi Spectrum Chart with smooth super-Gaussian lobes.
pub fn wifi_5g_spectrum_chart(
    aps: &[NearbyAp],
    current_ch: i32,
    current_width: u32,
    current_rssi: i32,
    recommended_ch: i32,
    state: &ChartInteraction,
    mono_font: SharedString,
    pal: UiPalette,
) -> impl IntoElement {
    let aps_5g: Vec<NearbyAp> = aps
        .iter()
        .filter(|a| a.band == WifiBand::Band5GHz)
        .cloned()
        .collect();
    let empty_hint = aps_5g.is_empty() && !(36..=165).contains(&current_ch);
    let (vis_start, vis_end) = state.visible_range();
    let hover_x = state.hover_x;
    let bounds_cell = Rc::clone(&state.bounds);

    let norm_to_ch = |u: f32| -> Option<i32> {
        if u <= 0.54 {
            Some((32.0 + (u / 0.54) * 36.0).round() as i32)
        } else if u >= 0.60 {
            Some((145.0 + ((u - 0.60) / 0.40) * 24.0).round() as i32)
        } else {
            None
        }
    };

    let hovered_ch: Option<i32> = hover_x.and_then(|hx| {
        let u = vis_start + hx * (vis_end - vis_start);
        norm_to_ch(u)
    });

    let hovered_hud: Option<(String, String)> = hovered_ch.map(|ch| {
        let mut hits: Vec<String> = aps_5g
            .iter()
            .filter(|ap| {
                let half = match ap.width_mhz {
                    160 => 14,
                    80 => 6,
                    40 => 3,
                    _ => 2,
                };
                (ap.channel - ch).abs() <= half
            })
            .take(3)
            .map(|ap| format!("{} ({}dBm)", ap.ssid, ap.rssi_dbm))
            .collect();
        if hits.is_empty() && (36..=165).contains(&current_ch) && (current_ch - ch).abs() <= 6 {
            hits.push(format!("本机当前连接 ({current_rssi}dBm)"));
        }
        let zone = if (52..=64).contains(&ch) {
            "DFS 雷达"
        } else if (149..=165).contains(&ch) {
            "黄金非 DFS"
        } else {
            "低频非 DFS"
        };
        let detail = if hits.is_empty() {
            "当前信道空旷 · 无邻居重叠".to_string()
        } else {
            hits.join(" · ")
        };
        (format!("Ch {ch} · {zone}"), detail)
    });

    let aps_draw = aps_5g.clone();
    let plot = canvas(
        move |bounds, _, _| {
            bounds_cell.set(bounds);
        },
        move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx: &mut App| {
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            if w <= 20.0 || h <= 20.0 {
                return;
            }
            let ox: f32 = bounds.origin.x.into();
            let oy: f32 = bounds.origin.y.into();
            let pad_l = 42.0f32;
            let pad_r = 14.0f32;
            let pad_t = 26.0f32;
            let pad_b = 26.0f32;
            let plot_w = (w - pad_l - pad_r).max(1.0);
            let plot_h = (h - pad_t - pad_b).max(1.0);
            let y_base = oy + pad_t + plot_h;
            let x_min = ox + pad_l;
            let x_max = ox + w - pad_r;

            let ch_to_norm = |ch: f32| -> Option<f32> {
                if (32.0..=68.0).contains(&ch) {
                    Some(((ch - 32.0) / 36.0) * 0.54)
                } else if (145.0..=169.0).contains(&ch) {
                    Some(0.60 + ((ch - 145.0) / 24.0) * 0.40)
                } else {
                    None
                }
            };
            let ch_to_x = |ch: f32| -> Option<f32> {
                let u = ch_to_norm(ch)?;
                let v = (u - vis_start) / (vis_end - vis_start).max(1e-4);
                Some(x_min + v * plot_w)
            };
            let rssi_to_y = |rssi: i32| -> f32 {
                let norm = ((rssi as f32 + 95.0) / 65.0).clamp(0.0, 1.0);
                oy + pad_t + plot_h * (1.0 - norm)
            };

            // DFS zone shading
            if let (Some(x0), Some(x1)) = (ch_to_x(50.0), ch_to_x(66.0)) {
                let c0 = x0.clamp(x_min, x_max);
                let c1 = x1.clamp(x_min, x_max);
                if c1 > c0 + 1.0 {
                    window.paint_quad(quad(
                        Bounds::new(point(px(c0), px(oy + pad_t)), size(px(c1 - c0), px(plot_h))),
                        px(0.0),
                        pal.warning.opacity(if pal.is_dark { 0.08 } else { 0.11 }),
                        px(0.0),
                        gpui_kit::transparent_black(),
                        gpui_kit::BorderStyle::Solid,
                    ));
                }
            }

            // Golden high band shading
            if let (Some(x0), Some(x1)) = (ch_to_x(147.0), ch_to_x(167.0)) {
                let c0 = x0.clamp(x_min, x_max);
                let c1 = x1.clamp(x_min, x_max);
                if c1 > c0 + 1.0 {
                    window.paint_quad(quad(
                        Bounds::new(point(px(c0), px(oy + pad_t)), size(px(c1 - c0), px(plot_h))),
                        px(0.0),
                        pal.success.opacity(if pal.is_dark { 0.07 } else { 0.09 }),
                        px(0.0),
                        gpui_kit::transparent_black(),
                        gpui_kit::BorderStyle::Solid,
                    ));
                }
            }

            // Horizontal dBm gridlines
            for dbm in [-90, -70, -50, -35] {
                let y = rssi_to_y(dbm);
                let mut pb = PathBuilder::stroke(px(1.0));
                pb.move_to(point(px(x_min), px(y)));
                pb.line_to(point(px(x_max), px(y)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, pal.chart_grid);
                }
            }

            let paint_lobe = |window: &mut Window,
                              ch: i32,
                              width_mhz: u32,
                              rssi: i32,
                              color: Hsla,
                              highlighted: bool| {
                let half_ch = match width_mhz {
                    160 => 14.0f32,
                    80 => 6.0,
                    40 => 3.0,
                    _ => 1.8,
                };
                let Some(cx) = ch_to_x(ch as f32) else {
                    return;
                };
                let x_l = ch_to_x(ch as f32 - half_ch).unwrap_or(cx - 20.0);
                let x_r = ch_to_x(ch as f32 + half_ch).unwrap_or(cx + 20.0);
                if x_r < x_min || x_l > x_max {
                    return;
                }
                let y_top = rssi_to_y(rssi);
                let span = (x_r - x_l).max(6.0);

                let steps = 28usize;
                let mut curve = Vec::with_capacity(steps + 1);
                for s in 0..=steps {
                    let t = (s as f32 / steps as f32) * 2.0 - 1.0;
                    let x = (x_l + (t + 1.0) * 0.5 * span).clamp(x_min, x_max);
                    let shape = (-(t.abs() / 0.80).powi(6)).exp();
                    let y = y_base - (y_base - y_top) * shape;
                    curve.push((x, y));
                }

                let top_alpha = if highlighted {
                    if pal.is_dark { 0.42 } else { 0.28 }
                } else if pal.is_dark {
                    0.24
                } else {
                    0.18
                };

                let mut fill = PathBuilder::fill();
                fill.move_to(point(px(curve[0].0), px(y_base)));
                for &(x, y) in &curve {
                    fill.line_to(point(px(x), px(y)));
                }
                fill.line_to(point(px(curve.last().unwrap().0), px(y_base)));
                fill.close();
                if let Ok(path) = fill.build() {
                    window.paint_path(
                        path,
                        linear_gradient(
                            180.0,
                            linear_color_stop(color.opacity(top_alpha), 0.0),
                            linear_color_stop(color.opacity(0.02), 1.0),
                        ),
                    );
                }

                let mut stroke = PathBuilder::stroke(px(if highlighted { 2.5 } else { 1.7 }));
                for (idx, &(x, y)) in curve.iter().enumerate() {
                    let pt = point(px(x), px(y));
                    if idx == 0 {
                        stroke.move_to(pt);
                    } else {
                        stroke.line_to(pt);
                    }
                }
                if let Ok(path) = stroke.build() {
                    window.paint_path(path, color);
                }
            };

            let colors = pal.spectrum_neighbors;

            for (i, ap) in aps_draw.iter().enumerate() {
                if !ap.is_current {
                    let is_hov = hovered_ch.is_some_and(|hc| (ap.channel - hc).abs() <= 4);
                    paint_lobe(
                        window,
                        ap.channel,
                        ap.width_mhz,
                        ap.rssi_dbm,
                        colors[i % colors.len()],
                        is_hov,
                    );
                }
            }

            if (36..=165).contains(&current_ch) && current_rssi < 0 {
                paint_lobe(
                    window,
                    current_ch,
                    current_width.max(20),
                    current_rssi,
                    pal.primary,
                    true,
                );
            }

            // Recommended channel dashed vertical line
            if let Some(rx) = ch_to_x(recommended_ch as f32)
                && rx >= x_min
                && rx <= x_max
            {
                let mut dy = oy + pad_t;
                while dy < y_base {
                    let ny = (dy + 5.0).min(y_base);
                    let mut pb = PathBuilder::stroke(px(1.8));
                    pb.move_to(point(px(rx), px(dy)));
                    pb.line_to(point(px(rx), px(ny)));
                    if let Ok(path) = pb.build() {
                        window.paint_path(path, pal.success);
                    }
                    dy += 9.0;
                }
            }

            // Hover crosshair
            if let Some(hx) = hover_x {
                let cx = x_min + hx * plot_w;
                let mut pb = PathBuilder::stroke(px(1.0));
                pb.move_to(point(px(cx), px(oy + pad_t)));
                pb.line_to(point(px(cx), px(y_base)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, pal.fg.opacity(0.35));
                }
            }
        },
    )
    .size_full();

    let all_ticks = [36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165];
    let visible_ticks: Vec<String> = all_ticks
        .into_iter()
        .filter(|&ch| {
            let u = if ch <= 64 {
                ((ch as f32 - 32.0) / 36.0) * 0.54
            } else {
                0.60 + ((ch as f32 - 145.0) / 24.0) * 0.40
            };
            u >= vis_start - 0.02 && u <= vis_end + 0.02
        })
        .map(|c| c.to_string())
        .collect();

    div()
        .relative()
        .w_full()
        .h(px(230.0))
        .rounded_lg()
        .bg(pal.well_bg)
        .border_1()
        .border_color(pal.border)
        .overflow_hidden()
        .child(plot)
        .child(
            div()
                .absolute()
                .left(px(6.0))
                .top(px(22.0))
                .bottom(px(24.0))
                .flex()
                .flex_col()
                .justify_between()
                .font_family(mono_font.clone())
                .text_size(px(10.0))
                .text_color(pal.fg_muted)
                .child("-35")
                .child("-55")
                .child("-75")
                .child("-90"),
        )
        .child(
            div()
                .absolute()
                .left(px(46.0))
                .right(px(14.0))
                .top(px(5.0))
                .flex()
                .justify_between()
                .text_size(px(10.0))
                .child(
                    div()
                        .text_color(pal.warning)
                        .child("低频 36–64（含 DFS 雷达区）"),
                )
                .child(div().text_color(pal.success).child(format!(
                    "高频 149–165 非 DFS（推荐 Ch{recommended_ch} · {:.1}×）",
                    state.zoom
                ))),
        )
        .when_some(hovered_hud, |el, (ch_lbl, detail)| {
            el.child(
                div()
                    .absolute()
                    .left(px(50.0))
                    .top(px(26.0))
                    .max_w(px(460.0))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded_md()
                    .bg(pal.hud_bg)
                    .border_1()
                    .border_color(pal.border_strong)
                    .shadow_md()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .text_size(px(11.0))
                    .child(
                        div()
                            .font_family(mono_font.clone())
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.primary)
                            .whitespace_nowrap()
                            .child(ch_lbl),
                    )
                    .child(div().min_w_0().truncate().text_color(pal.fg).child(detail)),
            )
        })
        .child(
            div()
                .absolute()
                .left(px(44.0))
                .right(px(14.0))
                .bottom(px(5.0))
                .flex()
                .justify_between()
                .font_family(mono_font)
                .text_size(px(10.0))
                .text_color(pal.fg_muted)
                .children(visible_ticks.into_iter().map(|c| div().child(c))),
        )
        .when(empty_hint, |el| {
            el.child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(pal.fg_muted)
                    .child("点击「扫描频谱」采集周边 5GHz 信道占用"),
            )
        })
}

/// Interactive Zoomable & Hoverable 24h Latency Trend Waveform Chart.
pub fn history_trend_chart(
    points: &[HistoryPoint],
    state: &ChartInteraction,
    mono_font: SharedString,
    pal: UiPalette,
) -> impl IntoElement {
    let data: Vec<(Option<f64>, Option<f64>, u8, String)> = points
        .iter()
        .map(|pt| {
            (
                pt.gw_avg_ms,
                pt.wan_ms,
                pt.health_score,
                pt.timestamp.format("%H:%M:%S").to_string(),
            )
        })
        .collect();
    let (vis_start, vis_end) = state.visible_range();
    let hover_x = state.hover_x;
    let bounds_cell = Rc::clone(&state.bounds);

    let mut max_ms = 50.0f64;
    for (gw, wan, _, _) in &data {
        if let Some(v) = gw {
            max_ms = max_ms.max(*v);
        }
        if let Some(v) = wan {
            max_ms = max_ms.max(*v);
        }
    }
    max_ms = (max_ms * 1.15).ceil();

    let too_few = data.len() < 2;
    let hovered_info: Option<(String, String, String)> = if !too_few {
        hover_x.map(|hx| {
            let u = vis_start + hx * (vis_end - vis_start);
            let idx = ((u * (data.len() - 1) as f32).round() as usize).min(data.len() - 1);
            let (gw, wan, score, ts) = &data[idx];
            (
                ts.clone(),
                format!(
                    "网关 {} · 公网 {}",
                    gw.map(|v| format!("{v:.1}ms"))
                        .unwrap_or_else(|| "--".into()),
                    wan.map(|v| format!("{v:.1}ms"))
                        .unwrap_or_else(|| "--".into()),
                ),
                format!("健康分 {score}"),
            )
        })
    } else {
        None
    };

    let idx_at = |u: f32| -> usize {
        if data.is_empty() {
            0
        } else {
            ((u * (data.len() - 1) as f32).round() as usize).min(data.len() - 1)
        }
    };
    let start_t = data
        .get(idx_at(vis_start))
        .map(|d| d.3[..5].to_string())
        .unwrap_or_default();
    let mid_t = data
        .get(idx_at((vis_start + vis_end) * 0.5))
        .map(|d| d.3[..5].to_string())
        .unwrap_or_default();
    let end_t = data
        .get(idx_at(vis_end))
        .map(|d| d.3[..5].to_string())
        .unwrap_or_default();

    let plot = canvas(
        move |bounds, _, _| {
            bounds_cell.set(bounds);
        },
        move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx: &mut App| {
            if data.len() < 2 {
                return;
            }
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let ox: f32 = bounds.origin.x.into();
            let oy: f32 = bounds.origin.y.into();
            let pad_l = 44.0f32;
            let pad_r = 12.0f32;
            let pad_t = 14.0f32;
            let pad_b = 22.0f32;
            let plot_w = (w - pad_l - pad_r).max(1.0);
            let plot_h = (h - pad_t - pad_b).max(1.0);
            let x_min = ox + pad_l;
            let x_max = ox + w - pad_r;
            let y_base = oy + pad_t + plot_h;

            let x_of = |i: usize| {
                let u = i as f32 / (data.len() - 1) as f32;
                let v = (u - vis_start) / (vis_end - vis_start).max(1e-4);
                x_min + plot_w * v
            };
            let y_of = |ms: f64| oy + pad_t + plot_h * (1.0 - (ms / max_ms).clamp(0.0, 1.0) as f32);

            for frac in [0.0, 0.5, 1.0] {
                let y = y_of(max_ms * frac);
                let mut pb = PathBuilder::stroke(px(1.0));
                pb.move_to(point(px(x_min), px(y)));
                pb.line_to(point(px(x_max), px(y)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, pal.chart_grid);
                }
            }

            // WAN line
            let wan_pts: Vec<(f32, f32)> = data
                .iter()
                .enumerate()
                .filter_map(|(i, d)| d.1.map(|v| (x_of(i), y_of(v))))
                .filter(|(x, _)| *x >= x_min - 40.0 && *x <= x_max + 40.0)
                .collect();
            if wan_pts.len() >= 2 {
                let sm = smooth_curve(&wan_pts, 4);
                let mut wan_pb = PathBuilder::stroke(px(1.8));
                for (i, &(x, y)) in sm.iter().enumerate() {
                    let pt = point(px(x.clamp(x_min, x_max)), px(y.clamp(oy + pad_t, y_base)));
                    if i == 0 {
                        wan_pb.move_to(pt);
                    } else {
                        wan_pb.line_to(pt);
                    }
                }
                if let Ok(path) = wan_pb.build() {
                    window.paint_path(path, pal.trend_wan);
                }
            }

            // Gateway smooth gradient waveform
            let gw_pts: Vec<(f32, f32)> = data
                .iter()
                .enumerate()
                .filter_map(|(i, d)| d.0.map(|v| (x_of(i), y_of(v))))
                .filter(|(x, _)| *x >= x_min - 40.0 && *x <= x_max + 40.0)
                .collect();
            if gw_pts.len() >= 2 {
                let sm: Vec<(f32, f32)> = smooth_curve(&gw_pts, 5)
                    .into_iter()
                    .map(|(x, y)| (x.clamp(x_min, x_max), y.clamp(oy + pad_t, y_base)))
                    .collect();

                let fill_top = if pal.is_dark { 0.26 } else { 0.16 };
                let mut area = PathBuilder::fill();
                area.move_to(point(px(sm[0].0), px(y_base)));
                for &(x, y) in &sm {
                    area.line_to(point(px(x), px(y)));
                }
                area.line_to(point(px(sm.last().unwrap().0), px(y_base)));
                area.close();
                if let Ok(path) = area.build() {
                    window.paint_path(
                        path,
                        linear_gradient(
                            180.0,
                            linear_color_stop(pal.trend_gw.opacity(fill_top), 0.0),
                            linear_color_stop(pal.trend_gw.opacity(0.02), 1.0),
                        ),
                    );
                }

                let mut gw_pb = PathBuilder::stroke(px(2.1));
                for (i, &(x, y)) in sm.iter().enumerate() {
                    let pt = point(px(x), px(y));
                    if i == 0 {
                        gw_pb.move_to(pt);
                    } else {
                        gw_pb.line_to(pt);
                    }
                }
                if let Ok(path) = gw_pb.build() {
                    window.paint_path(path, pal.trend_gw);
                }
            }

            // Hover crosshair + dual focus dots
            if let Some(hx) = hover_x {
                let u = vis_start + hx * (vis_end - vis_start);
                let idx = ((u * (data.len() - 1) as f32).round() as usize).min(data.len() - 1);
                let cx = x_of(idx).clamp(x_min, x_max);
                let mut ch = PathBuilder::stroke(px(1.0));
                ch.move_to(point(px(cx), px(oy + pad_t)));
                ch.line_to(point(px(cx), px(y_base)));
                if let Ok(path) = ch.build() {
                    window.paint_path(path, pal.fg.opacity(0.32));
                }
                if let Some(gw) = data[idx].0 {
                    let cy = y_of(gw);
                    window.paint_quad(quad(
                        Bounds::new(point(px(cx - 4.5), px(cy - 4.5)), size(px(9.0), px(9.0))),
                        px(4.5),
                        pal.trend_gw.opacity(0.25),
                        px(1.5),
                        pal.trend_gw,
                        gpui_kit::BorderStyle::Solid,
                    ));
                }
                if let Some(wan) = data[idx].1 {
                    let cy = y_of(wan);
                    window.paint_quad(quad(
                        Bounds::new(point(px(cx - 4.5), px(cy - 4.5)), size(px(9.0), px(9.0))),
                        px(4.5),
                        pal.trend_wan.opacity(0.25),
                        px(1.5),
                        pal.trend_wan,
                        gpui_kit::BorderStyle::Solid,
                    ));
                }
            }
        },
    )
    .size_full();

    div()
        .relative()
        .w_full()
        .h(px(178.0))
        .rounded_lg()
        .bg(pal.well_bg)
        .border_1()
        .border_color(pal.border)
        .overflow_hidden()
        .child(plot)
        .child(
            div()
                .absolute()
                .left(px(6.0))
                .top(px(8.0))
                .bottom(px(20.0))
                .flex()
                .flex_col()
                .justify_between()
                .font_family(mono_font.clone())
                .text_size(px(10.0))
                .text_color(pal.fg_muted)
                .child(format!("{max_ms:.0}ms"))
                .child(format!("{:.0}ms", max_ms / 2.0))
                .child("0ms"),
        )
        .when_some(hovered_info, |el, (ts, lat, score)| {
            el.child(
                div()
                    .absolute()
                    .left(px(50.0))
                    .top(px(8.0))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded_md()
                    .bg(pal.hud_bg)
                    .border_1()
                    .border_color(pal.border_strong)
                    .shadow_md()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .font_family(mono_font.clone())
                    .text_size(px(11.0))
                    .child(div().text_color(pal.fg_muted).child(ts))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(lat),
                    )
                    .child(div().text_color(pal.success).child(score)),
            )
        })
        .when(too_few, |el| {
            el.child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(pal.fg_muted)
                    .child(
                        "每 30 秒自动归档至本地 data/history.jsonl，持续运行将自动绘制趋势曲线…",
                    ),
            )
        })
        .when(!too_few, |el| {
            el.child(
                div()
                    .absolute()
                    .left(px(44.0))
                    .right(px(12.0))
                    .bottom(px(4.0))
                    .flex()
                    .justify_between()
                    .font_family(mono_font)
                    .text_size(px(10.0))
                    .text_color(pal.fg_muted)
                    .child(start_t)
                    .child(mid_t)
                    .child(end_t),
            )
        })
}

/// 28-bar sleek domain uptime timeline strip.
pub fn domain_uptime_strip(
    samples: &VecDeque<DomainProbeRecord>,
    pal: UiPalette,
) -> impl IntoElement {
    let tail: Vec<(bool, Option<f64>)> = samples
        .iter()
        .rev()
        .take(28)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| (s.ok, s.latency_ms))
        .collect();
    let slots = 28usize;
    let offset = slots.saturating_sub(tail.len());
    let empty_slot = if pal.is_dark {
        pal.border.alpha(0.36)
    } else {
        pal.border.alpha(0.28)
    };

    div()
        .w_full()
        .h(px(16.0))
        .flex()
        .gap(px(2.5))
        .items_center()
        .children((0..slots).map(|i| {
            let color = if i < offset {
                empty_slot
            } else {
                let (ok, lat) = tail[i - offset];
                if !ok {
                    pal.danger
                } else if lat.unwrap_or(0.0) >= 1200.0 {
                    pal.warning
                } else {
                    pal.success
                }
            };
            div().flex_1().h(px(13.0)).rounded(px(2.5)).bg(color)
        }))
}

/// Sleek semantic DNS latency bar.
pub fn dns_latency_bar(rtt_ms: Option<f64>, max_ms: f64, pal: UiPalette) -> impl IntoElement {
    let track = if pal.is_dark {
        pal.well_bg
    } else {
        pal.border_subtle
    };
    let (pct, color) = match rtt_ms {
        Some(ms) => {
            let p = (ms / max_ms.max(20.0)).clamp(0.05, 1.0) as f32;
            let c = if ms < 25.0 {
                pal.success
            } else if ms < 60.0 {
                pal.warning
            } else {
                pal.danger
            };
            (p, c)
        }
        None => (0.0, track),
    };

    div()
        .w_full()
        .h(px(6.0))
        .rounded_full()
        .bg(track)
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(gpui_kit::relative(pct))
                .rounded_full()
                .bg(color),
        )
}
