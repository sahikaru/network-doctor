use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::OnceLock;

use gpui_kit::base::{h_flex, v_flex};
use gpui_kit::{
    App, Bounds, FontWeight, Hsla, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent,
    PathBuilder, Pixels, Point, ScrollDelta, ScrollEvent, SharedString, Window, canvas, div,
    linear_color_stop, linear_gradient, point, prelude::*, px, quad, relative, rgb, size,
};

use crate::collectors::route::is_hop_physically_bogus;
use crate::model::{
    DomainProbeRecord, HistoryPoint, NearbyAp, PingSample, RouteHop, RouteTarget,
    RouteTopologyReport, ServiceRouteSummary, Severity, WifiBand,
};
use crate::ui::theme::UiPalette;

/// 2D zoom & pan viewport controller for the interactive Pacific global routing map.
#[derive(Debug, Clone)]
pub struct MapViewport {
    /// True = cropped Pacific-core view (80E..66W, 3x East Asia/US space); false = full 360 world view.
    pub pacific_core: bool,
    /// Zoom factor in `[1.0, 6.0]`.
    pub zoom: f32,
    /// Normalized viewport center X in `[0.0, 1.0]`.
    pub cx: f32,
    /// Normalized viewport center Y in `[0.0, 1.0]`.
    pub cy: f32,
    /// Drag anchor `(start_px_x, start_px_y, start_cx, start_cy)`.
    pub drag_anchor: Option<(f32, f32, f32, f32)>,
    /// Last painted canvas bounds (window coordinates).
    pub bounds: Rc<Cell<Bounds<Pixels>>>,
}

impl Default for MapViewport {
    fn default() -> Self {
        Self {
            pacific_core: true,
            zoom: 1.0,
            cx: 0.5,
            cy: 0.5,
            drag_anchor: None,
            bounds: Rc::new(Cell::new(Bounds::default())),
        }
    }
}

impl MapViewport {
    pub fn clamp(&mut self) {
        self.zoom = self.zoom.clamp(1.0, 6.0);
        let half = 0.5 / self.zoom;
        self.cx = self.cx.clamp(half, (1.0 - half).max(half));
        self.cy = self.cy.clamp(half, (1.0 - half).max(half));
    }

    pub fn reset(&mut self) {
        self.zoom = 1.0;
        self.cx = 0.5;
        self.cy = 0.5;
        self.drag_anchor = None;
    }

    pub fn set_mode(&mut self, pacific_core: bool) {
        self.pacific_core = pacific_core;
        self.reset();
    }

    pub fn focus_point(&mut self, nx: f32, ny: f32, zoom: f32) {
        self.zoom = zoom.clamp(1.0, 6.0);
        self.cx = nx;
        self.cy = ny;
        self.drag_anchor = None;
        self.clamp();
    }

    pub fn focus_pair(&mut self, a: (f32, f32), b: (f32, f32)) {
        let dx = (a.0 - b.0).abs();
        let dy = (a.1 - b.1).abs();
        let span = (dx * 1.65).max(dy * 1.9).max(0.22);
        self.zoom = (0.9 / span).clamp(1.2, 3.4);
        self.cx = (a.0 + b.0) * 0.5;
        self.cy = (a.1 + b.1) * 0.5;
        self.drag_anchor = None;
        self.clamp();
    }

    pub fn zoom_by(&mut self, factor: f32, anchor_x: f32, anchor_y: f32) {
        let prev = self.zoom.clamp(1.0, 6.0);
        let next = (prev * factor).clamp(1.0, 6.0);
        if (next - prev).abs() < 1e-4 {
            return;
        }
        let ax = anchor_x.clamp(0.0, 1.0);
        let ay = anchor_y.clamp(0.0, 1.0);
        let wx = self.cx + (ax - 0.5) / prev;
        let wy = self.cy + (ay - 0.5) / prev;
        self.zoom = next;
        self.cx = wx - (ax - 0.5) / next;
        self.cy = wy - (ay - 0.5) / next;
        self.clamp();
    }

    pub fn world_to_screen(&self, nx: f32, ny: f32) -> (f32, f32) {
        let z = self.zoom.clamp(1.0, 6.0);
        let sx = (nx - self.cx) * z + 0.5;
        let sy = (ny - self.cy) * z + 0.5;
        (sx, sy)
    }

    fn norm_pos(&self, pos: Point<Pixels>) -> Option<(f32, f32)> {
        let b = self.bounds.get();
        let w: f32 = b.size.width.into();
        let h: f32 = b.size.height.into();
        if w <= 10.0 || h <= 10.0 {
            return None;
        }
        let ox: f32 = b.origin.x.into();
        let oy: f32 = b.origin.y.into();
        let px_x: f32 = pos.x.into();
        let px_y: f32 = pos.y.into();
        if px_x < ox || px_x > ox + w || px_y < oy || px_y > oy + h {
            return None;
        }
        Some((
            ((px_x - ox) / w).clamp(0.0, 1.0),
            ((px_y - oy) / h).clamp(0.0, 1.0),
        ))
    }

    pub fn on_mouse_down(&mut self, ev: &MouseDownEvent) -> bool {
        if ev.click_count >= 2 {
            self.reset();
            return true;
        }
        self.drag_anchor = Some((ev.position.x.into(), ev.position.y.into(), self.cx, self.cy));
        false
    }

    pub fn on_mouse_move(&mut self, ev: &MouseMoveEvent) -> bool {
        if ev.pressed_button != Some(MouseButton::Left) {
            self.drag_anchor = None;
            return false;
        }
        let Some((sx, sy, scx, scy)) = self.drag_anchor else {
            return false;
        };
        let b = self.bounds.get();
        let w = f32::from(b.size.width).max(1.0);
        let h = f32::from(b.size.height).max(1.0);
        let cur_x: f32 = ev.position.x.into();
        let cur_y: f32 = ev.position.y.into();
        let dx = (cur_x - sx) / w / self.zoom.clamp(1.0, 6.0);
        let dy = (cur_y - sy) / h / self.zoom.clamp(1.0, 6.0);
        let prev = (self.cx, self.cy);
        self.cx = scx - dx;
        self.cy = scy - dy;
        self.clamp();
        (self.cx - prev.0).abs() > 1e-4 || (self.cy - prev.1).abs() > 1e-4
    }

    pub fn on_scroll(&mut self, ev: &ScrollEvent) -> bool {
        let Some((ax, ay)) = self.norm_pos(ev.position) else {
            return false;
        };
        let (dx, dy) = match ev.delta {
            ScrollDelta::Pixels(p) => (f32::from(p.x), f32::from(p.y)),
            ScrollDelta::Lines(p) => (p.x * 24.0, p.y * 24.0),
        };
        if (ev.modifiers.platform || ev.modifiers.control || ev.modifiers.alt) && dy.abs() > 0.5 {
            let factor = if dy > 0.0 { 1.18 } else { 1.0 / 1.18 };
            self.zoom_by(factor, ax, ay);
            return true;
        }
        if self.zoom > 1.01 && (dx.abs() > 1.0 || dy.abs() > 1.0) {
            let b = self.bounds.get();
            let w = f32::from(b.size.width).max(1.0);
            let h = f32::from(b.size.height).max(1.0);
            self.cx -= (dx / w) / self.zoom;
            self.cy -= (dy / h) / self.zoom;
            self.clamp();
            return true;
        }
        false
    }
}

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

/// 64×26 Pacific-centered world landmass dot-matrix bitmask (lon -15°..345°, lat 66°..-51.5°).
/// Places Asia/HK/Tokyo/Singapore on left-center, Pacific Ocean in the middle, and Americas on the right.
const WORLD_DOT_MATRIX: [u64; 26] = [
    0x3C07_FF00_1FFF_FF00,
    0x041F_FF80_FFFF_FF80,
    0x003F_FC00_7FFF_FFC4,
    0x00FF_F000_0FFF_FFF4,
    0x00FF_E000_07FF_FFF0,
    0x007F_E000_17FF_FFF8,
    0x003F_E000_0BFF_FF80,
    0x001F_C000_01FF_F870,
    0x001F_8000_00FF_E1F8,
    0x0003_0000_00FF_83FC,
    0x0003_0000_0037_03FE,
    0x0004_0000_0122_07FE,
    0x00E0_0000_0022_0FFE,
    0x03E0_0000_0020_0FFC,
    0x07E0_0000_00C0_07E0,
    0x0FE0_0000_00C0_07E0,
    0x1FE0_0000_0000_03E0,
    0x1FC0_0000_0C00_03E0,
    0x0F80_0000_1F00_03C0,
    0x0FC0_0000_3F80_01C0,
    0x07C0_0000_3F00_00C0,
    0x03C0_0000_3F00_0000,
    0x01C0_0004_2000_0000,
    0x00C0_0002_0000_0000,
    0x00C0_0000_0000_0000,
    0x0000_0000_0000_0000,
];

/// Check whether `(lat, lon)` sits within the 3x zoomed Pacific-core framing (East Asia -> Americas).
pub(crate) fn is_in_pacific_core(lat: f64, lon: f64) -> bool {
    let mut wl = lon % 360.0;
    if wl < 0.0 {
        wl += 360.0;
    }
    (78.0..=296.0).contains(&wl) && (-14.0..=60.0).contains(&lat)
}

/// Project `(lat, lon)` onto normalized `[0.0, 1.0] × [0.0, 1.0]` space in either
/// high-density Pacific-core mode (80E..66W, 58N..-12S) or full 360-degree world mode.
pub(crate) fn project_map(lat: f64, lon: f64, pacific_core: bool) -> (f32, f32) {
    if pacific_core {
        let mut wl = lon % 360.0;
        if wl < 0.0 {
            wl += 360.0;
        }
        let clamped_lat = lat.clamp(-12.0, 58.0);
        let nx = ((wl - 80.0) / 214.0).clamp(0.02, 0.98) as f32;
        let ny = ((58.0 - clamped_lat) / 70.0).clamp(0.04, 0.96) as f32;
        return (nx, ny);
    }
    project_pacific(lat, lon)
}

/// Project `(lat, lon)` onto normalized `[0.0, 1.0] × [0.0, 1.0]` full-world Pacific-centered map space.
pub(crate) fn project_pacific(lat: f64, lon: f64) -> (f32, f32) {
    let clamped_lat = lat.clamp(-60.0, 75.0);
    let mut wrapped_lon = lon % 360.0;
    if wrapped_lon < -15.0 {
        wrapped_lon += 360.0;
    } else if wrapped_lon >= 345.0 {
        wrapped_lon -= 360.0;
    }
    let nx = ((wrapped_lon + 15.0) / 360.0).clamp(0.03, 0.97) as f32;
    let ny = ((68.0 - clamped_lat) / 122.0).clamp(0.06, 0.94) as f32;
    (nx, ny)
}

fn point_in_poly(y: f64, x: f64, poly: &[(f64, f64)]) -> bool {
    let mut inside = false;
    let n = poly.len();
    if n < 3 {
        return false;
    }
    let mut j = n - 1;
    for (i, &(yi, xi)) in poly.iter().enumerate() {
        let (yj, xj) = poly[j];
        if (yi > y) != (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Cached high-density 104×40 Pacific-core landmass dots `(nx, ny, tier)` where tier: 0=base, 1=mid, 2=lit.
fn pacific_core_dots() -> &'static [(f32, f32, u8)] {
    static CACHE: OnceLock<Vec<(f32, f32, u8)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        const POLYS: &[&[(f64, f64)]] = &[
            &[
                (58.0, 80.0),
                (58.0, 140.0),
                (54.0, 142.0),
                (51.0, 141.0),
                (43.0, 135.0),
                (40.0, 130.0),
                (38.0, 129.0),
                (35.0, 129.0),
                (35.0, 126.0),
                (39.0, 124.0),
                (40.0, 121.0),
                (38.0, 118.0),
                (37.0, 122.0),
                (35.0, 120.0),
                (31.0, 122.0),
                (28.0, 121.0),
                (24.0, 118.0),
                (22.0, 114.0),
                (21.0, 109.0),
                (20.0, 106.0),
                (16.0, 108.0),
                (12.0, 109.0),
                (10.0, 105.0),
                (13.0, 101.0),
                (8.0, 100.0),
                (2.0, 103.0),
                (1.0, 104.0),
                (6.0, 100.0),
                (16.0, 97.0),
                (17.0, 95.0),
                (22.0, 91.0),
                (21.0, 87.0),
                (16.0, 81.0),
                (12.0, 80.0),
                (20.0, 80.0),
            ],
            &[
                (45.0, 142.0),
                (43.0, 145.0),
                (41.0, 141.0),
                (42.0, 140.0),
                (44.0, 141.0),
            ],
            &[
                (41.0, 141.0),
                (38.0, 141.0),
                (35.0, 140.0),
                (34.0, 136.0),
                (34.0, 131.0),
                (35.0, 132.0),
                (37.0, 137.0),
                (40.0, 140.0),
            ],
            &[(33.5, 130.0), (31.5, 131.0), (31.5, 130.0), (33.0, 129.5)],
            &[(25.3, 121.7), (21.9, 120.8), (22.7, 120.1), (25.1, 121.1)],
            &[(20.1, 110.6), (18.2, 109.8), (18.5, 108.6), (19.9, 109.4)],
            &[
                (18.5, 121.0),
                (14.0, 122.5),
                (12.5, 124.0),
                (14.5, 120.2),
                (17.5, 120.4),
            ],
            &[(9.5, 126.2), (6.0, 125.5), (7.0, 122.0), (8.8, 123.5)],
            &[
                (7.0, 117.0),
                (4.5, 118.5),
                (1.0, 117.8),
                (-3.5, 116.0),
                (-3.0, 110.5),
                (2.0, 109.2),
                (5.5, 115.0),
            ],
            &[
                (5.5, 95.5),
                (1.0, 101.5),
                (-5.8, 105.6),
                (-5.5, 104.0),
                (0.0, 99.0),
                (5.0, 95.0),
            ],
            &[(-6.0, 106.0), (-7.2, 114.4), (-8.4, 114.2), (-7.5, 106.5)],
            &[(1.5, 125.0), (-4.8, 122.5), (-5.0, 119.4), (0.8, 120.0)],
            &[
                (-1.0, 131.0),
                (-5.5, 141.0),
                (-9.5, 150.0),
                (-10.0, 147.0),
                (-8.0, 139.0),
                (-4.0, 133.5),
            ],
            &[(58.0, 162.0), (51.0, 157.0), (52.0, 155.0), (58.0, 159.0)],
            &[(54.0, 142.5), (46.0, 143.0), (46.0, 141.8), (53.0, 141.8)],
            &[
                (58.0, 196.0),
                (58.0, 294.0),
                (46.0, 294.0),
                (43.0, 290.0),
                (39.0, 285.0),
                (35.0, 284.0),
                (30.0, 279.0),
                (25.0, 280.0),
                (26.0, 278.0),
                (30.0, 275.0),
                (29.0, 265.0),
                (22.0, 262.0),
                (19.0, 264.0),
                (21.0, 273.0),
                (16.0, 268.0),
                (16.0, 262.0),
                (19.0, 255.0),
                (24.0, 253.0),
                (31.0, 246.0),
                (23.0, 250.0),
                (32.0, 243.0),
                (34.0, 240.0),
                (38.0, 237.0),
                (42.0, 235.6),
                (48.0, 235.5),
                (54.0, 229.0),
                (58.0, 221.0),
                (58.0, 210.0),
                (55.0, 198.0),
            ],
            &[(23.1, 277.5), (20.0, 285.5), (19.8, 282.5), (22.0, 275.5)],
        ];
        const COLS: usize = 104;
        const ROWS: usize = 40;
        let mut dots = Vec::with_capacity(1400);
        for r in 0..ROWS {
            let lat = 58.0 - (r as f64 / (ROWS - 1) as f64) * 70.0;
            let ny = r as f32 / (ROWS - 1) as f32;
            for c in 0..COLS {
                let lon = 80.0 + (c as f64 / (COLS - 1) as f64) * 214.0;
                if !POLYS.iter().any(|p| point_in_poly(lat, lon, p)) {
                    continue;
                }
                let nx = c as f32 / (COLS - 1) as f32;
                let tier = if ((102.0..=145.0).contains(&lon) && (0.0..=45.0).contains(&lat))
                    || ((235.0..=246.0).contains(&lon) && (31.0..=48.0).contains(&lat))
                {
                    2
                } else if ((246.0..=290.0).contains(&lon) && (25.0..=48.0).contains(&lat))
                    || ((92.0..=130.0).contains(&lon) && (-8.0..=50.0).contains(&lat))
                {
                    1
                } else {
                    0
                };
                dots.push((nx, ny, tier));
            }
        }
        dots
    })
}

fn route_service_color(id: &str, idx: usize, severity: Severity) -> Hsla {
    if severity == Severity::Critical {
        return rgb(0xF37868).into();
    }
    match id {
        "antigravity" => rgb(0xF5B454).into(),
        "claude" => rgb(0xF472B6).into(),
        "codex" => rgb(0x60A5FA).into(),
        _ => {
            const CUSTOM_PALETTE: [u32; 4] = [0x4ADE80, 0xC4A1FF, 0xFB923C, 0x38BDF8];
            rgb(CUSTOM_PALETTE[idx % CUSTOM_PALETTE.len()]).into()
        }
    }
}

fn paint_cubic_flow(
    window: &mut Window,
    p0: (f32, f32),
    p3: (f32, f32),
    color: Hsla,
    active: bool,
) {
    let dx = (p3.0 - p0.0) * 0.48;
    let p1 = (p0.0 + dx, p0.1);
    let p2 = (p3.0 - dx, p3.1);
    let segs = 28usize;

    let mut glow_pb = PathBuilder::stroke(px(if active { 6.5 } else { 4.5 }));
    let mut core_pb = PathBuilder::stroke(px(if active { 2.2 } else { 1.5 }));
    let eval = |t: f32| -> (f32, f32) {
        let u = 1.0 - t;
        let x =
            u * u * u * p0.0 + 3.0 * u * u * t * p1.0 + 3.0 * u * t * t * p2.0 + t * t * t * p3.0;
        let y =
            u * u * u * p0.1 + 3.0 * u * u * t * p1.1 + 3.0 * u * t * t * p2.1 + t * t * t * p3.1;
        (x, y)
    };

    for i in 0..=segs {
        let (x, y) = eval(i as f32 / segs as f32);
        let pt = point(px(x), px(y));
        if i == 0 {
            glow_pb.move_to(pt);
            core_pb.move_to(pt);
        } else {
            glow_pb.line_to(pt);
            core_pb.line_to(pt);
        }
    }
    if let Ok(path) = glow_pb.build() {
        window.paint_path(path, color.opacity(if active { 0.24 } else { 0.08 }));
    }
    if let Ok(path) = core_pb.build() {
        window.paint_path(path, color.opacity(if active { 0.88 } else { 0.30 }));
    }

    // Glowing flow beads along the curve (luolei-inspired directional light particles)
    if active {
        for t in [0.22f32, 0.50, 0.78] {
            let (bx, by) = eval(t);
            window.paint_quad(quad(
                Bounds::new(point(px(bx - 3.5), px(by - 3.5)), size(px(7.0), px(7.0))),
                px(3.5),
                color.opacity(0.32),
                px(0.0),
                gpui_kit::transparent_black(),
                gpui_kit::BorderStyle::Solid,
            ));
            window.paint_quad(quad(
                Bounds::new(point(px(bx - 1.8), px(by - 1.8)), size(px(3.6), px(3.6))),
                px(1.8),
                color,
                px(0.0),
                gpui_kit::transparent_black(),
                gpui_kit::BorderStyle::Solid,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_map_arc(
    window: &mut Window,
    p0: (f32, f32),
    p2: (f32, f32),
    lift: f32,
    color: Hsla,
    active: bool,
    dashed: bool,
) {
    let mid_x = (p0.0 + p2.0) * 0.5;
    let dist = ((p2.0 - p0.0).powi(2) + (p2.1 - p0.1).powi(2)).sqrt();
    if dist < 2.5 {
        return;
    }
    let mid_y = (p0.1 + p2.1) * 0.5 - (dist * 0.22 + lift).min(78.0);
    let segs = 32usize;

    let eval = |t: f32| -> (f32, f32) {
        let u = 1.0 - t;
        let x = u * u * p0.0 + 2.0 * u * t * mid_x + t * t * p2.0;
        let y = u * u * p0.1 + 2.0 * u * t * mid_y + t * t * p2.1;
        (x, y)
    };

    if dashed {
        let dash_count = 14usize;
        for d in 0..dash_count {
            let t0 = d as f32 / dash_count as f32;
            let t1 = ((d as f32 + 0.58) / dash_count as f32).min(1.0);
            let a = eval(t0);
            let b = eval((t0 + t1) * 0.5);
            let c = eval(t1);
            let mut pb = PathBuilder::stroke(px(if active { 1.8 } else { 1.2 }));
            pb.move_to(point(px(a.0), px(a.1)));
            pb.line_to(point(px(b.0), px(b.1)));
            pb.line_to(point(px(c.0), px(c.1)));
            if let Ok(path) = pb.build() {
                window.paint_path(path, color.opacity(if active { 0.80 } else { 0.25 }));
            }
        }
    } else {
        let mut glow_pb = PathBuilder::stroke(px(if active { 6.0 } else { 4.0 }));
        let mut core_pb = PathBuilder::stroke(px(if active { 2.0 } else { 1.3 }));
        for i in 0..=segs {
            let (x, y) = eval(i as f32 / segs as f32);
            let pt = point(px(x), px(y));
            if i == 0 {
                glow_pb.move_to(pt);
                core_pb.move_to(pt);
            } else {
                glow_pb.line_to(pt);
                core_pb.line_to(pt);
            }
        }
        if let Ok(path) = glow_pb.build() {
            window.paint_path(path, color.opacity(if active { 0.24 } else { 0.08 }));
        }
        if let Ok(path) = core_pb.build() {
            window.paint_path(path, color.opacity(if active { 0.90 } else { 0.30 }));
        }
    }

    if active && !dashed {
        for t in [0.30f32, 0.65] {
            let (bx, by) = eval(t);
            window.paint_quad(quad(
                Bounds::new(point(px(bx - 2.2), px(by - 2.2)), size(px(4.4), px(4.4))),
                px(2.2),
                color,
                px(0.0),
                gpui_kit::transparent_black(),
                gpui_kit::BorderStyle::Solid,
            ));
        }
    }
}

fn paint_map_node(window: &mut Window, cx: f32, cy: f32, color: Hsla, major: bool) {
    let outer_r = if major { 10.5 } else { 7.5 };
    let inner_r = if major { 4.0 } else { 3.2 };
    window.paint_quad(quad(
        Bounds::new(
            point(px(cx - outer_r), px(cy - outer_r)),
            size(px(outer_r * 2.0), px(outer_r * 2.0)),
        ),
        px(outer_r),
        color.opacity(0.16),
        px(1.2),
        color.opacity(0.45),
        gpui_kit::BorderStyle::Solid,
    ));
    window.paint_quad(quad(
        Bounds::new(
            point(px(cx - inner_r), px(cy - inner_r)),
            size(px(inner_r * 2.0), px(inner_r * 2.0)),
        ),
        px(inner_r),
        color,
        px(0.0),
        gpui_kit::transparent_black(),
        gpui_kit::BorderStyle::Solid,
    ));
}

fn route_node_card(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    meta: impl Into<SharedString>,
    accent: Hsla,
    hub: bool,
    selected: bool,
    mono: SharedString,
) -> gpui_kit::Div {
    let bg: Hsla = if hub {
        rgb(0x0C1D1D).into()
    } else {
        rgb(0x0D1420).into()
    };
    let fg: Hsla = rgb(0xF1F5FA).into();
    let muted: Hsla = rgb(0x93A1B5).into();
    let border_col = if selected || hub {
        accent.opacity(0.85)
    } else {
        accent.opacity(0.42)
    };

    v_flex()
        .w_full()
        .px(px(10.0))
        .py(px(8.0))
        .gap(px(2.5))
        .rounded(px(10.0))
        .bg(bg)
        .border_1()
        .border_color(border_col)
        .child(
            h_flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .rounded_full()
                        .flex_shrink_0()
                        .bg(accent),
                )
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(fg)
                        .child(title.into()),
                ),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_size(px(10.5))
                .text_color(muted)
                .child(subtitle.into()),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .font_family(mono)
                .text_size(px(10.5))
                .text_color(accent)
                .child(meta.into()),
        )
}

fn latency_pill(text: impl Into<SharedString>, accent: Hsla, mono: SharedString) -> gpui_kit::Div {
    div()
        .px(px(7.0))
        .py(px(2.0))
        .rounded_full()
        .bg(rgb(0x0A101B))
        .border_1()
        .border_color(accent.opacity(0.55))
        .font_family(mono)
        .text_size(px(10.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(accent)
        .whitespace_nowrap()
        .child(text.into())
}

/// Luolei-inspired dark end-to-end network routing topology ("一张图看全貌").
/// Dynamically scales to render all built-in AI services plus user-added custom domains,
/// with a domestic/overseas border divider and optional bottom direct-physical lane.
#[allow(clippy::too_many_arguments)]
pub fn route_flow_topology_chart(
    report: &RouteTopologyReport,
    targets: &[RouteTarget],
    wifi_label: String,
    gateway_ip: Option<String>,
    gw_rtt_ms: Option<f64>,
    selected: Option<&str>,
    mono: SharedString,
    on_select: impl Fn(String, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let on_select: Rc<dyn Fn(String, &mut Window, &mut App)> = Rc::new(on_select);
    let teal: Hsla = rgb(0x2DD4BF).into();
    let indigo: Hsla = rgb(0x8B9CFF).into();
    let amber: Hsla = rgb(0xF5B454).into();
    let sky: Hsla = rgb(0x38BDF8).into();
    let zone_fg: Hsla = rgb(0x7D8CA2).into();
    let dark_bg: Hsla = rgb(0x070B12).into();
    let dark_border: Hsla = rgb(0x1B2433).into();

    #[derive(Clone)]
    struct RightSlot {
        id: String,
        name: String,
        host: String,
        svc: Option<ServiceRouteSummary>,
        color: Hsla,
        active: bool,
        is_selected: bool,
        center_px: f32,
        y_frac: f32,
        pill_txt: String,
    }

    let local_ll = match (report.local_geo.lat, report.local_geo.lon) {
        (Some(la), Some(lo)) => (la, lo),
        _ => (39.90, 116.41),
    };

    // Detect if any service has direct physical cross-city hops for the bottom comparison lane
    let direct_lane_info: Option<(String, String, String, String)> = {
        let cand = selected
            .and_then(|id| report.services.iter().find(|s| s.id == id))
            .filter(|s| !extract_map_waypoints(&s.hops, local_ll, None).is_empty())
            .or_else(|| {
                report
                    .services
                    .iter()
                    .find(|s| !extract_map_waypoints(&s.hops, local_ll, None).is_empty())
            });
        cand.map(|s| {
            let wps = extract_map_waypoints(&s.hops, local_ll, None);
            let cities: Vec<&str> = wps.iter().map(|(c, _, _, _)| c.as_str()).collect();
            let city_chain = cities.join(" → ");
            let ms_txt = s
                .direct_ms
                .or(s.total_ms)
                .map(|v| format!("{v:.0} ms"))
                .unwrap_or_else(|| "--".to_string());
            let end_city = s
                .edge_city
                .as_deref()
                .or(s.cdn_pop.as_deref())
                .unwrap_or(&s.host);
            (
                s.id.clone(),
                s.name.clone(),
                format!("{city_chain}（实测 {} 跳）", s.hops.len()),
                format!("{end_city} · 直连 {ms_txt}"),
            )
        })
    };

    let n = targets.len().max(1);
    let proxy_area_h = ((n as f32) * 86.0 + 48.0).max(296.0);
    let has_direct_lane = direct_lane_info.is_some();
    let direct_lane_h = if has_direct_lane { 86.0f32 } else { 0.0f32 };
    let canvas_h = proxy_area_h + direct_lane_h;
    let top_pad = 40.0f32;
    let usable_h = (proxy_area_h - top_pad - 14.0).max(120.0);
    let slot_h = usable_h / (n as f32);
    let proxy_mid_px = top_pad + usable_h * 0.50;
    let proxy_mid_frac = proxy_mid_px / canvas_h;
    let proxy_area_frac = proxy_area_h / canvas_h;
    let direct_mid_frac = (proxy_area_h + 50.0) / canvas_h;

    let mut slots: Vec<RightSlot> = Vec::with_capacity(n);
    for (idx, t) in targets.iter().enumerate() {
        let svc = report.services.iter().find(|s| s.id == t.id).cloned();
        let sev = svc.as_ref().map(|s| s.severity).unwrap_or(Severity::Info);
        let color = route_service_color(&t.id, idx, sev);
        let is_selected = selected == Some(t.id.as_str());
        let active = selected.is_none() || is_selected;
        let center_px = top_pad + slot_h * (idx as f32 + 0.5);
        let y_frac = (center_px / canvas_h).clamp(0.08, 0.92);
        let pill_txt = svc
            .as_ref()
            .and_then(|s| s.total_ms)
            .map(|v| format!("{v:.0} ms"))
            .unwrap_or_else(|| "--".to_string());
        slots.push(RightSlot {
            id: t.id.clone(),
            name: t.name.clone(),
            host: t.host.clone(),
            svc,
            color,
            active,
            is_selected,
            center_px,
            y_frac,
            pill_txt,
        });
    }

    let canvas_curves: Vec<(f32, Hsla, bool)> = slots
        .iter()
        .map(|s| (s.y_frac, s.color, s.active))
        .collect();

    let flow_canvas = canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx: &mut App| {
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let ox: f32 = bounds.origin.x.into();
            let oy: f32 = bounds.origin.y.into();

            let proxy_bottom = if has_direct_lane {
                oy + h * proxy_area_frac - 6.0
            } else {
                oy + h - 12.0
            };

            // Subtle vertical dashed zone dividers
            let divider_col: Hsla = rgb(0x243044).into();
            for frac in [0.245f32, 0.725] {
                let x = ox + w * frac;
                let mut y = oy + 28.0;
                while y < proxy_bottom {
                    window.paint_quad(quad(
                        Bounds::new(point(px(x), px(y)), size(px(1.0), px(4.0))),
                        px(0.0),
                        divider_col.opacity(0.60),
                        px(0.0),
                        gpui_kit::transparent_black(),
                        gpui_kit::BorderStyle::Solid,
                    ));
                    y += 10.0;
                }
            }

            // Highlighted domestic | overseas border divider at x = 0.495
            let bx = ox + w * 0.495;
            let mut by = oy + 28.0;
            while by < proxy_bottom {
                window.paint_quad(quad(
                    Bounds::new(point(px(bx), px(by)), size(px(1.5), px(5.0))),
                    px(0.0),
                    amber.opacity(0.55),
                    px(0.0),
                    gpui_kit::transparent_black(),
                    gpui_kit::BorderStyle::Solid,
                ));
                by += 10.0;
            }

            let y_mid = oy + h * proxy_mid_frac;

            // Col 1 -> Col 2 (Local -> Proxy/Gateway)
            paint_cubic_flow(
                window,
                (ox + w * 0.215, y_mid),
                (ox + w * 0.275, y_mid),
                teal,
                true,
            );
            // Col 2 -> Col 3 (Proxy/Backbone -> Egress Hub)
            paint_cubic_flow(
                window,
                (ox + w * 0.465, y_mid),
                (ox + w * 0.525, y_mid),
                indigo,
                true,
            );
            // Col 3 -> Col 4 (Egress Hub -> all target services)
            for &(y_frac, col, active) in &canvas_curves {
                paint_cubic_flow(
                    window,
                    (ox + w * 0.695, y_mid),
                    (ox + w * 0.755, oy + h * y_frac),
                    col,
                    active,
                );
            }

            // Bottom direct physical comparison lane separator + connecting flows
            if has_direct_lane {
                let sep_y = oy + h * proxy_area_frac;
                let mut sx = ox + 14.0;
                while sx < ox + w - 14.0 {
                    window.paint_quad(quad(
                        Bounds::new(point(px(sx), px(sep_y)), size(px(5.0), px(1.0))),
                        px(0.0),
                        sky.opacity(0.38),
                        px(0.0),
                        gpui_kit::transparent_black(),
                        gpui_kit::BorderStyle::Solid,
                    ));
                    sx += 11.0;
                }
                let y_dir = oy + h * direct_mid_frac;
                paint_cubic_flow(
                    window,
                    (ox + w * 0.218, y_dir),
                    (ox + w * 0.280, y_dir),
                    sky,
                    true,
                );
                paint_cubic_flow(
                    window,
                    (ox + w * 0.695, y_dir),
                    (ox + w * 0.752, y_dir),
                    sky,
                    true,
                );
            }
        },
    )
    .size_full();

    let local_city = report
        .local_geo
        .city
        .as_deref()
        .map(|c| format!("本机 · {c}"))
        .unwrap_or_else(|| "本机设备".to_string());
    let local_sub = report
        .local_geo
        .isp
        .clone()
        .unwrap_or_else(|| wifi_label.clone());
    let lan_meta = match (gateway_ip.as_deref(), gw_rtt_ms) {
        (Some(gw), Some(ms)) => format!("网关 {gw} · {ms:.1} ms"),
        (Some(gw), None) => format!("网关 {gw}"),
        _ => wifi_label,
    };

    let (proxy_title, backbone_sub, hop_meta, backbone_pill_txt) =
        if let Some(ref entry) = report.proxy_entry_geo {
            let distinct_from_egress = entry.ip != report.egress_geo.ip;
            let entry_city = entry
                .city
                .as_deref()
                .or(entry.country.as_deref())
                .unwrap_or("代理入口");
            let entry_ip = entry.ip.as_deref().unwrap_or("--");
            let title = if distinct_from_egress {
                format!("中转入口 · {entry_city}")
            } else if report.proxy_mode.is_empty() {
                format!("代理节点 · {entry_city}")
            } else {
                report.proxy_mode.clone()
            };
            let sub = if !report.transit_mode.is_empty() {
                report.transit_mode.clone()
            } else if let Some(ref isp) = entry.isp {
                format!("{entry_ip} · {isp}")
            } else {
                entry_ip.to_string()
            };
            let meta = match (report.underlay_hops.len(), report.proxy_entry_rtt_ms) {
                (n, Some(ms)) if n > 0 => format!("{entry_ip} · 实测 {n} 跳 ({ms:.0}ms)"),
                (n, None) if n > 0 => format!("{entry_ip} · 实测 {n} 跳"),
                (_, Some(ms)) => format!("{entry_ip} · {ms:.0} ms"),
                _ => entry_ip.to_string(),
            };
            let pill = match (report.proxy_entry_rtt_ms, report.backbone_tag.as_str()) {
                (Some(ms), _) if distinct_from_egress => format!("中转 {ms:.0}ms"),
                (Some(ms), _) => format!("入口 {ms:.0}ms"),
                (None, tag) if !tag.is_empty() => tag.to_string(),
                _ => "出口隧道".to_string(),
            };
            (title, sub, meta, pill)
        } else {
            let title = if report.proxy_mode.is_empty() {
                "待探测代理 / TUN".to_string()
            } else {
                report.proxy_mode.clone()
            };
            let sub = if !report.transit_mode.is_empty() {
                report.transit_mode.clone()
            } else if report.backbone_tag.is_empty() {
                "点击右上角立即探测".to_string()
            } else {
                format!("线路特征：{}", report.backbone_tag)
            };
            let meta = if report.underlay_hops.is_empty() {
                "自动识别代理中转入口、骨干线路与逐跳延迟".to_string()
            } else {
                format!("底层实测 {} 跳", report.underlay_hops.len())
            };
            let pill = if report.backbone_tag.is_empty() {
                "出口隧道".to_string()
            } else {
                report.backbone_tag.clone()
            };
            (title, sub, meta, pill)
        };

    let egress_title = match (&report.egress_geo.city, &report.egress_geo.country) {
        (Some(c), Some(cc)) => format!("{c} · {cc}"),
        (None, Some(cc)) => cc.clone(),
        _ => "海外出口落地".to_string(),
    };
    let egress_cc = report.egress_geo.country.as_deref().unwrap_or("海外");
    let egress_sub = report
        .egress_geo
        .isp
        .clone()
        .or_else(|| report.egress_geo.asn.clone())
        .unwrap_or_else(|| "等待探测出口 ASN".to_string());
    let egress_meta = report
        .egress_geo
        .ip
        .clone()
        .unwrap_or_else(|| "--".to_string());

    let lan_pill_txt = gw_rtt_ms
        .map(|ms| format!("{ms:.1} ms"))
        .unwrap_or_else(|| "LAN".to_string());

    let mid_card_top = (proxy_mid_px - 36.0).max(40.0);
    let mid_pill_top = (mid_card_top + 78.0).min(proxy_area_h - 26.0);

    let mut root = div()
        .relative()
        .w_full()
        .h(px(canvas_h))
        .rounded(px(14.0))
        .bg(dark_bg)
        .border_1()
        .border_color(dark_border)
        .overflow_hidden()
        .child(div().absolute().inset_0().child(flow_canvas))
        // Zone headers with domestic | overseas border badge
        .child(
            div()
                .absolute()
                .top(px(10.0))
                .left(relative(0.015))
                .text_size(px(11.0))
                .text_color(zone_fg)
                .child("本机真实入口"),
        )
        .child(
            div()
                .absolute()
                .top(px(10.0))
                .left(relative(0.270))
                .text_size(px(11.0))
                .text_color(zone_fg)
                .child("境内中转 / 网关"),
        )
        .child(
            div()
                .absolute()
                .top(px(7.0))
                .left(relative(0.456))
                .child(waypoint_pill("境内 ┆ 境外", amber, mono.clone())),
        )
        .child(
            div()
                .absolute()
                .top(px(10.0))
                .left(relative(0.540))
                .text_size(px(11.0))
                .text_color(zone_fg)
                .child(format!("海外落地 ({egress_cc})")),
        )
        .child(
            div()
                .absolute()
                .top(px(10.0))
                .left(relative(0.750))
                .text_size(px(11.0))
                .text_color(zone_fg)
                .child("目标服务（点击聚焦）"),
        )
        // Col 1: Local device
        .child(
            div()
                .absolute()
                .left(relative(0.015))
                .top(px(mid_card_top))
                .w(relative(0.205))
                .child(route_node_card(
                    local_city,
                    local_sub,
                    lan_meta,
                    teal,
                    false,
                    false,
                    mono.clone(),
                )),
        )
        // Col 2: Proxy / TUN / Backbone
        .child(
            div()
                .absolute()
                .left(relative(0.270))
                .top(px(mid_card_top))
                .w(relative(0.200))
                .child(route_node_card(
                    proxy_title,
                    backbone_sub,
                    hop_meta,
                    indigo,
                    false,
                    false,
                    mono.clone(),
                )),
        )
        // Col 3: Egress Hub
        .child(
            div()
                .absolute()
                .left(relative(0.520))
                .top(px(mid_card_top))
                .w(relative(0.180))
                .child(route_node_card(
                    egress_title,
                    egress_sub,
                    egress_meta,
                    teal,
                    true,
                    false,
                    mono.clone(),
                )),
        )
        // Left-side latency pills
        .child(
            div()
                .absolute()
                .left(relative(0.215))
                .top(px(mid_pill_top))
                .child(latency_pill(lan_pill_txt, teal, mono.clone())),
        )
        .child(
            div()
                .absolute()
                .left(relative(0.460))
                .top(px(mid_pill_top))
                .child(latency_pill(backbone_pill_txt, indigo, mono.clone())),
        );

    // Col 4: Dynamic stacked service cards + edge pills
    for (idx, slot) in slots.into_iter().enumerate() {
        let subtitle = match &slot.svc {
            Some(s) => format!(
                "{} · {}",
                s.cdn_pop
                    .as_deref()
                    .or(s.edge_city.as_deref())
                    .unwrap_or(&s.host),
                if s.is_fake_ip { "Fake-IP" } else { "实 IP" }
            ),
            None => slot.host.clone(),
        };
        let meta = match &slot.svc {
            Some(s) => {
                let ms_str = s
                    .total_ms
                    .map(|v| format!("{v:.0} ms"))
                    .unwrap_or_else(|| "超时".to_string());
                let extra = s
                    .google_gl
                    .as_deref()
                    .map(|gl| format!(" · GL:{gl}"))
                    .unwrap_or_default();
                format!(
                    "{ms_str}{extra} · {}",
                    if s.ok { "正常" } else { "异常/受限" }
                )
            }
            None => "点击探测".to_string(),
        };
        let card_top = (slot.center_px - 34.0).clamp(36.0, proxy_area_h - 74.0);
        let pill_top = (slot.center_px - 9.0).clamp(38.0, proxy_area_h - 24.0);
        let on_sel = Rc::clone(&on_select);
        let click_id = slot.id.clone();

        root = root
            .child(
                div()
                    .absolute()
                    .left(relative(0.750))
                    .top(px(card_top))
                    .w(relative(0.235))
                    .child(
                        div()
                            .id(SharedString::from(format!("route-node-{idx}")))
                            .w_full()
                            .cursor_pointer()
                            .on_click(move |_, window, cx| {
                                on_sel(click_id.clone(), window, cx);
                            })
                            .child(route_node_card(
                                slot.name,
                                subtitle,
                                meta,
                                slot.color,
                                false,
                                slot.is_selected,
                                mono.clone(),
                            )),
                    ),
            )
            .child(
                div()
                    .absolute()
                    .left(relative(0.690))
                    .top(px(pill_top))
                    .child(latency_pill(slot.pill_txt, slot.color, mono.clone())),
            );
    }

    // Bottom direct physical comparison lane (bypasses proxy relay and overseas egress)
    if let Some((dir_id, dir_name, dir_hops_txt, dir_end_txt)) = direct_lane_info {
        let on_sel = Rc::clone(&on_select);
        let lane_card = |title: String, detail: String| {
            v_flex()
                .w_full()
                .px(px(10.0))
                .py(px(6.5))
                .gap(px(2.0))
                .rounded(px(8.0))
                .bg(rgb(0x0B1522))
                .border_1()
                .border_color(sky.opacity(0.45))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(0xE2F3FF))
                        .child(title),
                )
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .font_family(mono.clone())
                        .text_size(px(10.0))
                        .text_color(sky)
                        .child(detail),
                )
        };

        root = root
            .child(
                div()
                    .absolute()
                    .left(relative(0.015))
                    .top(px(proxy_area_h + 6.0))
                    .text_size(px(10.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(sky)
                    .child("物理直连对照通道（绕开代理，不经过中转与海外落地 · 点击右侧卡片聚焦逐跳明细）"),
            )
            .child(
                div()
                    .absolute()
                    .left(relative(0.015))
                    .top(px(proxy_area_h + 26.0))
                    .w(relative(0.205))
                    .child(lane_card(
                        "本机物理网卡直出".to_string(),
                        "绕开代理直连目标".to_string(),
                    )),
            )
            .child(
                div()
                    .absolute()
                    .left(relative(0.278))
                    .top(px(proxy_area_h + 26.0))
                    .w(relative(0.420))
                    .child(lane_card("实测直连经过城市".to_string(), dir_hops_txt)),
            )
            .child(
                div()
                    .absolute()
                    .left(relative(0.750))
                    .top(px(proxy_area_h + 26.0))
                    .w(relative(0.235))
                    .child(
                        div()
                            .id("route-direct-lane-target")
                            .w_full()
                            .cursor_pointer()
                            .on_click(move |_, window, cx| {
                                on_sel(dir_id.clone(), window, cx);
                            })
                            .child(lane_card(format!("{dir_name} 真实机房"), dir_end_txt)),
                    ),
            );
    }

    root
}

fn geo_distinct(a: (f64, f64), b: (f64, f64)) -> bool {
    // 0.45 deg (~50 km) separates nearby hubs like Guangzhou & Hong Kong cleanly while deduplicating same-city routers
    (a.0 - b.0).abs() >= 0.45 || (a.1 - b.1).abs() >= 0.45
}

/// Extract ordered, deduplicated intermediate public router cities from hops for map plotting.
/// Filters out private/Fake-IP hops, speed-of-light bogus GeoIP coordinates, and routers colocated
/// with `start`, `end`, or an earlier waypoint.
pub(crate) fn extract_map_waypoints(
    hops: &[RouteHop],
    start: (f64, f64),
    end: Option<(f64, f64)>,
) -> Vec<(String, f64, f64, Option<f64>)> {
    let mut out: Vec<(String, f64, f64, Option<f64>)> = Vec::new();
    for h in hops {
        if h.is_private || h.is_fake_ip || h.hop == 1 || is_hop_physically_bogus(h, start) {
            continue;
        }
        let (Some(la), Some(lo)) = (h.lat, h.lon) else {
            continue;
        };
        if !la.is_finite() || !lo.is_finite() {
            continue;
        }
        let pt = (la, lo);
        if !geo_distinct(pt, start) {
            continue;
        }
        if let Some(ep) = end
            && !geo_distinct(pt, ep)
        {
            continue;
        }
        if out
            .iter()
            .any(|(_, ola, olo, _)| !geo_distinct(pt, (*ola, *olo)))
        {
            continue;
        }
        let label = match (h.city.as_deref(), h.country.as_deref()) {
            (Some(c), Some(cc)) if !c.is_empty() && cc != "CN" && !c.contains(cc) => {
                format!("{c} ({cc})")
            }
            (Some(c), _) if !c.is_empty() => c.to_string(),
            (None, Some(cc)) if !cc.is_empty() => cc.to_string(),
            _ => continue,
        };
        out.push((label, la, lo, h.rtt_ms));
        if out.len() >= 6 {
            break;
        }
    }
    out
}

fn waypoint_pill(text: impl Into<SharedString>, accent: Hsla, mono: SharedString) -> gpui_kit::Div {
    div()
        .px(px(5.5))
        .py(px(1.5))
        .rounded_full()
        .bg(rgb(0x0A101B))
        .border_1()
        .border_color(accent.opacity(0.55))
        .font_family(mono)
        .text_size(px(9.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(accent)
        .whitespace_nowrap()
        .child(text.into())
}

/// Interactive zoomable & pannable dot-matrix global routing map ("全球链路一览").
/// Defaults to high-density 3x Pacific-core framing (East Asia -> Americas) and auto-falls back
/// to full 360-degree world view for European/other egress locations.
/// Supports dual-path view: proxy underlay + encrypted tunnel/BGP dashed arcs, or focused service's
/// direct physical multi-hop chain (e.g., Beijing -> Hong Kong -> Singapore -> GitHub).
pub fn route_global_map_chart(
    report: &RouteTopologyReport,
    selected: Option<&str>,
    show_direct_hops: bool,
    viewport: &MapViewport,
    mono: SharedString,
) -> impl IntoElement {
    let dark_bg: Hsla = rgb(0x070B12).into();
    let dark_border: Hsla = rgb(0x1B2433).into();
    let teal: Hsla = rgb(0x2DD4BF).into();
    let amber: Hsla = rgb(0xF5B454).into();
    let indigo: Hsla = rgb(0x8B9CFF).into();
    let sky: Hsla = rgb(0x38BDF8).into();
    let pink: Hsla = rgb(0xF472B6).into();

    let local_latlon = match (report.local_geo.lat, report.local_geo.lon) {
        (Some(la), Some(lo)) => (la, lo),
        _ => (31.23, 121.47),
    };
    let egress_latlon = match (report.egress_geo.lat, report.egress_geo.lon) {
        (Some(la), Some(lo)) => Some((la, lo)),
        _ => None,
    };
    let use_pacific_core =
        viewport.pacific_core && egress_latlon.is_none_or(|(la, lo)| is_in_pacific_core(la, lo));

    let local_world = project_map(local_latlon.0, local_latlon.1, use_pacific_core);
    let egress_world = egress_latlon.map(|(la, lo)| project_map(la, lo, use_pacific_core));

    // Geographically distinct proxy entry / transit relay city (0.45 deg separates Guangzhou & HK cleanly)
    let proxy_entry_node: Option<((f32, f32), (f64, f64), String)> = report
        .proxy_entry_geo
        .as_ref()
        .and_then(|g| g.lat.zip(g.lon).map(|(la, lo)| (g, (la, lo))))
        .filter(|(_, ll)| {
            geo_distinct(*ll, local_latlon) && egress_latlon.is_none_or(|el| geo_distinct(*ll, el))
        })
        .map(|(g, ll)| {
            let city = g
                .city
                .as_deref()
                .or(g.country.as_deref())
                .unwrap_or("中转入口");
            let lbl = match report.proxy_entry_rtt_ms {
                Some(ms) => format!("中转 · {city} ({ms:.0}ms)"),
                None => format!("中转 · {city}"),
            };
            (project_map(ll.0, ll.1, use_pacific_core), ll, lbl)
        });

    let underlay_anchor = proxy_entry_node
        .as_ref()
        .map(|(_, ll, _)| *ll)
        .or(egress_latlon);
    let mut raw_underlay =
        extract_map_waypoints(&report.underlay_hops, local_latlon, underlay_anchor);
    if let Some(el) = egress_latlon {
        raw_underlay.retain(|(_, la, lo, _)| geo_distinct((*la, *lo), el));
    }

    // When viewing direct physical comparison for a focused service, extract its full multi-hop cities
    // WITHOUT stripping against Guangzhou proxy entry (direct path bypasses the proxy relay!)
    let focused_svc = selected.and_then(|id| report.services.iter().find(|s| s.id == id));
    let raw_direct = if show_direct_hops {
        focused_svc
            .map(|s| extract_map_waypoints(&s.hops, local_latlon, None))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    #[derive(Clone)]
    struct MapWaypoint {
        world_pt: (f32, f32),
        label: String,
    }
    let underlay_waypoints: Vec<MapWaypoint> = raw_underlay
        .into_iter()
        .map(|(city, la, lo, rtt)| MapWaypoint {
            world_pt: project_map(la, lo, use_pacific_core),
            label: match rtt {
                Some(ms) => format!("{city} {ms:.0}ms"),
                None => city,
            },
        })
        .collect();
    let direct_waypoints: Vec<MapWaypoint> = raw_direct
        .into_iter()
        .map(|(city, la, lo, rtt)| MapWaypoint {
            world_pt: project_map(la, lo, use_pacific_core),
            label: match rtt {
                Some(ms) => format!("{city} {ms:.0}ms"),
                None => city,
            },
        })
        .collect();

    #[derive(Clone)]
    struct MapServiceArc {
        world_pt: (f32, f32),
        color: Hsla,
        active: bool,
        short_name: String,
        city_tag: String,
        total_ms: Option<f64>,
        label: String,
    }

    let mut service_arcs: Vec<MapServiceArc> = Vec::new();
    for (idx, svc) in report.services.iter().enumerate() {
        if let (Some(la), Some(lo)) = (svc.edge_lat, svc.edge_lon) {
            let world_pt = project_map(la, lo, use_pacific_core);
            let color = route_service_color(&svc.id, idx, svc.severity);
            let active = selected.is_none() || selected == Some(svc.id.as_str());
            let short_name = svc
                .name
                .split_whitespace()
                .next()
                .unwrap_or(&svc.name)
                .to_string();
            let city_tag = svc
                .edge_city
                .as_deref()
                .or(svc.cdn_pop.as_deref())
                .unwrap_or(&svc.host)
                .to_string();
            let label = format!(
                "{} · {} · {}",
                short_name,
                city_tag,
                svc.total_ms
                    .map(|v| format!("{v:.0}ms"))
                    .unwrap_or_else(|| "--".to_string())
            );
            service_arcs.push(MapServiceArc {
                world_pt,
                color,
                active,
                short_name,
                city_tag,
                total_ms: svc.total_ms,
                label,
            });
        }
    }

    let direct_primary = show_direct_hops && !direct_waypoints.is_empty();
    let chain_segments = underlay_waypoints.len()
        + direct_waypoints.len()
        + usize::from(proxy_entry_node.is_some())
        + usize::from(egress_world.is_some())
        + service_arcs.iter().filter(|a| a.active).count();

    let vp_zoom = viewport.zoom.clamp(1.0, 6.0);
    let vp_cx = viewport.cx;
    let vp_cy = viewport.cy;
    let bounds_cell = Rc::clone(&viewport.bounds);

    let underlay_for_canvas: Vec<(f32, f32)> =
        underlay_waypoints.iter().map(|w| w.world_pt).collect();
    let direct_for_canvas: Vec<(f32, f32)> = direct_waypoints.iter().map(|w| w.world_pt).collect();
    let entry_for_canvas: Option<(f32, f32)> = proxy_entry_node.as_ref().map(|(pt, _, _)| *pt);
    let arcs_for_canvas = service_arcs.clone();

    let map_canvas = canvas(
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

            // 1) Faint graticule grid lines (4 lat x 6 lon)
            let grid_col: Hsla = rgb(0x162233).into();
            for row in 1..5 {
                let y = oy + h * (row as f32 / 5.0);
                let mut pb = PathBuilder::stroke(px(0.8));
                pb.move_to(point(px(ox + 12.0), px(y)));
                pb.line_to(point(px(ox + w - 12.0), px(y)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, grid_col.opacity(0.45));
                }
            }
            for col_i in 1..7 {
                let x = ox + w * (col_i as f32 / 7.0);
                let mut pb = PathBuilder::stroke(px(0.8));
                pb.move_to(point(px(x), px(oy + 12.0)));
                pb.line_to(point(px(x), px(oy + h - 12.0)));
                if let Ok(path) = pb.build() {
                    window.paint_path(path, grid_col.opacity(0.32));
                }
            }

            let pad_x = 18.0f32;
            let pad_y = 18.0f32;
            let mw = (w - pad_x * 2.0).max(1.0);
            let mh = (h - pad_y * 2.0).max(1.0);

            let to_xy = |(nx, ny): (f32, f32)| -> (f32, f32) {
                let sx = (nx - vp_cx) * vp_zoom + 0.5;
                let sy = (ny - vp_cy) * vp_zoom + 0.5;
                (ox + pad_x + sx * mw, oy + pad_y + sy * mh)
            };

            // 2) Dot-matrix continents: high-density 104x40 Pacific-core or 64x26 full world
            let dot_base: Hsla = rgb(0x233850).into();
            let dot_mid: Hsla = rgb(0x316A82).into();
            let dot_lit: Hsla = rgb(0x4CB9C0).into();

            if use_pacific_core {
                let dot_r = (1.55 + (vp_zoom - 1.0) * 0.22).min(2.5);
                for &(nx, ny, tier) in pacific_core_dots() {
                    let (px_x, py) = to_xy((nx, ny));
                    if px_x < ox - 6.0 || px_x > ox + w + 6.0 || py < oy - 6.0 || py > oy + h + 6.0
                    {
                        continue;
                    }
                    let col = match tier {
                        2 => dot_lit,
                        1 => dot_mid,
                        _ => dot_base,
                    };
                    window.paint_quad(quad(
                        Bounds::new(
                            point(px(px_x - dot_r), px(py - dot_r)),
                            size(px(dot_r * 2.0), px(dot_r * 2.0)),
                        ),
                        px(dot_r),
                        col,
                        px(0.0),
                        gpui_kit::transparent_black(),
                        gpui_kit::BorderStyle::Solid,
                    ));
                }
            } else {
                let dot_r = (1.7 + (vp_zoom - 1.0) * 0.25).min(2.6);
                for (r, &mask) in WORLD_DOT_MATRIX.iter().enumerate() {
                    if mask == 0 {
                        continue;
                    }
                    let ny = r as f32 / 25.0;
                    for c in 0..64usize {
                        if (mask & (1u64 << c)) != 0 {
                            let nx = c as f32 / 63.0;
                            let (px_x, py) = to_xy((nx, ny));
                            if px_x < ox - 6.0
                                || px_x > ox + w + 6.0
                                || py < oy - 6.0
                                || py > oy + h + 6.0
                            {
                                continue;
                            }
                            let col = if (20..=28).contains(&c) && (6..=15).contains(&r) {
                                dot_lit
                            } else if (40..=52).contains(&c) && (5..=11).contains(&r) {
                                dot_mid
                            } else {
                                dot_base
                            };
                            window.paint_quad(quad(
                                Bounds::new(
                                    point(px(px_x - dot_r), px(py - dot_r)),
                                    size(px(dot_r * 2.0), px(dot_r * 2.0)),
                                ),
                                px(dot_r),
                                col,
                                px(0.0),
                                gpui_kit::transparent_black(),
                                gpui_kit::BorderStyle::Solid,
                            ));
                        }
                    }
                }
            }

            let p_local = to_xy(local_world);
            let p_hub = egress_world.map(to_xy).unwrap_or(p_local);
            let proxy_active = !direct_primary;

            // 3) Proxy underlay & encrypted tunnel chain: Local -> underlay cities -> proxy entry -(dashed)-> egress
            let mut cursor = p_local;
            for &wp in &underlay_for_canvas {
                let p_wp = to_xy(wp);
                paint_map_arc(window, cursor, p_wp, 10.0, indigo, proxy_active, false);
                cursor = p_wp;
            }
            if let Some(ep) = entry_for_canvas {
                let p_entry = to_xy(ep);
                paint_map_arc(window, cursor, p_entry, 12.0, amber, proxy_active, false);
                cursor = p_entry;
            }
            if egress_world.is_some() {
                let arc_col = if entry_for_canvas.is_some() {
                    amber
                } else {
                    teal
                };
                paint_map_arc(
                    window,
                    cursor,
                    p_hub,
                    14.0,
                    arc_col,
                    proxy_active,
                    entry_for_canvas.is_some(),
                );
            }

            // 4) Egress -> Destination Service arcs (dashed: outbound routers inferred via public BGP / CDN)
            for (ix, arc) in arcs_for_canvas.iter().enumerate() {
                let p_dst = to_xy(arc.world_pt);
                let lift = 18.0 + (ix as f32) * 14.0;
                paint_map_arc(
                    window,
                    p_hub,
                    p_dst,
                    lift,
                    arc.color,
                    arc.active && !direct_primary,
                    true,
                );
                paint_map_node(
                    window,
                    p_dst.0,
                    p_dst.1,
                    arc.color,
                    arc.active && direct_primary,
                );
            }

            // 5) Direct physical multi-hop chain (highlighted solid sky-blue arcs, e.g. Beijing -> HK -> SG)
            if direct_primary {
                let mut f_cur = p_local;
                for (di, &wp) in direct_for_canvas.iter().enumerate() {
                    let p_wp = to_xy(wp);
                    paint_map_arc(
                        window,
                        f_cur,
                        p_wp,
                        12.0 + (di as f32) * 4.0,
                        sky,
                        true,
                        false,
                    );
                    paint_map_node(
                        window,
                        p_wp.0,
                        p_wp.1,
                        sky,
                        di + 1 == direct_for_canvas.len(),
                    );
                    f_cur = p_wp;
                }
            }

            // 6) Draw underlay nodes, proxy entry, local & egress hub on top
            for &wp in &underlay_for_canvas {
                let p_wp = to_xy(wp);
                paint_map_node(window, p_wp.0, p_wp.1, indigo, false);
            }
            if let Some(ep) = entry_for_canvas {
                let p_entry = to_xy(ep);
                paint_map_node(window, p_entry.0, p_entry.1, amber, true);
            }
            paint_map_node(window, p_local.0, p_local.1, pink, false);
            if egress_world.is_some() {
                paint_map_node(window, p_hub.0, p_hub.1, teal, true);
            }
        },
    )
    .size_full();

    let local_label = match (&report.local_geo.city, &report.local_geo.isp) {
        (Some(c), Some(isp)) => format!(
            "本机 · {c} ({})",
            isp.split('·').next().unwrap_or(isp).trim()
        ),
        (Some(c), None) => format!("本机 · {c}"),
        _ => "本机 · 本地网络".to_string(),
    };
    let egress_label = match (&report.egress_geo.city, &report.egress_geo.country) {
        (Some(c), Some(cc)) => format!("落地 · {c} ({cc})"),
        (None, Some(cc)) => format!("落地 · {cc}"),
        _ => "等待探测出口".to_string(),
    };

    let mut placed_labels: Vec<(f32, f32)> = Vec::new();
    let in_view = |sx: f32, sy: f32| (-0.04..=1.04).contains(&sx) && (-0.04..=1.04).contains(&sy);

    let mut container = div()
        .relative()
        .w_full()
        .h(px(340.0))
        .rounded(px(14.0))
        .bg(dark_bg)
        .border_1()
        .border_color(dark_border)
        .overflow_hidden()
        .child(div().absolute().inset_0().child(map_canvas));

    // Local anchor badge
    let (lsx, lsy) = viewport.world_to_screen(local_world.0, local_world.1);
    if in_view(lsx, lsy) {
        let lx = (lsx - 0.14).clamp(0.02, 0.72);
        let ly = (lsy - 0.10).clamp(0.03, 0.74);
        placed_labels.push((lx, ly));
        container = container.child(
            div()
                .absolute()
                .left(relative(lx))
                .top(relative(ly))
                .child(latency_pill(local_label, pink, mono.clone())),
        );
    }

    // Egress hub badge
    if let Some(ew) = egress_world {
        let (esx, esy) = viewport.world_to_screen(ew.0, ew.1);
        if in_view(esx, esy) {
            let ex = (esx + 0.015).clamp(0.02, 0.76);
            let ey = (esy + 0.045).clamp(0.08, 0.74);
            placed_labels.push((ex, ey));
            container = container.child(
                div()
                    .absolute()
                    .left(relative(ex))
                    .top(relative(ey))
                    .child(latency_pill(egress_label, teal, mono.clone())),
            );
        }
    }

    // Proxy entry / transit relay highlight badge
    let entry_world_pt = proxy_entry_node.as_ref().map(|(pt, _, _)| *pt);
    if let Some((pt, _, lbl)) = proxy_entry_node {
        let (rsx, rsy) = viewport.world_to_screen(pt.0, pt.1);
        if in_view(rsx, rsy) {
            let mut rx = (rsx - 0.17).clamp(0.02, 0.72);
            let mut ry = (rsy + 0.03).clamp(0.06, 0.74);
            for &(px_old, py_old) in &placed_labels {
                if (rx - px_old).abs() < 0.16 && (ry - py_old).abs() < 0.095 {
                    ry = (py_old + 0.10).min(0.76);
                    rx = (rx - 0.03).max(0.02);
                }
            }
            placed_labels.push((rx, ry));
            container = container.child(
                div()
                    .absolute()
                    .left(relative(rx))
                    .top(relative(ry))
                    .child(latency_pill(lbl, amber, mono.clone())),
            );
        }
    }

    // Direct physical multi-hop badges (e.g. HK, SG) when viewing direct path
    if direct_primary {
        for (di, wp) in direct_waypoints.iter().enumerate().take(4) {
            let (wsx, wsy) = viewport.world_to_screen(wp.world_pt.0, wp.world_pt.1);
            if !in_view(wsx, wsy) {
                continue;
            }
            let wx = (wsx + if di % 2 == 0 { 0.02 } else { -0.14 }).clamp(0.02, 0.78);
            let mut wy = (wsy + if di % 2 == 0 { -0.08 } else { 0.04 }).clamp(0.04, 0.74);
            for &(ox, oy) in &placed_labels {
                if (wx - ox).abs() < 0.14 && (wy - oy).abs() < 0.09 {
                    wy = (oy + 0.095).min(0.76);
                }
            }
            placed_labels.push((wx, wy));
            container = container.child(
                div()
                    .absolute()
                    .left(relative(wx))
                    .top(relative(wy))
                    .child(latency_pill(wp.label.clone(), sky, mono.clone())),
            );
        }
    } else {
        // Underlay intermediate backbone city pills (up to 3)
        for wp in underlay_waypoints.iter().take(3) {
            let (wsx, wsy) = viewport.world_to_screen(wp.world_pt.0, wp.world_pt.1);
            if !in_view(wsx, wsy) {
                continue;
            }
            let candidates = [
                (
                    (wsx - 0.12).clamp(0.02, 0.78),
                    (wsy - 0.07).clamp(0.04, 0.76),
                ),
                (
                    (wsx + 0.02).clamp(0.02, 0.78),
                    (wsy - 0.07).clamp(0.04, 0.76),
                ),
                (
                    (wsx - 0.12).clamp(0.02, 0.78),
                    (wsy + 0.05).clamp(0.08, 0.76),
                ),
            ];
            if let Some((wx, wy)) = candidates.into_iter().find(|&(cx, cy)| {
                placed_labels
                    .iter()
                    .all(|&(ox, oy)| (cx - ox).abs() >= 0.13 || (cy - oy).abs() >= 0.085)
            }) {
                placed_labels.push((wx, wy));
                container = container.child(
                    div()
                        .absolute()
                        .left(relative(wx))
                        .top(relative(wy))
                        .child(waypoint_pill(wp.label.clone(), indigo, mono.clone())),
                );
            }
        }
    }

    // Destination service badges
    for arc in &service_arcs {
        if !arc.active {
            continue;
        }
        let (dsx, dsy) = viewport.world_to_screen(arc.world_pt.0, arc.world_pt.1);
        if !in_view(dsx, dsy) {
            continue;
        }
        let lx = (dsx - 0.04).clamp(0.04, 0.78);
        let mut ly = (dsy - 0.08).clamp(0.04, 0.72);
        for &(px_old, py_old) in &placed_labels {
            if (lx - px_old).abs() < 0.18 && (ly - py_old).abs() < 0.095 {
                ly = (py_old + 0.10).min(0.74);
            }
        }
        placed_labels.push((lx, ly));
        container = container.child(div().absolute().left(relative(lx)).top(relative(ly)).child(
            latency_pill(
                format!("{} · {}", arc.short_name, arc.city_tag),
                arc.color,
                mono.clone(),
            ),
        ));
    }

    // Mid-arc latency pills (net.zuoluo.tv style) with strict collision avoidance
    let hub_world = egress_world.unwrap_or(local_world);
    let hub_scr = viewport.world_to_screen(hub_world.0, hub_world.1);
    let mut mid_pills: Vec<(f32, f32, String, Hsla)> = Vec::new();
    let mut queue_mid_pill = |a: (f32, f32), b: (f32, f32), lift_y: f32, txt: String, col: Hsla| {
        let dist = ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt();
        if dist < 0.14 {
            return;
        }
        let mx = ((a.0 + b.0) * 0.5 - 0.045).clamp(0.04, 0.80);
        let my = ((a.1 + b.1) * 0.5 - lift_y).clamp(0.05, 0.75);
        if !in_view(mx, my) {
            return;
        }
        let collides = placed_labels
            .iter()
            .any(|&(ox, oy)| (mx - ox).abs() < 0.135 && (my - oy).abs() < 0.075);
        if !collides {
            placed_labels.push((mx, my));
            mid_pills.push((mx, my, txt, col));
        }
    };

    if !direct_primary {
        if let Some(ep) = entry_world_pt {
            let es = viewport.world_to_screen(ep.0, ep.1);
            if let Some(rtt) = report.proxy_entry_rtt_ms {
                queue_mid_pill((lsx, lsy), es, 0.035, format!("入口 {rtt:.0}ms"), amber);
            }
            if egress_world.is_some() {
                queue_mid_pill(es, hub_scr, 0.04, "加密专线".to_string(), amber);
            }
        }
        let mut mid_placed = 0usize;
        for (ix, arc) in service_arcs.iter().enumerate() {
            if !arc.active || mid_placed >= 3 {
                continue;
            }
            let Some(ms) = arc.total_ms else {
                continue;
            };
            let dst_scr = viewport.world_to_screen(arc.world_pt.0, arc.world_pt.1);
            let lift_norm = (0.06 + (ix as f32) * 0.025).min(0.14);
            queue_mid_pill(
                hub_scr,
                dst_scr,
                lift_norm,
                format!("{} · {ms:.0}ms", arc.short_name),
                arc.color,
            );
            mid_placed += 1;
        }
    } else if let Some(last_wp) = direct_waypoints.last() {
        let dst_scr = viewport.world_to_screen(last_wp.world_pt.0, last_wp.world_pt.1);
        let dir_txt = focused_svc
            .and_then(|s| s.direct_ms)
            .map(|ms| format!("物理直连 · {ms:.0}ms"))
            .unwrap_or_else(|| "物理直连".to_string());
        queue_mid_pill((lsx, lsy), dst_scr, 0.055, dir_txt, sky);
    }

    for (mx, my, txt, col) in mid_pills {
        container = container.child(
            div()
                .absolute()
                .left(relative(mx))
                .top(relative(my))
                .child(waypoint_pill(txt, col, mono.clone())),
        );
    }

    // Bottom floating summary + legend
    let mut svc_strip = h_flex().items_center().gap(px(6.0)).flex_wrap();
    for arc in service_arcs {
        svc_strip = svc_strip.child(latency_pill(arc.label, arc.color, mono.clone()));
    }
    let mode_name = if use_pacific_core {
        "太平洋核心视角"
    } else {
        "全球 360° 视角"
    };
    let map_caption = format!(
        "{mode_name} · 缩放 {:.1}× · 共 {} 段路径（实线：实测跃点 · 虚线：加密专线/BGP参考）",
        vp_zoom,
        chain_segments.max(1)
    );
    let bottom_pills = h_flex()
        .absolute()
        .bottom(px(8.0))
        .left(px(14.0))
        .right(px(14.0))
        .justify_between()
        .items_center()
        .gap(px(8.0))
        .child(svc_strip)
        .child(
            div()
                .text_size(px(10.0))
                .text_color(rgb(0x7D8CA2))
                .whitespace_nowrap()
                .child(map_caption),
        );

    container.child(bottom_pills)
}
