#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod collectors;
mod diagnostics;
mod engine;
mod model;
#[cfg(test)]
mod property_tests;
mod storage;
mod tray;
mod ui;
mod web_server;

use gpui_kit::{
    AppContext, Bounds, TitlebarOptions, WindowBackgroundAppearance, WindowBounds, WindowOptions,
    point, px, size,
};

use crate::engine::EngineHandle;
use crate::ui::NetworkDoctorView;

fn parse_web_mode_args() -> Option<(String, u16)> {
    let mut web_mode = false;
    let mut host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let mut port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8799);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--web" | "--serve" => web_mode = true,
            "--host" => {
                if let Some(h) = args.next() {
                    host = h;
                }
            }
            "--port" => {
                if let Some(p) = args.next().and_then(|s| s.parse::<u16>().ok()) {
                    port = p;
                }
            }
            _ => {}
        }
    }

    web_mode.then_some((host, port))
}

fn main() {
    if let Some((host, port)) = parse_web_mode_args() {
        web_server::serve(&host, port);
        return;
    }

    let engine = EngineHandle::start();

    gpui_kit::application()
        .with_assets(ui::AppAssets)
        .run(move |cx| {
            gpui_kit::init(cx);

            let bounds = Bounds::centered(None, size(px(1140.0), px(760.0)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(880.0), px(600.0))),
                window_background: WindowBackgroundAppearance::Blurred,
                titlebar: Some(TitlebarOptions {
                    title: Some("Network Doctor".into()),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(14.0), px(17.0))),
                }),
                focus: true,
                show: true,
                ..Default::default()
            };

            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.activate(true);
                cx.new(|cx| NetworkDoctorView::new(engine, window, cx))
            })
            .expect("failed to open GPUI Kit window");
        });
}
