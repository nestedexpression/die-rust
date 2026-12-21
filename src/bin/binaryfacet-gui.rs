//! Native desktop frontend. No browser, web server, or file execution.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![forbid(unsafe_code)]

#[path = "../gui/app.rs"]
mod app;
#[path = "../gui/model.rs"]
mod model;
#[path = "../gui/views.rs"]
mod views;

use eframe::egui;
use std::path::PathBuf;

#[path = "../gui/widgets.rs"]
mod widgets;

fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../gui/icons/main.png"))
        .expect("Invalid built-in application icon")
}

fn main() -> eframe::Result<()> {
    let arg = std::env::args_os().nth(1);
    let smoke = arg.as_deref() == Some(std::ffi::OsStr::new("--smoke"));
    let path = if smoke { None } else { arg.map(PathBuf::from) };
    let mut session = app::profile::Session::load(smoke);
    if !smoke && session.forwarded(path.as_deref()) {
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("BinaryFacet v0.1.0")
            .with_app_id("BinaryFacet")
            .with_icon(app_icon())
            // Measured client size for the unconfigured Windows 4.1.0 release.
            .with_inner_size(session.values.client)
            .with_min_inner_size(app::profile::MIN_CLIENT)
            .with_maximized(session.values.maximized)
            .with_window_level(if session.values.stay_on_top {
                egui::WindowLevel::AlwaysOnTop
            } else {
                egui::WindowLevel::Normal
            })
            .with_clamp_size_to_monitor_size(true)
            .with_visible(!smoke)
            .with_drag_and_drop(true),
        centered: true,
        dithering: false,
        persist_window: false,
        ..Default::default()
    };
    // The single-instance handoff must finish first. After it accepts a file,
    // neither startup path is allowed to perform a redundant scan here.
    let startup = app::Startup::prepare(path, session);
    eframe::run_native(
        "BinaryFacet",
        options,
        Box::new(move |cc| {
            let inspector = app::Inspector::configured(&cc.egui_ctx, startup, smoke);
            Ok(Box::new(inspector))
        }),
    )
}
