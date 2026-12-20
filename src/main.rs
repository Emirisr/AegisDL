#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod engine;
mod security;
mod ui;

use std::sync::Arc;
use ui::theme::build_app_icon;
use ui::AegisApp;

fn main() -> eframe::Result<()> {
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .expect("Failed to initialize Tokio async runtime"),
    );

    let viewport = egui::ViewportBuilder::default()
        .with_title("AegisDL — Zero-Trust Universal Media Downloader")
        .with_inner_size([1060.0, 740.0])
        .with_min_inner_size([860.0, 580.0])
        .with_icon(Arc::new(build_app_icon()));

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "AegisDL",
        options,
        Box::new(move |cc| Ok(Box::new(AegisApp::new(cc, rt)))),
    )
}
