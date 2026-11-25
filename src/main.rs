//! Apsis 桌面端主入口：加载内嵌应用图标并启动原生工作台窗口。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use agy_switcher::config::AppConfig;
use agy_switcher::ui::SwitcherApp;
use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;

/// 编译期直接内嵌的 64×64 RGBA 窗口与任务栏图标。
const EMBEDDED_ICON_PNG: &[u8] = include_bytes!("../assets/apsis-icon-64.png");

fn main() -> eframe::Result<()> {
    let config_path = parse_config_arg().unwrap_or_else(AppConfig::default_config_file);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1100.0, 780.0])
        .with_min_inner_size([920.0, 620.0]);

    if let Some(icon) = decode_embedded_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Apsis",
        options,
        Box::new(move |cc| Ok(Box::new(SwitcherApp::new(cc, config_path)))),
    )
}

/// 解析可选的 `--config <path>` 启动参数（便于便携模式或独立测试）。
fn parse_config_arg() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            if let Some(path) = args.next() {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

/// 解码内嵌 PNG 字节为 `egui::IconData`。
fn decode_embedded_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory_with_format(EMBEDDED_ICON_PNG, image::ImageFormat::Png).ok()?;
    let rgba = img.into_rgba8();
    let (width, height) = rgba.dimensions();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    })
}
