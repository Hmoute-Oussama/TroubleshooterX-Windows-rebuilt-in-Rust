//! TroubleshooterX desktop application.

mod app;
mod icon;
mod theme;

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("TroubleshooterX")
            .with_icon(std::sync::Arc::new(icon::icon_data()))
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([880.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "TroubleshooterX",
        options,
        Box::new(|cc| Ok(Box::new(app::TxApp::new(cc)))),
    )
}
