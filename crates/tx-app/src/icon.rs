//! Window icon data.
//!
//! `assets/icon-64.rgba` is a 64x64 RGBA image generated from `assets/icon.png`
//! by `assets/make-icon.ps1`. It is embedded at compile time so the running
//! window shows the same mark as the executable without any image decoder.

pub const WIDTH: u32 = 64;
pub const HEIGHT: u32 = 64;
pub const RGBA: &[u8] = include_bytes!("../../../assets/icon-64.rgba");

/// Icon in the shape egui expects.
pub fn icon_data() -> eframe::egui::IconData {
    eframe::egui::IconData {
        rgba: RGBA.to_vec(),
        width: WIDTH,
        height: HEIGHT,
    }
}
