//! Fluent-inspired theme matching the Windows troubleshooter experience.
//!
//! Segoe UI and Segoe MDL2 Assets are loaded from the Windows font directory at
//! runtime when present (they always are on Windows 10/11); the built-in egui
//! fonts remain the fallback. No font is bundled, so the repository stays
//! license-clean.

use eframe::egui;
use egui::{Color32, FontFamily, FontId, RichText, Stroke, TextStyle};
use std::sync::Arc;
use tx_core::{CheckStatus, Severity};

/// Icon glyphs from Segoe MDL2 Assets. Each code point is checked against the
/// installed font by `install`; a missing font falls back to normal text.
pub mod glyph {
    pub const HOME: &str = "\u{E80F}";
    pub const SETTINGS: &str = "\u{E713}";
    pub const CHECK: &str = "\u{E73E}";
    pub const WARNING: &str = "\u{E7BA}";
    pub const ERROR: &str = "\u{E783}";
    pub const INFO: &str = "\u{E946}";
    pub const HISTORY: &str = "\u{E81C}";
    pub const SHIELD: &str = "\u{EA18}";
    pub const CANCEL: &str = "\u{E711}";
    pub const ADMIN: &str = "\u{E7EF}";
    pub const CLOCK: &str = "\u{E823}";
    pub const NETWORK: &str = "\u{E968}";
    pub const WIFI: &str = "\u{E701}";
    pub const BLUETOOTH: &str = "\u{E702}";
    pub const VOLUME: &str = "\u{E767}";
    pub const DISPLAY: &str = "\u{E7F4}";
    pub const PRINT: &str = "\u{E749}";
    pub const CAMERA: &str = "\u{E722}";
    pub const DEVICES: &str = "\u{E772}";
    pub const STORAGE: &str = "\u{EDA2}";
    pub const PROCESS: &str = "\u{E7F8}";
    pub const SPEED: &str = "\u{E9D9}";
    pub const UPDATE: &str = "\u{E777}";
    pub const BATTERY: &str = "\u{E7E8}";
    pub const REPAIR: &str = "\u{E90F}";
    pub const TASK: &str = "\u{E9D5}";
    pub const STARTUP: &str = "\u{E7B5}";
    pub const GLOBE: &str = "\u{E774}";
}

/// Fluent palette for one theme.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub card: Color32,
    pub text: Color32,
    pub secondary: Color32,
    pub border: Color32,
    pub accent: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub error: Color32,
    pub subtle: Color32,
    pub selected: Color32,
}

pub fn palette_for(dark: bool) -> Palette {
    if dark {
        Palette {
            bg: Color32::from_rgb(0x20, 0x20, 0x20),
            card: Color32::from_rgb(0x2B, 0x2B, 0x2B),
            text: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            secondary: Color32::from_rgb(0xC5, 0xC5, 0xC5),
            border: Color32::from_rgb(0x3A, 0x3A, 0x3A),
            accent: Color32::from_rgb(0x4C, 0xC2, 0xFF),
            success: Color32::from_rgb(0x6C, 0xCB, 0x5F),
            warning: Color32::from_rgb(0xFC, 0xE1, 0x00),
            error: Color32::from_rgb(0xFF, 0x99, 0xA4),
            subtle: Color32::from_rgb(0x33, 0x33, 0x33),
            selected: Color32::from_rgb(0x2D, 0x2D, 0x2D),
        }
    } else {
        Palette {
            bg: Color32::from_rgb(0xF3, 0xF3, 0xF3),
            card: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            text: Color32::from_rgb(0x1B, 0x1B, 0x1B),
            secondary: Color32::from_rgb(0x60, 0x60, 0x60),
            border: Color32::from_rgb(0xE5, 0xE5, 0xE5),
            accent: Color32::from_rgb(0x00, 0x67, 0xC0),
            success: Color32::from_rgb(0x0F, 0x7B, 0x0F),
            warning: Color32::from_rgb(0x9D, 0x5D, 0x00),
            error: Color32::from_rgb(0xC4, 0x2B, 0x1C),
            subtle: Color32::from_rgb(0xF7, 0xF7, 0xF7),
            selected: Color32::from_rgb(0xEC, 0xEC, 0xEC),
        }
    }
}

pub fn palette(ui: &egui::Ui) -> Palette {
    palette_for(ui.visuals().dark_mode)
}

pub fn semibold_family() -> FontFamily {
    FontFamily::Name(Arc::from("semibold"))
}

pub fn icons_family() -> FontFamily {
    FontFamily::Name(Arc::from("icons"))
}

/// Icon glyph styled with the MDL2 family.
pub fn icon(glyph: &str, size: f32) -> RichText {
    RichText::new(glyph).family(icons_family()).size(size)
}

/// Semi-bold text using Segoe UI Semibold when available.
pub fn semibold(text: impl Into<String>) -> RichText {
    RichText::new(text).family(semibold_family())
}

/// Load Segoe UI / MDL2 / Consolas from the Windows font directory.
pub fn install_fonts(ctx: &egui::Context) {
    let fonts_dir = std::path::PathBuf::from(
        std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string()),
    )
    .join("Fonts");

    let mut definitions = egui::FontDefinitions::default();
    let regular = load_font(&mut definitions, &fonts_dir, "segoeui.ttf", "segoe_ui");
    let semibold = load_font(
        &mut definitions,
        &fonts_dir,
        "seguisb.ttf",
        "segoe_ui_semibold",
    );
    let bold = load_font(
        &mut definitions,
        &fonts_dir,
        "segoeuib.ttf",
        "segoe_ui_bold",
    );
    let md_l2 = load_font(&mut definitions, &fonts_dir, "segmdl2.ttf", "segoe_mdl2");
    let consolas = load_font(&mut definitions, &fonts_dir, "consola.ttf", "consolas");

    let mut proportional = definitions
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if regular {
        proportional.insert(0, "segoe_ui".to_string());
    }
    definitions
        .families
        .insert(FontFamily::Proportional, proportional.clone());

    if semibold || regular {
        let mut family = Vec::new();
        if semibold {
            family.push("segoe_ui_semibold".to_string());
        }
        if regular {
            family.push("segoe_ui".to_string());
        }
        family.extend(proportional.iter().cloned());
        definitions
            .families
            .insert(FontFamily::Name(Arc::from("semibold")), family);
    }

    if bold || regular {
        let mut family = Vec::new();
        if bold {
            family.push("segoe_ui_bold".to_string());
        }
        if regular {
            family.push("segoe_ui".to_string());
        }
        family.extend(proportional.iter().cloned());
        definitions
            .families
            .insert(FontFamily::Name(Arc::from("bold")), family);
    }

    definitions.families.insert(
        FontFamily::Name(Arc::from("icons")),
        if md_l2 {
            vec!["segoe_mdl2".to_string()]
        } else {
            proportional.clone()
        },
    );

    if consolas {
        if let Some(monospace) = definitions.families.get_mut(&FontFamily::Monospace) {
            monospace.insert(0, "consolas".to_string());
        }
    }

    ctx.set_fonts(definitions);
}

fn load_font(
    definitions: &mut egui::FontDefinitions,
    dir: &std::path::Path,
    file: &str,
    key: &str,
) -> bool {
    let path = dir.join(file);
    match std::fs::read(&path) {
        Ok(bytes) => {
            definitions
                .font_data
                .insert(key.to_string(), Arc::new(egui::FontData::from_owned(bytes)));
            true
        }
        Err(err) => {
            tracing::warn!(font = %path.display(), %err, "font could not be loaded; using the fallback");
            false
        }
    }
}

/// Apply the Fluent visuals and typography.
pub fn apply(ctx: &egui::Context, dark: bool) {
    let p = palette_for(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = p.bg;
    visuals.window_fill = p.card;
    visuals.extreme_bg_color = if dark {
        Color32::from_rgb(0x1A, 0x1A, 0x1A)
    } else {
        Color32::WHITE
    };
    visuals.faint_bg_color = p.subtle;
    visuals.override_text_color = Some(p.text);
    visuals.hyperlink_color = p.accent;
    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.menu_corner_radius = egui::CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.weak_bg_fill = p.card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.card;
    visuals.widgets.inactive.weak_bg_fill = p.card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.selected;
    visuals.widgets.hovered.weak_bg_fill = p.selected;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.selected;
    visuals.widgets.active.weak_bg_fill = p.selected;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.open.bg_fill = p.selected;
    visuals.widgets.open.weak_bg_fill = p.selected;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    visuals.widgets.open.corner_radius = egui::CornerRadius::same(6);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 6.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.menu_margin = egui::Margin::same(8);
    style.text_styles = [
        (TextStyle::Heading, FontId::new(24.0, semibold_family())),
        (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(12.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(12.0, FontFamily::Monospace),
        ),
    ]
    .into();
    ctx.set_style(style);
}

// ---------------------------------------------------------------------------
// Widgets
// ---------------------------------------------------------------------------

/// Page title and optional subtitle, as in a Settings page header.
pub fn page_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.label(semibold(title).size(28.0));
    if let Some(subtitle) = subtitle {
        let p = palette(ui);
        ui.label(RichText::new(subtitle).size(13.0).color(p.secondary));
    }
    ui.add_space(14.0);
}

/// White rounded card with a hairline border.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(8)
        .inner_margin(egui::Margin::same(16))
        .show(ui, add)
        .inner
}

/// Section title inside a page (not inside a card).
pub fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(6.0);
    ui.label(semibold(title).size(16.0));
    ui.add_space(2.0);
}

pub fn primary_button(ui: &mut egui::Ui, label: impl Into<String>) -> egui::Response {
    let p = palette(ui);
    ui.add(
        egui::Button::new(RichText::new(label.into()).color(Color32::WHITE))
            .fill(p.accent)
            .corner_radius(4)
            .min_size(egui::vec2(0.0, 30.0)),
    )
}

pub fn secondary_button(ui: &mut egui::Ui, label: impl Into<String>) -> egui::Response {
    let p = palette(ui);
    ui.add(
        egui::Button::new(RichText::new(label.into()).color(p.text))
            .fill(p.card)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(4)
            .min_size(egui::vec2(0.0, 30.0)),
    )
}

pub fn link_button(ui: &mut egui::Ui, label: impl Into<String>) -> egui::Response {
    let p = palette(ui);
    ui.add(
        egui::Button::new(RichText::new(label.into()).color(p.accent))
            .frame(false)
            .corner_radius(4),
    )
}

pub fn status_glyph(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Passed => glyph::CHECK,
        CheckStatus::Warning => glyph::WARNING,
        CheckStatus::Failed | CheckStatus::Error => glyph::ERROR,
        CheckStatus::Skipped => glyph::INFO,
        CheckStatus::Cancelled => glyph::CANCEL,
    }
}

pub fn status_color(p: Palette, status: CheckStatus) -> Color32 {
    match status {
        CheckStatus::Passed => p.success,
        CheckStatus::Warning => p.warning,
        CheckStatus::Failed | CheckStatus::Error => p.error,
        CheckStatus::Skipped => p.secondary,
        CheckStatus::Cancelled => p.secondary,
    }
}

pub fn severity_color(p: Palette, severity: Severity) -> Color32 {
    match severity {
        Severity::Info => p.secondary,
        Severity::Low => p.accent,
        Severity::Medium => p.warning,
        Severity::High => p.error,
        Severity::Critical => p.error,
    }
}

pub fn severity_glyph(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => glyph::INFO,
        Severity::Low => glyph::INFO,
        Severity::Medium => glyph::WARNING,
        Severity::High | Severity::Critical => glyph::ERROR,
    }
}

/// A Microsoft-style list row: icon, title, description and a trailing action.
/// Returns true when the action was clicked.
pub fn troubleshooter_row(
    ui: &mut egui::Ui,
    icon_glyph: &str,
    title: &str,
    description: &str,
    running: bool,
    enabled: bool,
) -> bool {
    let p = palette(ui);
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.add_space(2.0);
        ui.label(icon(icon_glyph, 22.0).color(p.accent));
        ui.add_space(6.0);
        ui.vertical(|ui| {
            ui.label(semibold(title).size(14.0));
            ui.label(RichText::new(description).size(12.0).color(p.secondary));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let button = if running {
                egui::Button::new(RichText::new("Running…").color(Color32::WHITE)).fill(p.accent)
            } else if enabled {
                egui::Button::new(RichText::new("Run").color(Color32::WHITE)).fill(p.accent)
            } else {
                egui::Button::new(RichText::new("Run").color(p.secondary)).fill(p.subtle)
            };
            if ui
                .add_enabled(
                    enabled,
                    button.corner_radius(4).min_size(egui::vec2(0.0, 30.0)),
                )
                .clicked()
            {
                clicked = true;
            }
        });
    });
    clicked
}

/// Label/value row for `egui::Grid`.
pub fn definition_row(ui: &mut egui::Ui, label: &str, value: &str) {
    let p = palette(ui);
    ui.label(RichText::new(label).size(13.0).color(p.secondary));
    ui.label(RichText::new(value).size(13.0));
    ui.end_row();
}

pub fn empty_state(ui: &mut egui::Ui, glyph_text: &str, title: &str, body: &str) {
    let p = palette(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(18.0);
        ui.label(icon(glyph_text, 36.0).color(p.secondary));
        ui.add_space(4.0);
        ui.label(semibold(title).size(16.0));
        ui.label(RichText::new(body).size(13.0).color(p.secondary));
        ui.add_space(18.0);
    });
}
