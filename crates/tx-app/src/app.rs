//! Application state and views.
//!
//! The UI is a thin subscriber to the engine: diagnostic work runs on a Tokio
//! runtime, results and progress arrive over a channel, and nothing is
//! displayed that the engine did not produce. The look follows the Windows
//! troubleshooter: Segoe UI, Fluent cards, Settings-style navigation.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use egui::{Color32, RichText};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use tx_core::{
    DiagnosticConfig, DiagnosticContext, DiagnosticReport, Engine, Finding, ProgressEvent,
    ProgressSink, RecommendedAction, RepairContext,
};
use tx_history::{HistoryStore, RepairSummary, ReportSummary};
use tx_permissions::PermissionStatus;
use tx_platform::system::{self, OsInfo};
use tx_plugin_api::{PluginDescriptor, PluginPolicy, PluginStatus};
use tx_repair::{builtin_manager, PreparedRepair, RepairManager, RepairOutcome};
use tx_reporting::{ReportBundle, ReportFormat};

use crate::theme::{self, glyph};

/// Messages sent from the worker runtime back to the UI thread.
enum WorkerMsg {
    Started(String),
    Progress(String),
    Report(Box<DiagnosticReport>),
    Failed { id: String, error: String },
    BatchDone,
    RepairPrepared(Box<PreparedRepair>),
    RepairFailed(String),
    RepairDone(Box<RepairOutcome>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Dashboard,
    Troubleshooters,
    Results,
    Repairs,
    History,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Theme {
    Dark,
    Light,
}

/// Groups shown on the troubleshooter page, in Windows order.
const CATEGORIES: &[(&str, &[&str])] = &[
    ("Connectivity", &["network", "dns", "wifi", "bluetooth"]),
    (
        "Hardware and sound",
        &[
            "audio", "display", "printing", "camera", "devices", "storage",
        ],
    ),
    (
        "System and security",
        &["windows-update", "system-files", "security", "startup"],
    ),
    (
        "Performance and reliability",
        &["services", "task-scheduler", "performance", "power", "time"],
    ),
];

pub struct TxApp {
    runtime: tokio::runtime::Runtime,
    engine: Engine,
    repair_manager: RepairManager,
    permissions: PermissionStatus,
    os: OsInfo,
    data_dir: PathBuf,

    theme: Theme,
    theme_applied: Option<Theme>,
    screen: Screen,

    running: bool,
    active_id: Option<String>,
    cancel: Option<CancellationToken>,
    progress: Vec<String>,
    reports: Vec<DiagnosticReport>,
    selected_report: Option<Uuid>,
    errors: Vec<String>,
    status: String,

    repair_targets: HashMap<Uuid, String>,
    prepared: Option<PreparedRepair>,
    repair_outcome: Option<RepairOutcome>,
    repair_log: Vec<String>,

    history: Option<HistoryStore>,
    history_reports: Vec<ReportSummary>,
    history_repairs: Vec<RepairSummary>,

    plugins: Vec<PluginDescriptor>,
    export_status: Option<String>,

    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
}

impl TxApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install_fonts(&cc.egui_ctx);

        let registry = tx_diagnostics::builtin_registry();
        let engine = Engine::new(Arc::new(registry), DiagnosticConfig::default());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let data_dir = tx_core::util::default_data_dir();
        let history = HistoryStore::open(data_dir.join("history.db")).ok();
        let (history_reports, history_repairs) = history
            .as_ref()
            .map(|store| {
                (
                    store.list_reports(50).unwrap_or_default(),
                    store.list_repairs(50).unwrap_or_default(),
                )
            })
            .unwrap_or_default();

        let plugins = tx_plugin_api::discover(data_dir.join("plugins"), &PluginPolicy::default());
        let permissions = tx_permissions::status();
        let os = system::os_info();
        let (tx, rx) = mpsc::channel();

        theme::apply(&cc.egui_ctx, false);

        Self {
            runtime,
            engine,
            repair_manager: builtin_manager(),
            permissions,
            os,
            data_dir,
            theme: Theme::Light,
            theme_applied: Some(Theme::Light),
            screen: Screen::Dashboard,
            running: false,
            active_id: None,
            cancel: None,
            progress: Vec::new(),
            reports: Vec::new(),
            selected_report: None,
            errors: Vec::new(),
            status: "Idle".to_string(),
            repair_targets: HashMap::new(),
            prepared: None,
            repair_outcome: None,
            repair_log: Vec::new(),
            history,
            history_reports,
            history_repairs,
            plugins,
            export_status: None,
            tx,
            rx,
        }
    }

    // -----------------------------------------------------------------
    // Background work
    // -----------------------------------------------------------------

    fn start_run(&mut self, ids: Vec<String>, ui_ctx: &egui::Context) {
        self.start_run_with(ids, ui_ctx, 1);
    }

    /// Run a batch, optionally with bounded concurrency. Concurrency only
    /// changes wall time; each module still runs independently.
    fn start_run_with(&mut self, ids: Vec<String>, ui_ctx: &egui::Context, concurrency: usize) {
        if self.running || ids.is_empty() {
            return;
        }
        self.running = true;
        self.errors.clear();
        self.progress.clear();
        self.status = format!("Running {} troubleshooter(s)…", ids.len());
        let parallel = concurrency > 1 && ids.len() > 1;

        let (sink, mut progress_rx) = ProgressSink::channel();
        let diagnostic_ctx = DiagnosticContext::builder()
            .elevated(self.permissions.elevated)
            .progress(sink)
            .config(self.engine.config().clone())
            .build();
        self.cancel = Some(diagnostic_ctx.cancel.clone());

        let engine = self.engine.clone();
        let tx = self.tx.clone();
        let repaint = ui_ctx.clone();
        self.runtime.spawn(async move {
            let progress_tx = tx.clone();
            let progress_repaint = repaint.clone();
            let forward = tokio::spawn(async move {
                while let Some(event) = progress_rx.recv().await {
                    let _ = progress_tx.send(WorkerMsg::Progress(progress_text(event)));
                    progress_repaint.request_repaint();
                }
            });

            if parallel {
                let runs = engine
                    .run_many_concurrent(&ids, &diagnostic_ctx, concurrency)
                    .await;
                for run in runs {
                    match run.result {
                        Ok(report) => {
                            let _ = tx.send(WorkerMsg::Report(Box::new(report)));
                        }
                        Err(err) => {
                            let _ = tx.send(WorkerMsg::Failed {
                                id: run.id,
                                error: err.to_string(),
                            });
                        }
                    }
                    repaint.request_repaint();
                }
            } else {
                for id in ids {
                    let _ = tx.send(WorkerMsg::Started(id.clone()));
                    repaint.request_repaint();
                    match engine.run(&id, &diagnostic_ctx).await {
                        Ok(report) => {
                            let _ = tx.send(WorkerMsg::Report(Box::new(report)));
                        }
                        Err(err) => {
                            let _ = tx.send(WorkerMsg::Failed {
                                id,
                                error: err.to_string(),
                            });
                        }
                    }
                    repaint.request_repaint();
                }
            }

            forward.abort();
            let _ = tx.send(WorkerMsg::BatchDone);
            repaint.request_repaint();
        });
    }

    fn cancel_run(&mut self) {
        if let Some(token) = &self.cancel {
            token.cancel();
            self.status = "Cancelling…".to_string();
        }
    }

    fn prepare_repair(
        &mut self,
        finding: &Finding,
        action_id: String,
        target: String,
        ui_ctx: &egui::Context,
    ) {
        let target = target.trim().to_string();
        if needs_target(&action_id) && target.is_empty() {
            self.status = format!(
                "{action_id} needs a target: enter a service name (or adapter index) first"
            );
            self.repair_log.push(self.status.clone());
            return;
        }
        let manager = self.repair_manager.clone();
        let tx = self.tx.clone();
        let repaint = ui_ctx.clone();
        let mut repair_ctx = RepairContext::new();
        repair_ctx.elevated = self.permissions.elevated;
        let codes = vec![finding.code.clone()];
        let target = needs_target(&action_id).then_some(target);
        self.status = format!("Preparing repair '{action_id}'…");
        self.runtime.spawn(async move {
            let result = manager
                .prepare(&action_id, codes, target, &repair_ctx)
                .await;
            match result {
                Ok(prepared) => {
                    let _ = tx.send(WorkerMsg::RepairPrepared(Box::new(prepared)));
                }
                Err(err) => {
                    let _ = tx.send(WorkerMsg::RepairFailed(err.to_string()));
                }
            }
            repaint.request_repaint();
        });
    }

    fn run_prepared(&mut self, ui_ctx: &egui::Context) {
        let Some(mut prepared) = self.prepared.clone() else {
            return;
        };
        RepairManager::approve(&mut prepared);
        let manager = self.repair_manager.clone();
        let tx = self.tx.clone();
        let repaint = ui_ctx.clone();
        let mut repair_ctx = RepairContext::new();
        repair_ctx.elevated = self.permissions.elevated;
        self.status = format!("Running repair '{}'…", prepared.record.action_id);
        self.runtime.spawn(async move {
            let result = manager.run(prepared, &repair_ctx).await;
            match result {
                Ok(outcome) => {
                    let _ = tx.send(WorkerMsg::RepairDone(Box::new(outcome)));
                }
                Err(err) => {
                    let _ = tx.send(WorkerMsg::RepairFailed(err.to_string()));
                }
            }
            repaint.request_repaint();
        });
    }

    fn drain_messages(&mut self) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                WorkerMsg::Started(id) => {
                    self.active_id = Some(id.clone());
                    self.status = format!("Running {id}…");
                }
                WorkerMsg::Progress(text) => {
                    if self.progress.len() >= 300 {
                        self.progress.remove(0);
                    }
                    self.progress.push(text);
                }
                WorkerMsg::Report(report) => {
                    if let Some(history) = &self.history {
                        if let Err(err) = history.save_report(&report) {
                            self.errors.push(format!("history: {err}"));
                        }
                    }
                    self.selected_report = Some(report.id);
                    self.reports.insert(0, *report);
                    self.refresh_history();
                }
                WorkerMsg::Failed { id, error } => {
                    self.errors.push(format!("{id}: {error}"));
                }
                WorkerMsg::BatchDone => {
                    self.running = false;
                    self.cancel = None;
                    self.active_id = None;
                    self.status = "Finished".to_string();
                }
                WorkerMsg::RepairPrepared(prepared) => {
                    self.prepared = Some(*prepared);
                    self.screen = Screen::Repairs;
                    self.status = "Repair prepared - review and approve".to_string();
                }
                WorkerMsg::RepairFailed(error) => {
                    self.repair_log.push(format!("error: {error}"));
                    self.status = "Repair failed to start".to_string();
                }
                WorkerMsg::RepairDone(outcome) => {
                    if let Some(history) = &self.history {
                        if let Err(err) = history.save_repair(&outcome.record) {
                            self.repair_log.push(format!("history: {err}"));
                        }
                    }
                    self.repair_log.push(format!(
                        "{}: {}",
                        outcome.record.action_title,
                        outcome.record.state.label()
                    ));
                    self.prepared = None;
                    self.repair_outcome = Some(*outcome);
                    self.status = "Repair finished".to_string();
                    self.refresh_history();
                }
            }
        }
    }

    fn refresh_history(&mut self) {
        if let Some(history) = &self.history {
            self.history_reports = history.list_reports(50).unwrap_or_default();
            self.history_repairs = history.list_repairs(50).unwrap_or_default();
        }
    }

    fn export(&mut self, report: &DiagnosticReport, format: ReportFormat) {
        let bundle = ReportBundle::new(vec![report.clone()]);
        let text = bundle.render(format);
        let dir = self.data_dir.join("exports");
        let _ = std::fs::create_dir_all(&dir);
        let name = format!(
            "tx-report-{}.{}",
            chrono::Utc::now().format("%Y%m%d-%H%M%S"),
            format.extension()
        );
        let path = dir.join(name);
        match std::fs::write(&path, text) {
            Ok(()) => self.export_status = Some(format!("Saved {}", path.display())),
            Err(err) => self.export_status = Some(format!("Export failed: {err}")),
        }
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if self.theme_applied != Some(self.theme) {
            theme::apply(ctx, self.theme == Theme::Dark);
            self.theme_applied = Some(self.theme);
        }
    }

    // -----------------------------------------------------------------
    // Chrome
    // -----------------------------------------------------------------

    fn top_bar(&mut self, ctx: &egui::Context) {
        let p = theme::palette_for(self.theme == Theme::Dark);
        egui::TopBottomPanel::top("top")
            .frame(
                egui::Frame::new()
                    .fill(p.bg)
                    .inner_margin(egui::Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(theme::icon(glyph::REPAIR, 20.0).color(p.accent));
                    ui.label(theme::semibold("TroubleshooterX").size(18.0));
                    ui.label(
                        RichText::new("Windows diagnostics and repair")
                            .size(12.0)
                            .color(p.secondary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_label = match self.theme {
                            Theme::Dark => "Light",
                            Theme::Light => "Dark",
                        };
                        if theme::link_button(ui, theme_label).clicked() {
                            self.theme = match self.theme {
                                Theme::Dark => Theme::Light,
                                Theme::Light => Theme::Dark,
                            };
                        }
                        if self.permissions.elevated {
                            ui.label(theme::icon(glyph::SHIELD, 14.0).color(p.success));
                            ui.label(RichText::new("Administrator").size(12.0).color(p.success));
                        } else {
                            ui.label(theme::icon(glyph::ADMIN, 14.0).color(p.secondary));
                            ui.label(RichText::new("Standard user").size(12.0).color(p.secondary));
                        }
                        if self.running {
                            ui.spinner();
                        }
                    });
                });
            });
    }

    fn nav_item(&mut self, ui: &mut egui::Ui, screen: Screen, glyph_text: &str, label: &str) {
        let p = theme::palette(ui);
        let selected = self.screen == screen;
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), egui::Sense::click());
        if response.clicked() {
            self.screen = screen;
        }
        let hovered = response.hovered();
        let fill = if selected {
            p.selected
        } else if hovered {
            p.subtle
        } else {
            Color32::TRANSPARENT
        };
        if fill != Color32::TRANSPARENT {
            ui.painter().rect_filled(rect, 6, fill);
        }
        if selected {
            let bar = egui::Rect::from_min_size(
                rect.left_top() + egui::vec2(0.0, 9.0),
                egui::vec2(3.0, rect.height() - 18.0),
            );
            ui.painter().rect_filled(bar, 2, p.accent);
        }
        ui.painter().text(
            rect.left_center() + egui::vec2(16.0, 0.0),
            egui::Align2::LEFT_CENTER,
            glyph_text,
            egui::FontId::new(16.0, theme::icons_family()),
            if selected { p.accent } else { p.secondary },
        );
        ui.painter().text(
            rect.left_center() + egui::vec2(44.0, 0.0),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::new(
                14.0,
                if selected {
                    theme::semibold_family()
                } else {
                    egui::FontFamily::Proportional
                },
            ),
            p.text,
        );
    }

    fn nav_panel(&mut self, ctx: &egui::Context) {
        let p = theme::palette_for(self.theme == Theme::Dark);
        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(212.0)
            .frame(
                egui::Frame::new()
                    .fill(p.bg)
                    .inner_margin(egui::Margin::symmetric(8, 10)),
            )
            .show(ctx, |ui| {
                let nav = [
                    (Screen::Dashboard, glyph::HOME, "Home"),
                    (Screen::Troubleshooters, glyph::REPAIR, "Troubleshooters"),
                    (Screen::Results, glyph::CHECK, "Results"),
                    (Screen::Repairs, glyph::SHIELD, "Repairs"),
                    (Screen::History, glyph::HISTORY, "History"),
                    (Screen::Settings, glyph::SETTINGS, "Settings"),
                ];
                for (screen, glyph_text, label) in nav {
                    self.nav_item(ui, screen, glyph_text, label);
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Status")
                        .size(12.0)
                        .color(p.secondary)
                        .family(theme::semibold_family()),
                );
                ui.label(RichText::new(&self.status).size(12.0));
                if let Some(id) = &self.active_id {
                    ui.label(RichText::new(id).size(11.0).color(p.secondary));
                }
                if self.running && theme::secondary_button(ui, "Cancel run").clicked() {
                    self.cancel_run();
                }
                if !self.errors.is_empty() {
                    ui.label(
                        RichText::new(format!("{} error(s)", self.errors.len()))
                            .size(11.0)
                            .color(p.error),
                    );
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION")))
                            .size(11.0)
                            .color(p.secondary),
                    );
                    ui.label(
                        RichText::new("Offline by design")
                            .size(11.0)
                            .color(p.secondary),
                    );
                });
            });
    }

    // -----------------------------------------------------------------
    // Pages
    // -----------------------------------------------------------------

    fn dashboard(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui);
        theme::page_header(
            ui,
            "Troubleshoot",
            Some("Keep your PC running smoothly. TroubleshooterX checks Windows and explains what it finds."),
        );

        let mut run_quick = false;
        let mut run_all = false;
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::icon(glyph::SHIELD, 30.0).color(p.accent));
                ui.vertical(|ui| {
                    ui.label(theme::semibold("Recommended troubleshooting").size(17.0));
                    ui.label(
                        RichText::new(
                            "Scan the most common sources of trouble: connectivity, name resolution, storage and the devices behind them.",
                        )
                        .size(13.0)
                        .color(p.secondary),
                    );
                });
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if theme::primary_button(ui, "Run quick scan")
                    .on_hover_text("Network, DNS and storage")
                    .clicked()
                {
                    run_quick = true;
                }
                if theme::secondary_button(ui, "Run all troubleshooters").clicked() {
                    run_all = true;
                }
            });
        });

        if self.running {
            ui.add_space(10.0);
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(theme::semibold("Running diagnostics").size(15.0));
                });
                ui.add(
                    egui::ProgressBar::new(0.35).animate(true).text(
                        self.active_id
                            .clone()
                            .unwrap_or_else(|| "Working…".to_string()),
                    ),
                );
                if let Some(last) = self.progress.last() {
                    ui.label(RichText::new(last).size(12.0).color(p.secondary));
                }
            });
        }

        ui.add_space(10.0);
        theme::card(ui, |ui| {
            ui.label(theme::semibold("Device").size(15.0));
            egui::Grid::new("dashboard-device")
                .num_columns(2)
                .spacing([24.0, 4.0])
                .show(ui, |ui| {
                    theme::definition_row(ui, "Name", &self.os.computer_name);
                    theme::definition_row(
                        ui,
                        "Windows",
                        &format!(
                            "{} {} (build {})",
                            self.os.os_name, self.os.display_version, self.os.build
                        ),
                    );
                    theme::definition_row(ui, "Architecture", &self.os.architecture);
                    theme::definition_row(
                        ui,
                        "Privileges",
                        if self.permissions.elevated {
                            "Administrator"
                        } else {
                            "Standard user (read-only diagnostics)"
                        },
                    );
                    theme::definition_row(ui, "Data", &self.data_dir.display().to_string());
                });
        });

        ui.add_space(10.0);
        theme::section(ui, "Recent results");
        theme::card(ui, |ui| {
            if self.reports.is_empty() {
                theme::empty_state(
                    ui,
                    glyph::REPAIR,
                    "No results yet",
                    "Run a troubleshooter to see findings, evidence and recommended actions here.",
                );
            } else {
                let latest: Vec<DiagnosticReport> = self.reports.iter().take(4).cloned().collect();
                for (index, report) in latest.iter().enumerate() {
                    if index > 0 {
                        ui.separator();
                    }
                    let ok = report.findings.is_empty();
                    ui.horizontal(|ui| {
                        ui.label(
                            theme::icon(if ok { glyph::CHECK } else { glyph::WARNING }, 16.0)
                                .color(if ok { p.success } else { p.warning }),
                        );
                        ui.vertical(|ui| {
                            ui.label(theme::semibold(&report.troubleshooter_name).size(14.0));
                            ui.label(
                                RichText::new(format!(
                                    "{} - {} finding(s) - {} ms",
                                    report.finished_at.format("%Y-%m-%d %H:%M"),
                                    report.findings.len(),
                                    report.duration_ms
                                ))
                                .size(12.0)
                                .color(p.secondary),
                            );
                        });
                    });
                }
                ui.add_space(4.0);
                if theme::link_button(ui, "Open results").clicked() {
                    self.screen = Screen::Results;
                }
            }
        });

        if !self.errors.is_empty() {
            ui.add_space(10.0);
            theme::card(ui, |ui| {
                ui.label(theme::semibold("Errors in this session").size(15.0));
                for error in &self.errors {
                    ui.label(RichText::new(error).size(12.0).color(p.error));
                }
            });
        }

        if run_quick {
            self.start_run(
                vec!["network".into(), "dns".into(), "storage".into()],
                ui.ctx(),
            );
        }
        if run_all {
            let ids = self.engine.registry().ids();
            self.start_run_with(ids, ui.ctx(), sweep_concurrency());
        }
    }

    fn troubleshooters_screen(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui);
        theme::page_header(
            ui,
            "Other troubleshooters",
            Some("If a specific part of Windows is not working, run its troubleshooter."),
        );

        let modules: Vec<(String, String, String)> = self
            .engine
            .registry()
            .list()
            .iter()
            .map(|module| {
                (
                    module.id().to_string(),
                    module.name().to_string(),
                    module.description().to_string(),
                )
            })
            .collect();
        let mut run_module: Option<String> = None;
        let mut run_all = false;

        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.running, egui::Button::new("Run all"))
                .clicked()
            {
                run_all = true;
            }
            ui.label(
                RichText::new(format!("{} troubleshooters", modules.len()))
                    .size(12.0)
                    .color(p.secondary),
            );
        });
        ui.add_space(6.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (category, ids) in CATEGORIES {
                let in_group: Vec<&(String, String, String)> = modules
                    .iter()
                    .filter(|(id, _, _)| ids.contains(&id.as_str()))
                    .collect();
                if in_group.is_empty() {
                    continue;
                }
                theme::section(ui, category);
                theme::card(ui, |ui| {
                    for (index, (id, name, description)) in in_group.iter().enumerate() {
                        if index > 0 {
                            ui.separator();
                        }
                        if theme::troubleshooter_row(
                            ui,
                            module_icon(id),
                            name,
                            description,
                            self.running && self.active_id.as_deref() == Some(id.as_str()),
                            !self.running,
                        ) {
                            run_module = Some(id.clone());
                        }
                    }
                });
            }
        });

        if let Some(id) = run_module {
            self.start_run(vec![id], ui.ctx());
        }
        if run_all {
            let ids = modules.iter().map(|(id, _, _)| id.clone()).collect();
            self.start_run_with(ids, ui.ctx(), sweep_concurrency());
        }
    }

    fn results_screen(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui);
        theme::page_header(ui, "Troubleshooting results", None);
        if self.reports.is_empty() {
            theme::card(ui, |ui| {
                theme::empty_state(
                    ui,
                    glyph::CHECK,
                    "No results yet",
                    "Run a troubleshooter first; its findings and evidence appear here.",
                );
                if theme::link_button(ui, "Go to troubleshooters").clicked() {
                    self.screen = Screen::Troubleshooters;
                }
            });
            return;
        }

        let options: Vec<(Uuid, String)> = self
            .reports
            .iter()
            .map(|report| {
                (
                    report.id,
                    format!(
                        "{} - {} - {} finding(s)",
                        report.troubleshooter_name,
                        report.finished_at.format("%Y-%m-%d %H:%M:%S"),
                        report.findings.len()
                    ),
                )
            })
            .collect();
        let selected = self.selected_report.unwrap_or(options[0].0);
        let selected_label = options
            .iter()
            .find(|(id, _)| *id == selected)
            .map(|(_, label)| label.clone())
            .unwrap_or_default();
        egui::ComboBox::from_id_salt("report-picker")
            .width(440.0)
            .selected_text(selected_label)
            .show_ui(ui, |ui| {
                for (id, label) in &options {
                    if ui.selectable_label(selected == *id, label).clicked() {
                        self.selected_report = Some(*id);
                    }
                }
            });

        let Some(report) = self
            .reports
            .iter()
            .find(|report| report.id == self.selected_report.unwrap_or(selected))
            .cloned()
        else {
            return;
        };

        ui.add_space(8.0);
        let ok = report.findings.is_empty();
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    theme::icon(if ok { glyph::CHECK } else { glyph::WARNING }, 30.0)
                        .color(if ok { p.success } else { p.warning }),
                );
                ui.vertical(|ui| {
                    ui.label(
                        theme::semibold(if ok {
                            "Troubleshooter completed"
                        } else {
                            "Problems found"
                        })
                        .size(19.0),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} - {} checks - {} ms",
                            report.troubleshooter_name,
                            report.checks.len(),
                            report.duration_ms
                        ))
                        .size(12.0)
                        .color(p.secondary),
                    );
                });
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for format in [
                    ReportFormat::Text,
                    ReportFormat::Markdown,
                    ReportFormat::Json,
                    ReportFormat::Html,
                ] {
                    if theme::secondary_button(ui, format!("Export {}", format.label())).clicked() {
                        self.export(&report, format);
                    }
                }
            });
            if let Some(status) = &self.export_status {
                ui.label(RichText::new(status).size(11.0).color(p.secondary));
            }
        });

        ui.add_space(10.0);
        egui::ScrollArea::vertical().show(ui, |ui| self.render_report(ui, &report));
    }

    fn render_report(&mut self, ui: &mut egui::Ui, report: &DiagnosticReport) {
        let p = theme::palette(ui);

        if !report.root_causes.is_empty() {
            theme::section(ui, "Root cause");
            for root in &report.root_causes {
                theme::card(ui, |ui| {
                    ui.label(
                        RichText::new("ROOT CAUSE")
                            .size(11.0)
                            .color(p.accent)
                            .family(theme::semibold_family()),
                    );
                    ui.label(theme::semibold(&root.title).size(16.0));
                    ui.label(
                        RichText::new(format!(
                            "{} - {:?} - {} symptom(s)",
                            root.code,
                            root.confidence,
                            root.symptom_finding_ids.len()
                        ))
                        .size(12.0)
                        .color(p.secondary),
                    );
                    ui.label(&root.explanation);
                });
            }
        }

        theme::section(
            ui,
            if report.findings.is_empty() {
                "Findings"
            } else {
                "Problems found"
            },
        );
        if report.findings.is_empty() {
            theme::card(ui, |ui| {
                ui.label("Windows reported no problems in the checked areas.");
            });
        }
        for finding in &report.findings {
            self.finding_card(ui, report, finding);
        }

        ui.add_space(4.0);
        egui::CollapsingHeader::new(theme::semibold("View detailed information"))
            .default_open(false)
            .show(ui, |ui| {
                theme::section(ui, "Checks");
                theme::card(ui, |ui| {
                    for check in &report.checks {
                        let color = theme::status_color(p, check.status);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                theme::icon(theme::status_glyph(check.status), 14.0).color(color),
                            );
                            ui.label(theme::semibold(&check.id).size(13.0));
                            ui.label(RichText::new(&check.detail).size(12.0).color(p.secondary));
                            ui.label(
                                RichText::new(format!("{} ms", check.duration_ms))
                                    .size(11.0)
                                    .color(p.secondary),
                            );
                        });
                    }
                });

                if !report.evidence.is_empty() {
                    theme::section(ui, "Evidence");
                    for item in &report.evidence {
                        let json = serde_json::to_string_pretty(&item.value).unwrap_or_default();
                        egui::CollapsingHeader::new(format!(
                            "{} - {}",
                            item.source, item.description
                        ))
                        .id_salt(item.id)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} [{}]{}",
                                    item.id,
                                    item.category,
                                    if item.truncated { " (truncated)" } else { "" }
                                ))
                                .size(11.0)
                                .color(p.secondary),
                            );
                            egui::ScrollArea::horizontal().show(ui, |ui| {
                                ui.monospace(json);
                            });
                        });
                    }
                }

                if !report.notes.is_empty() {
                    theme::section(ui, "Notes");
                    for note in &report.notes {
                        ui.label(format!("- {note}"));
                    }
                }

                if !report.collection_errors.is_empty() {
                    theme::section(ui, "Collection errors");
                    for error in &report.collection_errors {
                        ui.label(RichText::new(error).size(12.0).color(p.error));
                    }
                }
            });
    }

    fn finding_card(&mut self, ui: &mut egui::Ui, report: &DiagnosticReport, finding: &Finding) {
        let p = theme::palette(ui);
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    theme::icon(theme::severity_glyph(finding.severity), 18.0)
                        .color(theme::severity_color(p, finding.severity)),
                );
                ui.label(theme::semibold(&finding.title).size(15.0));
                ui.label(
                    RichText::new(format!("{} - {:?}", finding.code, finding.confidence))
                        .size(11.0)
                        .color(p.secondary),
                );
                if finding.requires_admin {
                    ui.label(theme::icon(glyph::SHIELD, 13.0).color(p.secondary));
                }
            });
            ui.label(&finding.description);
            if let Some(cause) = &finding.possible_cause {
                ui.label(
                    RichText::new(format!("Possible cause: {cause}"))
                        .size(12.0)
                        .color(p.secondary),
                );
            }

            for action in &finding.recommended_actions {
                match &action.repair_id {
                    Some(repair_id) => {
                        self.repair_controls(ui, finding, action, repair_id.clone());
                    }
                    None => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(theme::icon(glyph::INFO, 13.0).color(p.accent));
                            ui.label(theme::semibold(&action.label).size(12.0));
                            ui.label(
                                RichText::new(&action.explanation)
                                    .size(12.0)
                                    .color(p.secondary),
                            );
                        });
                    }
                }
            }

            egui::CollapsingHeader::new("Details")
                .id_salt(finding.id)
                .show(ui, |ui| {
                    ui.label(format!("Subsystem: {:?}", finding.subsystem));
                    ui.label(format!("Detection: {}", finding.detection_method));
                    if !finding.dependencies.is_empty() {
                        ui.label(format!("Depends on: {}", finding.dependencies.join(", ")));
                    }
                    if let Some(parent) = finding.symptom_of {
                        ui.label(format!("Symptom of finding {parent}"));
                    }
                    let evidence = report.evidence_for(finding);
                    if evidence.is_empty() {
                        ui.label(
                            RichText::new("No evidence linked")
                                .size(11.0)
                                .color(p.secondary),
                        );
                    } else {
                        for item in evidence {
                            ui.label(
                                RichText::new(format!(
                                    "{} - {} ({})",
                                    item.id, item.description, item.source
                                ))
                                .size(11.0)
                                .color(p.secondary),
                            );
                        }
                    }
                });
        });
    }

    fn repair_controls(
        &mut self,
        ui: &mut egui::Ui,
        finding: &Finding,
        action: &RecommendedAction,
        repair_id: String,
    ) {
        let p = theme::palette(ui);
        let mut target_value = {
            let entry = self.repair_targets.entry(finding.id).or_insert_with(|| {
                action
                    .target
                    .clone()
                    .unwrap_or_else(|| default_target(&finding.code))
            });
            entry.clone()
        };
        let target_needed = needs_target(&repair_id);
        let target_missing = target_needed && target_value.trim().is_empty();
        let mut requested = false;

        ui.horizontal_wrapped(|ui| {
            if target_needed {
                ui.label(RichText::new("Target").size(12.0).color(p.secondary));
                ui.add(
                    egui::TextEdit::singleline(&mut target_value)
                        .desired_width(170.0)
                        .hint_text("service name or interface index"),
                );
                if target_missing {
                    ui.label(RichText::new("required").size(11.0).color(p.warning));
                }
            }
            if ui
                .add_enabled(
                    !self.running && !self.repair_pending() && !target_missing,
                    egui::Button::new(
                        RichText::new(format!("Prepare: {}", action.label)).color(Color32::WHITE),
                    )
                    .fill(p.accent)
                    .corner_radius(4),
                )
                .clicked()
            {
                requested = true;
            }
            if action.requires_admin && !self.permissions.elevated {
                ui.label(theme::icon(glyph::SHIELD, 12.0).color(p.warning));
                ui.label(
                    RichText::new("requires elevation")
                        .size(11.0)
                        .color(p.warning),
                );
            }
            if action.disruptive {
                ui.label(RichText::new("disruptive").size(11.0).color(p.warning));
            }
        });
        self.repair_targets.insert(finding.id, target_value.clone());
        if requested {
            self.prepare_repair(finding, repair_id, target_value, ui.ctx());
        }
    }

    fn repair_pending(&self) -> bool {
        matches!(
            self.prepared.as_ref().map(|p| p.record.state),
            Some(tx_core::RepairState::AwaitingApproval) | Some(tx_core::RepairState::Proposed)
        )
    }

    fn repairs_screen(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui);
        theme::page_header(
            ui,
            "Repairs",
            Some("Review and approve repairs. Nothing runs without your approval, and every result is verified."),
        );

        let mut approve = false;
        let mut discard = false;
        if let Some(prepared) = self.prepared.clone() {
            theme::card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::icon(glyph::REPAIR, 20.0).color(p.accent));
                    ui.label(theme::semibold(&prepared.record.action_title).size(17.0));
                });
                ui.label(
                    RichText::new(format!(
                        "{} - risk {} - admin {} - disruptive {}",
                        prepared.record.action_id,
                        prepared.action.risk().label(),
                        prepared.action.requires_admin(),
                        prepared.action.disruptive()
                    ))
                    .size(12.0)
                    .color(p.secondary),
                );
                ui.label(prepared.action.description());
                ui.label(
                    RichText::new(format!("Impact: {}", prepared.action.impact()))
                        .size(12.0)
                        .color(p.secondary),
                );
                if let Some(target) = &prepared.target {
                    ui.label(format!("Target: {target}"));
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if prepared.validation.ok {
                        ui.label(theme::icon(glyph::CHECK, 14.0).color(p.success));
                        ui.label(
                            RichText::new(&prepared.validation.summary)
                                .size(12.0)
                                .color(p.success),
                        );
                    } else {
                        ui.label(theme::icon(glyph::WARNING, 14.0).color(p.warning));
                        ui.label(
                            RichText::new(&prepared.validation.summary)
                                .size(12.0)
                                .color(p.warning),
                        );
                    }
                });
                for detail in &prepared.validation.details {
                    ui.label(RichText::new(detail).size(11.0).color(p.secondary));
                }
                for warning in &prepared.validation.warnings {
                    ui.label(RichText::new(warning).size(11.0).color(p.warning));
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            prepared.validation.ok,
                            egui::Button::new(
                                RichText::new("Approve and run").color(Color32::WHITE),
                            )
                            .fill(p.accent)
                            .corner_radius(4),
                        )
                        .clicked()
                    {
                        approve = true;
                    }
                    if theme::secondary_button(ui, "Discard").clicked() {
                        discard = true;
                    }
                });
                if !prepared.validation.ok {
                    ui.label(
                        RichText::new(
                            "Fix the precondition or run TroubleshooterX as administrator, then prepare the repair again.",
                        )
                        .size(11.0)
                        .color(p.secondary),
                    );
                }
            });
        } else {
            theme::card(ui, |ui| {
                theme::empty_state(
                    ui,
                    glyph::SHIELD,
                    "No repair is waiting for approval",
                    "Prepare one from a finding in Results.",
                );
            });
        }

        if let Some(outcome) = self.repair_outcome.clone() {
            ui.add_space(10.0);
            theme::section(ui, "Last repair");
            theme::card(ui, |ui| {
                let (glyph_text, color) = match outcome.record.state {
                    tx_core::RepairState::Succeeded => (glyph::CHECK, p.success),
                    tx_core::RepairState::RequiresReboot => (glyph::WARNING, p.warning),
                    tx_core::RepairState::PartiallySucceeded => (glyph::WARNING, p.warning),
                    tx_core::RepairState::Failed => (glyph::ERROR, p.error),
                    _ => (glyph::INFO, p.secondary),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::icon(glyph_text, 18.0).color(color));
                    ui.label(theme::semibold(&outcome.record.action_title).size(15.0));
                    ui.label(
                        RichText::new(outcome.record.state.label())
                            .size(12.0)
                            .color(color),
                    );
                });
                if let Some(execution) = &outcome.execution {
                    ui.label(&execution.summary);
                    for operation in &execution.operations {
                        ui.label(RichText::new(operation).size(11.0).monospace());
                    }
                }
                if let Some(verification) = &outcome.verification {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            theme::icon(
                                if verification.resolved {
                                    glyph::CHECK
                                } else {
                                    glyph::WARNING
                                },
                                14.0,
                            )
                            .color(if verification.resolved {
                                p.success
                            } else {
                                p.warning
                            }),
                        );
                        ui.label(
                            RichText::new(format!(
                                "Verification: {} - {}",
                                if verification.resolved {
                                    "resolved"
                                } else {
                                    "not resolved"
                                },
                                verification.summary
                            ))
                            .size(12.0),
                        );
                    });
                    for line in &verification.evidence {
                        ui.label(RichText::new(line).size(11.0).color(p.secondary));
                    }
                }
                if let Some(error) = &outcome.record.error {
                    ui.label(RichText::new(error).size(12.0).color(p.error));
                }
                if let Some(snapshot) = &outcome.record.snapshot {
                    egui::CollapsingHeader::new("Captured state").show(ui, |ui| {
                        ui.label(&snapshot.description);
                        ui.monospace(
                            serde_json::to_string_pretty(&snapshot.data).unwrap_or_default(),
                        );
                    });
                }
            });
        }

        if !self.repair_log.is_empty() {
            ui.add_space(10.0);
            theme::section(ui, "Repair log");
            theme::card(ui, |ui| {
                for line in self.repair_log.iter().rev() {
                    ui.label(RichText::new(line).size(11.0).monospace());
                }
            });
        }

        if !self.history_repairs.is_empty() {
            ui.add_space(10.0);
            theme::section(ui, "Stored repair records");
            theme::card(ui, |ui| {
                for (index, repair) in self.history_repairs.iter().enumerate() {
                    if index > 0 {
                        ui.separator();
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.label(theme::semibold(&repair.action_title).size(13.0));
                        ui.label(RichText::new(&repair.state).size(11.0).color(p.secondary));
                        ui.label(
                            RichText::new(&repair.requested_at)
                                .size(11.0)
                                .color(p.secondary),
                        );
                        if repair.approved_by_user {
                            ui.label(RichText::new("approved").size(11.0).color(p.success));
                        }
                    });
                }
            });
        }

        if discard {
            self.prepared = None;
        }
        if approve {
            self.run_prepared(ui.ctx());
        }
    }

    fn history_screen(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui);
        theme::page_header(
            ui,
            "History",
            Some("Reports and repairs stored on this PC."),
        );
        if self.history.is_none() {
            theme::card(ui, |ui| {
                ui.label(RichText::new("History storage could not be opened.").color(p.error));
            });
            return;
        }

        let mut open_report: Option<Uuid> = None;
        let mut prune = false;
        if theme::secondary_button(ui, "Delete items older than 30 days").clicked() {
            prune = true;
        }
        ui.add_space(8.0);

        theme::section(ui, "Diagnostic reports");
        theme::card(ui, |ui| {
            if self.history_reports.is_empty() {
                ui.label("No stored report.");
            }
            for (index, summary) in self.history_reports.iter().enumerate() {
                if index > 0 {
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(format!(
                                    "{} - {}",
                                    summary.troubleshooter_name, summary.finished_at
                                ))
                                .size(13.0)
                                .color(p.accent),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        open_report = Some(summary.id);
                    }
                    ui.label(
                        RichText::new(format!("{} finding(s)", summary.problem_count))
                            .size(11.0)
                            .color(p.secondary),
                    );
                    if let Some(severity) = &summary.highest_severity {
                        ui.label(RichText::new(severity).size(11.0).color(p.warning));
                    }
                    ui.label(
                        RichText::new(format!("{} ms", summary.duration_ms))
                            .size(11.0)
                            .color(p.secondary),
                    );
                });
            }
        });

        ui.add_space(10.0);
        theme::section(ui, "Repairs");
        theme::card(ui, |ui| {
            if self.history_repairs.is_empty() {
                ui.label("No stored repair.");
            }
            for (index, repair) in self.history_repairs.iter().enumerate() {
                if index > 0 {
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::semibold(&repair.action_title).size(13.0));
                    ui.label(RichText::new(&repair.state).size(11.0).color(p.secondary));
                    ui.label(
                        RichText::new(&repair.requested_at)
                            .size(11.0)
                            .color(p.secondary),
                    );
                    if repair.approved_by_user {
                        ui.label(RichText::new("approved").size(11.0).color(p.success));
                    }
                });
            }
        });

        if prune {
            let result = self
                .history
                .as_ref()
                .map(|history| history.prune_older_than(30));
            match result {
                Some(Ok(count)) => self.status = format!("Pruned {count} history row(s)"),
                Some(Err(err)) => self.status = format!("Prune failed: {err}"),
                None => {}
            }
            self.refresh_history();
        }
        if let Some(id) = open_report {
            let loaded = self.history.as_ref().map(|history| history.get_report(id));
            match loaded {
                Some(Ok(report)) => {
                    self.selected_report = Some(report.id);
                    if !self.reports.iter().any(|existing| existing.id == report.id) {
                        self.reports.push(report);
                    }
                    self.screen = Screen::Results;
                }
                Some(Err(err)) => self.status = format!("Report could not be loaded: {err}"),
                None => {}
            }
        }
    }

    fn settings_screen(&mut self, ui: &mut egui::Ui) {
        let p = theme::palette(ui);
        theme::page_header(ui, "Settings", None);

        theme::section(ui, "Privileges");
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::icon(glyph::SHIELD, 20.0).color(p.accent));
                ui.label(
                    theme::semibold(if self.permissions.elevated {
                        "Running as administrator"
                    } else {
                        "Running as a standard user"
                    })
                    .size(15.0),
                );
            });
            ui.label(format!(
                "Integrity level: {}",
                self.permissions
                    .integrity_level
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string())
            ));
            for note in &self.permissions.notes {
                ui.label(RichText::new(note).size(12.0).color(p.secondary));
            }
            if !self.permissions.elevated {
                ui.label(
                    RichText::new(
                        "Read-only diagnostics run fine. Repairs marked admin need TroubleshooterX started as administrator.",
                    )
                    .size(12.0)
                    .color(p.secondary),
                );
            }
        });

        ui.add_space(10.0);
        theme::section(ui, "Data");
        theme::card(ui, |ui| {
            ui.label(format!("Data directory: {}", self.data_dir.display()));
            if theme::secondary_button(ui, "Open data folder").clicked() {
                let _ = std::process::Command::new("explorer")
                    .arg(&self.data_dir)
                    .spawn();
            }
            if let Some(status) = &self.export_status {
                ui.label(RichText::new(status).size(11.0).color(p.secondary));
            }
        });

        ui.add_space(10.0);
        theme::section(ui, "Diagnostic limits");
        theme::card(ui, |ui| {
            egui::Grid::new("config-grid")
                .num_columns(2)
                .spacing([24.0, 4.0])
                .show(ui, |ui| {
                    let config = self.engine.config();
                    let rows: [(&str, String); 8] = [
                        (
                            "Network timeout",
                            format!("{} ms", config.network_timeout_ms),
                        ),
                        ("DNS timeout", format!("{} ms", config.dns_timeout_ms)),
                        ("Run timeout", format!("{} ms", config.total_run_timeout_ms)),
                        (
                            "Event lookback",
                            format!("{} h", config.event_lookback_hours),
                        ),
                        (
                            "Max events per query",
                            config.max_events_per_query.to_string(),
                        ),
                        ("Max evidence chars", config.max_evidence_chars.to_string()),
                        ("Collect event logs", config.collect_event_logs.to_string()),
                        (
                            "Internet probe hosts",
                            config
                                .internet_probe_hosts
                                .iter()
                                .map(|(host, port)| format!("{host}:{port}"))
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    ];
                    for (label, value) in rows {
                        theme::definition_row(ui, label, &value);
                    }
                });
        });

        ui.add_space(10.0);
        theme::section(ui, "Plugins");
        theme::card(ui, |ui| {
            if self.plugins.is_empty() {
                ui.label("No plugin manifest was found. External plugin execution is restricted.");
            }
            for (index, plugin) in self.plugins.iter().enumerate() {
                if index > 0 {
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::semibold(&plugin.manifest.name).size(13.0));
                    ui.label(
                        RichText::new(&plugin.manifest.id)
                            .size(11.0)
                            .color(p.secondary),
                    );
                    ui.label(RichText::new(plugin.status.label()).size(11.0).color(
                        if plugin.executable {
                            p.success
                        } else {
                            p.secondary
                        },
                    ));
                });
                if let PluginStatus::Invalid { reasons } = &plugin.status {
                    for reason in reasons {
                        ui.label(RichText::new(reason).size(11.0).color(p.warning));
                    }
                }
            }
        });

        ui.add_space(10.0);
        theme::section(ui, "About");
        theme::card(ui, |ui| {
            ui.label(
                theme::semibold(format!("TroubleshooterX {}", env!("CARGO_PKG_VERSION")))
                    .size(14.0),
            );
            ui.label(
                RichText::new(
                    "Native Windows diagnostics and repair. Works fully offline: no telemetry and no network calls except the connectivity probes you run.",
                )
                .size(12.0)
                .color(p.secondary),
            );
        });
    }
}

impl eframe::App for TxApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages();
        if self.running {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        self.apply_theme(ctx);
        self.top_bar(ctx);
        self.nav_panel(ctx);
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(24, 18))
                .show(ui, |ui| match self.screen {
                    Screen::Dashboard => self.dashboard(ui),
                    Screen::Troubleshooters => self.troubleshooters_screen(ui),
                    Screen::Results => self.results_screen(ui),
                    Screen::Repairs => self.repairs_screen(ui),
                    Screen::History => self.history_screen(ui),
                    Screen::Settings => self.settings_screen(ui),
                });
        });
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn progress_text(event: ProgressEvent) -> String {
    match event {
        ProgressEvent::Started { troubleshooter, .. } => format!("started {troubleshooter}"),
        ProgressEvent::Step {
            troubleshooter,
            message,
        } => format!("{troubleshooter}: {message}"),
        ProgressEvent::Check {
            troubleshooter,
            check_id,
            status,
            ..
        } => format!("{troubleshooter}: {check_id} [{}]", status.label()),
        ProgressEvent::Finished {
            troubleshooter,
            cancelled,
            findings,
            duration_ms,
        } => format!(
            "{troubleshooter} finished: {findings} finding(s) in {duration_ms} ms{}",
            if cancelled { " (cancelled)" } else { "" }
        ),
        ProgressEvent::RepairStep { repair_id, message } => format!("{repair_id}: {message}"),
    }
}

fn module_icon(id: &str) -> &'static str {
    match id {
        "network" => glyph::NETWORK,
        "dns" => glyph::GLOBE,
        "wifi" => glyph::WIFI,
        "bluetooth" => glyph::BLUETOOTH,
        "audio" => glyph::VOLUME,
        "display" => glyph::DISPLAY,
        "printing" => glyph::PRINT,
        "camera" => glyph::CAMERA,
        "devices" => glyph::DEVICES,
        "storage" => glyph::STORAGE,
        "services" => glyph::PROCESS,
        "task-scheduler" => glyph::TASK,
        "performance" => glyph::SPEED,
        "power" => glyph::BATTERY,
        "time" => glyph::CLOCK,
        "windows-update" => glyph::UPDATE,
        "system-files" => glyph::SETTINGS,
        "security" => glyph::SHIELD,
        "startup" => glyph::STARTUP,
        _ => glyph::REPAIR,
    }
}

/// Repair actions that need a target supplied by the user.
fn needs_target(action_id: &str) -> bool {
    matches!(action_id, "service.start" | "net.renew_dhcp")
}

/// Concurrency for a full sweep: enough to overlap I/O-bound probes, capped so
/// the machine stays responsive. Measured at 8 on a 14-thread laptop.
fn sweep_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(4)
        .clamp(2, 8)
}

/// Best-effort default target for a finding. Empty means the user must type it.
fn default_target(finding_code: &str) -> String {
    match finding_code {
        "DNS-CLIENT-SERVICE-STOPPED" => "Dnscache".to_string(),
        "AUDIO-SERVICE-STOPPED" => "Audiosrv".to_string(),
        "PRINT-SPOOLER-STOPPED" => "Spooler".to_string(),
        "WIFI-SERVICE-STOPPED" => "WlanSvc".to_string(),
        "BT-SERVICE-STOPPED" => "bthserv".to_string(),
        _ => String::new(),
    }
}
