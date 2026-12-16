//! Application state and egui views.
//!
//! The UI is a thin subscriber to the engine: diagnostic work runs on a Tokio
//! runtime, results and progress arrive over a channel, and nothing is
//! displayed that the engine did not produce.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use egui::{Color32, RichText};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use tx_core::{
    CheckStatus, DiagnosticConfig, DiagnosticContext, DiagnosticReport, Engine, Finding,
    ProgressEvent, ProgressSink, RecommendedAction, RepairContext, Severity,
};
use tx_history::{HistoryStore, RepairSummary, ReportSummary};
use tx_permissions::PermissionStatus;
use tx_platform::system::{self, OsInfo};
use tx_plugin_api::{PluginDescriptor, PluginPolicy};
use tx_repair::{builtin_manager, PreparedRepair, RepairManager, RepairOutcome};
use tx_reporting::{ReportBundle, ReportFormat};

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

    selected_modules: BTreeSet<String>,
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

        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        egui_extras_style(&cc.egui_ctx);

        Self {
            runtime,
            engine,
            repair_manager: builtin_manager(),
            permissions,
            os,
            data_dir,
            theme: Theme::Dark,
            theme_applied: Some(Theme::Dark),
            screen: Screen::Dashboard,
            selected_modules: BTreeSet::new(),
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
        if self.running || ids.is_empty() {
            return;
        }
        self.running = true;
        self.errors.clear();
        self.progress.clear();
        self.status = format!("Running {} troubleshooter(s)…", ids.len());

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
            ctx.set_visuals(match self.theme {
                Theme::Dark => egui::Visuals::dark(),
                Theme::Light => egui::Visuals::light(),
            });
            self.theme_applied = Some(self.theme);
        }
    }

    // -----------------------------------------------------------------
    // Views
    // -----------------------------------------------------------------

    fn top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("TroubleshooterX").size(20.0).strong());
                ui.label(RichText::new("Windows diagnostics and repair").weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let theme_label = match self.theme {
                        Theme::Dark => "Light theme",
                        Theme::Light => "Dark theme",
                    };
                    if ui.button(theme_label).clicked() {
                        self.theme = match self.theme {
                            Theme::Dark => Theme::Light,
                            Theme::Light => Theme::Dark,
                        };
                    }
                    if self.permissions.elevated {
                        ui.colored_label(Color32::from_rgb(88, 166, 255), "Administrator");
                    } else {
                        ui.colored_label(
                            Color32::from_rgb(160, 160, 170),
                            "Standard user (read-only)",
                        );
                    }
                    if self.running {
                        ui.spinner();
                    }
                });
            });
            ui.add_space(4.0);
        });
    }

    fn nav_panel(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("nav")
            .resizable(true)
            .default_width(205.0)
            .width_range(160.0..=280.0)
            .show(ctx, |ui| {
                ui.add_space(10.0);
                for (screen, label) in [
                    (Screen::Dashboard, "Dashboard"),
                    (Screen::Troubleshooters, "Troubleshooters"),
                    (Screen::Results, "Results"),
                    (Screen::Repairs, "Repairs"),
                    (Screen::History, "History"),
                    (Screen::Settings, "Settings"),
                ] {
                    let text = RichText::new(label).size(15.0);
                    if ui
                        .add_sized(
                            [ui.available_width(), 30.0],
                            egui::SelectableLabel::new(self.screen == screen, text),
                        )
                        .clicked()
                    {
                        self.screen = screen;
                    }
                }
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(RichText::new("Status").strong());
                ui.label(RichText::new(&self.status).small());
                if let Some(id) = &self.active_id {
                    ui.label(RichText::new(id).small().weak());
                }
                if self.running && ui.button("Cancel run").clicked() {
                    self.cancel_run();
                }
                ui.add_space(8.0);
                if !self.errors.is_empty() {
                    ui.colored_label(
                        Color32::from_rgb(220, 120, 90),
                        format!("{} error(s) this session", self.errors.len()),
                    );
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(8.0);
                    ui.label(RichText::new(env!("CARGO_PKG_VERSION")).small().weak());
                    ui.label(RichText::new("Offline by design").small().weak());
                });
            });
    }

    fn dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Dashboard");
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "{} - {} {} (build {}) - {}",
                self.os.computer_name,
                self.os.os_name,
                self.os.display_version,
                self.os.build,
                self.os.architecture
            ))
            .weak(),
        );
        ui.add_space(10.0);

        let module_count = self.engine.registry().ids().len();
        let latest_findings: usize = self.reports.first().map(|r| r.findings.len()).unwrap_or(0);
        let latest_roots: usize = self
            .reports
            .first()
            .map(|r| r.root_causes.len())
            .unwrap_or(0);
        let mut run_quick = false;
        let mut run_all = false;
        let mut run_selected: Option<Vec<String>> = None;

        ui.horizontal_wrapped(|ui| {
            stat_card(ui, "Troubleshooters", &module_count.to_string(), None);
            stat_card(
                ui,
                "Runs this session",
                &self.reports.len().to_string(),
                None,
            );
            stat_card(ui, "Latest findings", &latest_findings.to_string(), None);
            stat_card(ui, "Latest root causes", &latest_roots.to_string(), None);
        });

        ui.add_space(10.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Quick actions");
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                run_quick = ui
                    .add_enabled(
                        !self.running,
                        egui::Button::new("Quick scan (network, DNS, storage)"),
                    )
                    .clicked();
                run_all = ui
                    .add_enabled(!self.running, egui::Button::new("Run every troubleshooter"))
                    .clicked();
                let selected: Vec<String> = self.selected_modules.iter().cloned().collect();
                if ui
                    .add_enabled(
                        !self.running && !selected.is_empty(),
                        egui::Button::new(format!("Run selected ({})", selected.len())),
                    )
                    .clicked()
                {
                    run_selected = Some(selected);
                }
            });
            if self.running {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add(
                        egui::ProgressBar::new(0.35)
                            .animate(true)
                            .text("Running diagnostics"),
                    );
                });
                if let Some(last) = self.progress.last() {
                    ui.label(RichText::new(last).small().weak());
                }
            }
        });

        if !self.progress.is_empty() || !self.errors.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new("Session log")
                .default_open(self.running)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &self.progress {
                                ui.label(RichText::new(line).small().monospace());
                            }
                            for error in &self.errors {
                                ui.colored_label(
                                    Color32::from_rgb(230, 130, 100),
                                    RichText::new(error).small().monospace(),
                                );
                            }
                        });
                });
        }

        ui.add_space(8.0);
        ui.heading("Latest findings");
        if let Some(report) = self.reports.first() {
            if report.findings.is_empty() {
                ui.label("The latest run reported no problems.");
            }
            for finding in report.findings.iter().take(8) {
                ui.horizontal_wrapped(|ui| {
                    severity_badge(ui, finding.severity);
                    ui.label(RichText::new(&finding.title).strong());
                    ui.label(RichText::new(format!("({})", finding.code)).small().weak());
                });
            }
            if ui.button("Open full results").clicked() {
                self.screen = Screen::Results;
            }
        } else {
            ui.label("No diagnostic has run in this session yet.");
        }

        if run_quick {
            self.start_run(
                vec!["network".into(), "dns".into(), "storage".into()],
                ui.ctx(),
            );
        }
        if run_all {
            let ids = self.engine.registry().ids();
            self.start_run(ids, ui.ctx());
        }
        if let Some(ids) = run_selected {
            self.start_run(ids, ui.ctx());
        }
    }

    fn troubleshooters_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Troubleshooters");
        ui.label(RichText::new("Read-only diagnostics. Repairs are proposed separately.").weak());
        ui.add_space(8.0);

        let modules = self.engine.registry().list();
        let mut run_selected: Option<Vec<String>> = None;
        let mut run_all = false;
        ui.horizontal_wrapped(|ui| {
            let selected: Vec<String> = self.selected_modules.iter().cloned().collect();
            if ui
                .add_enabled(
                    !self.running && !selected.is_empty(),
                    egui::Button::new(format!("Run selected ({})", selected.len())),
                )
                .clicked()
            {
                run_selected = Some(selected);
            }
            if ui
                .add_enabled(!self.running, egui::Button::new("Run all"))
                .clicked()
            {
                run_all = true;
            }
            if ui.button("Select all").clicked() {
                self.selected_modules = modules.iter().map(|m| m.id().to_string()).collect();
            }
            if ui.button("Clear selection").clicked() {
                self.selected_modules.clear();
            }
        });

        ui.add_space(8.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            for module in &modules {
                let id = module.id().to_string();
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let mut checked = self.selected_modules.contains(&id);
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked {
                                self.selected_modules.insert(id.clone());
                            } else {
                                self.selected_modules.remove(&id);
                            }
                        }
                        ui.label(RichText::new(module.name()).strong());
                        ui.label(RichText::new(format!("({})", module.id())).small().weak());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{:?}", module.subsystem()))
                                    .small()
                                    .weak(),
                            );
                        });
                    });
                    ui.label(RichText::new(module.description()).small());
                });
            }
        });

        if let Some(ids) = run_selected {
            self.start_run(ids, ui.ctx());
        }
        if run_all {
            let ids = modules.iter().map(|m| m.id().to_string()).collect();
            self.start_run(ids, ui.ctx());
        }
    }

    fn results_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Results");
        if self.reports.is_empty() {
            ui.label("No report yet. Run a troubleshooter first.");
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
            .width(420.0)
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

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} checks - {} findings - {} root causes - {} ms",
                    report.checks.len(),
                    report.findings.len(),
                    report.root_causes.len(),
                    report.duration_ms
                ))
                .weak(),
            );
            for format in [
                ReportFormat::Text,
                ReportFormat::Markdown,
                ReportFormat::Json,
                ReportFormat::Html,
            ] {
                if ui.button(format!("Export {}", format.label())).clicked() {
                    self.export(&report, format);
                }
            }
        });
        if let Some(status) = &self.export_status {
            ui.label(RichText::new(status).small().weak());
        }

        egui::ScrollArea::vertical().show(ui, |ui| self.render_report(ui, &report));
    }

    fn render_report(&mut self, ui: &mut egui::Ui, report: &DiagnosticReport) {
        if !report.root_causes.is_empty() {
            ui.add_space(6.0);
            ui.heading("Root causes");
            for root in &report.root_causes {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.label(RichText::new(&root.title).strong());
                    ui.label(
                        RichText::new(format!(
                            "{} - {:?} - {} symptom(s)",
                            root.code,
                            root.confidence,
                            root.symptom_finding_ids.len()
                        ))
                        .small()
                        .weak(),
                    );
                    ui.label(&root.explanation);
                });
            }
        }

        ui.add_space(6.0);
        ui.heading("Findings");
        if report.findings.is_empty() {
            ui.label("No problem was found.");
        }
        for finding in &report.findings {
            self.finding_card(ui, report, finding);
        }

        ui.add_space(6.0);
        ui.heading("Checks");
        for check in &report.checks {
            ui.horizontal_wrapped(|ui| {
                let color = match check.status {
                    CheckStatus::Passed => Color32::from_rgb(110, 180, 110),
                    CheckStatus::Warning => Color32::from_rgb(220, 180, 90),
                    CheckStatus::Failed | CheckStatus::Error => Color32::from_rgb(220, 110, 90),
                    _ => Color32::from_rgb(150, 150, 160),
                };
                ui.colored_label(color, format!("[{}]", check.status.label()));
                ui.label(RichText::new(&check.id).monospace().small());
                ui.label(RichText::new(&check.detail).small());
                ui.label(
                    RichText::new(format!("{} ms", check.duration_ms))
                        .small()
                        .weak(),
                );
            });
        }

        if !report.evidence.is_empty() {
            ui.add_space(6.0);
            ui.heading("Evidence");
            for item in &report.evidence {
                let json = serde_json::to_string_pretty(&item.value).unwrap_or_default();
                egui::CollapsingHeader::new(format!(
                    "{} [{}] {}",
                    item.source, item.category, item.description
                ))
                .id_salt(item.id)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{}{}",
                            item.id,
                            if item.truncated { " (truncated)" } else { "" }
                        ))
                        .small()
                        .weak(),
                    );
                    egui::ScrollArea::horizontal().show(ui, |ui| {
                        ui.monospace(json);
                    });
                });
            }
        }

        if !report.notes.is_empty() {
            ui.add_space(6.0);
            ui.heading("Notes");
            for note in &report.notes {
                ui.label(format!("- {note}"));
            }
        }

        if !report.collection_errors.is_empty() {
            ui.add_space(6.0);
            ui.heading("Collection errors");
            for error in &report.collection_errors {
                ui.colored_label(Color32::from_rgb(220, 130, 100), error);
            }
        }
    }

    fn finding_card(&mut self, ui: &mut egui::Ui, report: &DiagnosticReport, finding: &Finding) {
        let title = format!(
            "{} {}",
            if finding.is_root_cause { "[ROOT]" } else { "" },
            finding.title
        );
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                severity_badge(ui, finding.severity);
                ui.label(RichText::new(title).strong());
                ui.label(
                    RichText::new(format!("{} - {:?}", finding.code, finding.confidence))
                        .small()
                        .weak(),
                );
                if finding.requires_admin {
                    ui.label(RichText::new("admin").small().weak());
                }
            });
            ui.label(&finding.description);
            egui::CollapsingHeader::new("Details")
                .id_salt(finding.id)
                .show(ui, |ui| {
                    ui.label(format!("Subsystem: {:?}", finding.subsystem));
                    ui.label(format!("Detection: {}", finding.detection_method));
                    if let Some(cause) = &finding.possible_cause {
                        ui.label(format!("Possible cause: {cause}"));
                    }
                    if !finding.dependencies.is_empty() {
                        ui.label(format!("Depends on: {}", finding.dependencies.join(", ")));
                    }
                    if let Some(parent) = finding.symptom_of {
                        ui.label(format!("Symptom of finding {parent}"));
                    }
                    let evidence = report.evidence_for(finding);
                    if evidence.is_empty() {
                        ui.label(RichText::new("No evidence linked").small().weak());
                    } else {
                        for item in evidence {
                            ui.label(
                                RichText::new(format!(
                                    "Evidence {}: {} ({})",
                                    item.id, item.description, item.source
                                ))
                                .small(),
                            );
                        }
                    }
                });

            for action in &finding.recommended_actions {
                match &action.repair_id {
                    Some(repair_id) => {
                        self.repair_controls(ui, finding, action, repair_id.clone());
                    }
                    None => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Manual:").strong().small());
                            ui.label(RichText::new(&action.label).small());
                            ui.label(RichText::new(&action.explanation).small().weak());
                        });
                    }
                }
            }
        });
    }

    fn repair_controls(
        &mut self,
        ui: &mut egui::Ui,
        finding: &Finding,
        action: &RecommendedAction,
        repair_id: String,
    ) {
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
                ui.label(RichText::new("Target:").small());
                ui.add(
                    egui::TextEdit::singleline(&mut target_value)
                        .desired_width(170.0)
                        .hint_text("service name or interface index"),
                );
                if target_missing {
                    ui.label(
                        RichText::new("required")
                            .small()
                            .color(Color32::from_rgb(220, 160, 90)),
                    );
                }
            }
            if ui
                .add_enabled(
                    !self.running && !self.repair_pending() && !target_missing,
                    egui::Button::new(format!("Prepare: {}", action.label)),
                )
                .clicked()
            {
                requested = true;
            }
            if action.requires_admin && !self.permissions.elevated {
                ui.label(
                    RichText::new("requires elevation")
                        .small()
                        .color(Color32::from_rgb(220, 160, 90)),
                );
            }
            if action.disruptive {
                ui.label(
                    RichText::new("disruptive")
                        .small()
                        .color(Color32::from_rgb(220, 160, 90)),
                );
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
        ui.heading("Repairs");
        ui.label(
            RichText::new(
                "A repair runs only after explicit approval. Every run captures state, executes one documented operation and verifies the result.",
            )
            .weak(),
        );
        ui.add_space(8.0);

        let mut approve = false;
        let mut discard = false;
        if let Some(prepared) = self.prepared.clone() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading(&prepared.record.action_title);
                ui.label(
                    RichText::new(format!(
                        "{} - risk {} - admin {} - disruptive {}",
                        prepared.record.action_id,
                        prepared.action.risk().label(),
                        prepared.action.requires_admin(),
                        prepared.action.disruptive()
                    ))
                    .small()
                    .weak(),
                );
                ui.label(prepared.action.description());
                ui.label(format!("Impact: {}", prepared.action.impact()));
                if let Some(target) = &prepared.target {
                    ui.label(format!("Target: {target}"));
                }
                ui.add_space(4.0);
                if prepared.validation.ok {
                    ui.colored_label(
                        Color32::from_rgb(110, 180, 110),
                        format!("Validation: {}", prepared.validation.summary),
                    );
                } else {
                    ui.colored_label(
                        Color32::from_rgb(220, 160, 90),
                        format!("Cannot run: {}", prepared.validation.summary),
                    );
                }
                for detail in &prepared.validation.details {
                    ui.label(RichText::new(detail).small());
                }
                for warning in &prepared.validation.warnings {
                    ui.colored_label(
                        Color32::from_rgb(220, 180, 90),
                        RichText::new(warning).small(),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            prepared.validation.ok,
                            egui::Button::new("Approve and run"),
                        )
                        .clicked()
                    {
                        approve = true;
                    }
                    if ui.button("Discard").clicked() {
                        discard = true;
                    }
                });
                if !prepared.validation.ok {
                    ui.label(
                        RichText::new(
                            "Fix the precondition or run TroubleshooterX as administrator, then prepare the repair again.",
                        )
                        .small()
                        .weak(),
                    );
                }
            });
            ui.add_space(8.0);
        } else {
            ui.label("No repair is waiting for approval. Prepare one from a finding in Results.");
        }

        if let Some(outcome) = self.repair_outcome.clone() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading("Last repair");
                ui.label(format!(
                    "{} - {}",
                    outcome.record.action_title,
                    outcome.record.state.label()
                ));
                if let Some(execution) = &outcome.execution {
                    ui.label(&execution.summary);
                    for operation in &execution.operations {
                        ui.label(RichText::new(operation).small().monospace());
                    }
                }
                if let Some(verification) = &outcome.verification {
                    ui.colored_label(
                        if verification.resolved {
                            Color32::from_rgb(110, 180, 110)
                        } else {
                            Color32::from_rgb(220, 160, 90)
                        },
                        format!(
                            "Verification: {} - {}",
                            if verification.resolved {
                                "resolved"
                            } else {
                                "not resolved"
                            },
                            verification.summary
                        ),
                    );
                    for line in &verification.evidence {
                        ui.label(RichText::new(line).small().weak());
                    }
                }
                if let Some(error) = &outcome.record.error {
                    ui.colored_label(Color32::from_rgb(220, 130, 100), error);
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
            ui.add_space(8.0);
            ui.heading("Repair log");
            for line in self.repair_log.iter().rev() {
                ui.label(RichText::new(line).small().monospace());
            }
        }

        if !self.history_repairs.is_empty() {
            ui.add_space(8.0);
            ui.heading("Stored repair records");
            for repair in &self.history_repairs {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&repair.action_title).strong());
                    ui.label(RichText::new(&repair.state).small().weak());
                    ui.label(RichText::new(&repair.requested_at).small().weak());
                    if repair.approved_by_user {
                        ui.label(RichText::new("approved").small().weak());
                    }
                });
            }
        }

        if discard {
            self.prepared = None;
        }
        if approve {
            self.run_prepared(ui.ctx());
        }
    }

    fn history_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("History");
        if self.history.is_none() {
            ui.colored_label(
                Color32::from_rgb(220, 130, 100),
                "History storage could not be opened.",
            );
            return;
        }

        let mut open_report: Option<Uuid> = None;
        let mut prune = false;
        ui.horizontal(|ui| {
            if ui.button("Prune older than 30 days").clicked() {
                prune = true;
            }
        });
        ui.add_space(8.0);

        ui.heading("Diagnostic reports");
        if self.history_reports.is_empty() {
            ui.label("No stored report.");
        }
        for summary in &self.history_reports {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(
                        false,
                        format!(
                            "{} - {} - {} finding(s)",
                            summary.troubleshooter_name, summary.finished_at, summary.problem_count
                        ),
                    )
                    .clicked()
                {
                    open_report = Some(summary.id);
                }
                if let Some(severity) = &summary.highest_severity {
                    ui.label(RichText::new(severity).small().weak());
                }
            });
        }

        ui.add_space(10.0);
        ui.heading("Repairs");
        if self.history_repairs.is_empty() {
            ui.label("No stored repair.");
        }
        for repair in &self.history_repairs {
            ui.horizontal_wrapped(|ui| {
                ui.label(&repair.action_title);
                ui.label(RichText::new(&repair.state).small().weak());
                ui.label(RichText::new(&repair.requested_at).small().weak());
            });
        }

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
        ui.heading("Settings");
        ui.add_space(6.0);

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Privileges");
            ui.label(format!(
                "Elevated: {} - integrity: {}",
                self.permissions.elevated,
                self.permissions
                    .integrity_level
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string())
            ));
            for note in &self.permissions.notes {
                ui.label(RichText::new(note).small().weak());
            }
            if !self.permissions.elevated {
                ui.label(
                    RichText::new(
                        "Restart TroubleshooterX as administrator to run repairs that require elevation.",
                    )
                    .small()
                    .weak(),
                );
            }
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Data");
            ui.label(format!("Data directory: {}", self.data_dir.display()));
            if ui.button("Open data folder").clicked() {
                let _ = std::process::Command::new("explorer")
                    .arg(&self.data_dir)
                    .spawn();
            }
            if let Some(status) = &self.export_status {
                ui.label(RichText::new(status).small().weak());
            }
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Diagnostic limits");
            egui::Grid::new("config-grid")
                .num_columns(2)
                .spacing([16.0, 4.0])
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
                        ui.label(label);
                        ui.label(RichText::new(value).monospace().small());
                        ui.end_row();
                    }
                });
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Plugins");
            if self.plugins.is_empty() {
                ui.label("No plugin manifest was found (external execution is restricted).");
            }
            for plugin in &self.plugins {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&plugin.manifest.name).strong());
                    ui.label(RichText::new(&plugin.manifest.id).small().weak());
                    ui.label(RichText::new(plugin.status.label()).small().color(
                        if plugin.executable {
                            Color32::from_rgb(110, 180, 110)
                        } else {
                            Color32::from_rgb(160, 160, 170)
                        },
                    ));
                });
                if let tx_plugin_api::PluginStatus::Invalid { reasons } = &plugin.status {
                    for reason in reasons {
                        ui.label(RichText::new(reason).small().weak());
                    }
                }
            }
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("About");
            ui.label(format!("TroubleshooterX {}", env!("CARGO_PKG_VERSION")));
            ui.label(
                RichText::new(
                    "Native Windows diagnostics and repair. Works fully offline: no telemetry, no network calls except the connectivity probes you run.",
                )
                .small()
                .weak(),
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
        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Dashboard => self.dashboard(ui),
            Screen::Troubleshooters => self.troubleshooters_screen(ui),
            Screen::Results => self.results_screen(ui),
            Screen::Repairs => self.repairs_screen(ui),
            Screen::History => self.history_screen(ui),
            Screen::Settings => self.settings_screen(ui),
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

fn severity_badge(ui: &mut egui::Ui, severity: Severity) {
    let (color, label) = match severity {
        Severity::Info => (Color32::from_rgb(120, 150, 200), "INFO"),
        Severity::Low => (Color32::from_rgb(150, 170, 120), "LOW"),
        Severity::Medium => (Color32::from_rgb(210, 170, 80), "MEDIUM"),
        Severity::High => (Color32::from_rgb(220, 130, 80), "HIGH"),
        Severity::Critical => (Color32::from_rgb(225, 90, 90), "CRITICAL"),
    };
    ui.label(RichText::new(label).small().strong().color(color));
}

fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, detail: Option<&str>) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(150.0);
        ui.label(RichText::new(label).small().weak());
        ui.label(RichText::new(value).size(22.0).strong());
        if let Some(detail) = detail {
            ui.label(RichText::new(detail).small().weak());
        }
    });
}

/// Repair actions that need a target supplied by the user.
fn needs_target(action_id: &str) -> bool {
    matches!(
        action_id,
        "service.start" | "net.renew_dhcp" | "service.query"
    )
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

fn egui_extras_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_style(style);
}
