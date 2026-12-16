//! Printing troubleshooter using the Winspool API and the print spooler.
//!
//! Detects a stopped spooler, printers that report error states, queues that
//! are offline or blocked, missing default printers and recent PrintService
//! error events. Enumeration is read-only; no job is modified.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::printing::{self, PrintSnapshot, PrinterInfo};

use crate::events;
use crate::util;

pub const ID: &str = "printing";
pub const NAME: &str = "Printers and Print Spooler";

const CODE_SPOOLER: &str = "PRINT-SPOOLER-STOPPED";
const CODE_ENUMERATION: &str = "PRINT-ENUMERATION-FAILED";
const CODE_NO_PRINTERS: &str = "PRINT-NO-PRINTERS";
const CODE_NO_DEFAULT: &str = "PRINT-NO-DEFAULT";
const CODE_OFFLINE: &str = "PRINT-PRINTER-OFFLINE";
const CODE_STATUS: &str = "PRINT-PRINTER-STATUS";
const CODE_JOB_BLOCKED: &str = "PRINT-JOB-BLOCKED";
const CODE_EVENTS: &str = "PRINT-RECENT-ERROR-EVENTS";

pub struct PrintingTroubleshooter;

#[async_trait]
impl Troubleshooter for PrintingTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks the print spooler, installed printers, queue state and stuck jobs."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Printing
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

/// Printer status labels that always represent an actionable problem.
fn blocking_status(label: &str) -> bool {
    [
        "Error",
        "Paper jam",
        "Paper out",
        "Paper problem",
        "Offline",
        "Not available",
        "No toner",
        "Door open",
        "Server offline",
        "Server unknown",
        "Cannot print page",
        "User intervention required",
        "Driver update needed",
    ]
    .iter()
    .any(|needle| label.contains(needle))
}

fn job_problem(label: &str) -> bool {
    [
        "Error",
        "Offline",
        "Paper out",
        "Blocked",
        "User intervention",
    ]
    .iter()
    .any(|needle| label.contains(needle))
}

fn printer_note(printer: &PrinterInfo) -> String {
    format!(
        "{} [{}] jobs={}{}",
        printer.name,
        printer.status_label,
        printer.queued_jobs,
        if printer.work_offline {
            " (work offline)"
        } else {
            ""
        }
    )
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Print spooler.
    scope.step("Checking the print spooler");
    let started = Instant::now();
    let spooler = util::call("print spooler", Duration::from_secs(5), || {
        printing::spooler()
    })
    .await;
    let spooler_info = match &spooler {
        Ok(Ok(info)) => Some(info.clone()),
        Ok(Err(err)) => {
            scope.error(format!("print spooler could not be queried: {err}"));
            None
        }
        Err(err) => {
            scope.error(format!("print spooler query failed to run: {err}"));
            None
        }
    };
    let spooler_running = spooler_info
        .as_ref()
        .map(|info| info.is_running())
        .unwrap_or(false);
    let spooler_evidence = scope.evidence(
        "Service Control Manager",
        "print_spooler",
        "State of the Spooler service",
        &spooler_info,
    );
    util::record(
        &mut scope,
        "print-spooler",
        "Print spooler",
        if spooler_running {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        match &spooler_info {
            Some(info) => format!("Spooler is {} ({})", info.state, info.start_type),
            None => "Spooler state is unavailable".to_string(),
        },
        started,
        vec![spooler_evidence],
    );

    // 2. Printers and queues.
    scope.step("Enumerating printers");
    let started = Instant::now();
    let snapshot: PrintSnapshot =
        util::call("printers", Duration::from_secs(20), printing::snapshot)
            .await
            .unwrap_or_else(|err| {
                scope.error(format!("printer enumeration failed to run: {err}"));
                PrintSnapshot {
                    printers: Vec::new(),
                    default_printer: None,
                    spooler: spooler_info.clone(),
                    spooler_error: Some(err.to_string()),
                }
            });
    let printer_evidence = scope.evidence(
        "Winspool EnumPrinters",
        "printers",
        "Installed printers, queues and default choice",
        &snapshot,
    );
    util::record(
        &mut scope,
        "print-printers",
        "Printers",
        if snapshot.spooler_error.is_some() {
            CheckStatus::Error
        } else if snapshot.printers.is_empty() {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        match &snapshot.spooler_error {
            Some(error) => format!("Printer enumeration failed: {error}"),
            None if snapshot.printers.is_empty() => "No printer is installed".to_string(),
            None => format!(
                "{} printers; default={:?}",
                snapshot.printers.len(),
                snapshot.default_printer
            ),
        },
        started,
        vec![printer_evidence],
    );

    // 3. Jobs on printers that report queued work.
    scope.step("Inspecting print queues");
    let started = Instant::now();
    let mut job_report: Vec<(String, Vec<printing::PrintJob>)> = Vec::new();
    for printer in snapshot
        .printers
        .iter()
        .filter(|printer| printer.queued_jobs > 0)
        .take(6)
    {
        let name = printer.name.clone();
        let jobs = util::call("print jobs", Duration::from_secs(8), move || {
            printing::jobs(&name)
        })
        .await;
        match jobs {
            Ok(Ok(jobs)) => job_report.push((printer.name.clone(), jobs)),
            Ok(Err(err)) => scope.error(format!(
                "jobs for '{}' could not be read: {err}",
                printer.name
            )),
            Err(err) => scope.error(format!(
                "reading jobs for '{}' failed to run: {err}",
                printer.name
            )),
        }
    }
    let job_evidence = scope.evidence(
        "Winspool EnumJobs",
        "print_jobs",
        "Queued jobs for printers with pending work",
        &job_report,
    );
    let blocked_jobs: Vec<(&str, &printing::PrintJob)> = job_report
        .iter()
        .flat_map(|(printer, jobs)| {
            jobs.iter()
                .filter(|job| job_problem(&job.status_label))
                .map(move |job| (printer.as_str(), job))
        })
        .collect();
    util::record(
        &mut scope,
        "print-jobs",
        "Print queues",
        if job_report.is_empty() {
            CheckStatus::Skipped
        } else if blocked_jobs.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if job_report.is_empty() {
            "No printer has queued work".to_string()
        } else {
            let total: usize = job_report.iter().map(|(_, jobs)| jobs.len()).sum();
            format!(
                "{} queued jobs across {} printers, {} blocked",
                total,
                job_report.len(),
                blocked_jobs.len()
            )
        },
        started,
        vec![job_evidence],
    );

    // 4. Event log.
    let events = if ctx.config.collect_event_logs {
        let specs = vec![
            events::spec(
                tx_platform::eventlog::CHANNEL_PRINT,
                None,
                ctx.config.event_lookback_hours,
                ctx.config.max_events_per_query,
            ),
            events::spec(
                tx_platform::eventlog::CHANNEL_SYSTEM,
                Some("Microsoft-Windows-PrintSpooler"),
                ctx.config.event_lookback_hours,
                ctx.config.max_events_per_query,
            ),
        ];
        Some(
            events::collect(
                &mut scope,
                "print error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if !spooler_running {
        scope.add_finding(
            FindingDraft::new(
                CODE_SPOOLER,
                "Print spooler is not running",
                "The Spooler service is stopped, so no print job can be queued or rendered.",
                Subsystem::Printing,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for Spooler")
            .evidence(&[spooler_evidence])
            .cause("The service was stopped manually, crashed, or a dependent service failed")
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    "Start the print spooler",
                    "Starts the Spooler service and verifies that it reaches the running state.",
                )
                .admin()
                .target("Spooler"),
            ),
        );
    }

    if let Some(error) = &snapshot.spooler_error {
        scope.add_finding(
            FindingDraft::new(
                CODE_ENUMERATION,
                "Printers could not be enumerated",
                format!("The print subsystem returned an error: {error}"),
                Subsystem::Printing,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Winspool EnumPrinters")
            .evidence(&[printer_evidence])
            .dependencies(&[CODE_SPOOLER]),
        );
    } else if snapshot.printers.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_PRINTERS,
                "No printer is installed",
                "Windows reports no installed printer, so printing is unavailable until one is added.",
                Subsystem::Printing,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Winspool EnumPrinters")
            .evidence(&[printer_evidence])
            .action(RecommendedAction::manual(
                "Add a printer",
                "Open Settings > Bluetooth & devices > Printers & scanners and add the device.",
            )),
        );
    } else if snapshot.default_printer.is_none() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_DEFAULT,
                "No default printer is selected",
                "Printers are installed but Windows has no default printer for this user.",
                Subsystem::Printing,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Winspool default printer lookup")
            .evidence(&[printer_evidence])
            .action(RecommendedAction::manual(
                "Set a default printer",
                "Open Settings > Bluetooth & devices > Printers & scanners and disable 'Let Windows manage my default printer', then choose one.",
            )),
        );
    }

    for printer in snapshot.printers.iter().take(8) {
        if printer.work_offline {
            scope.add_finding(
                FindingDraft::new(
                    CODE_OFFLINE,
                    format!("Printer is set to work offline: {}", printer.name),
                    "The queue is configured to work offline, so jobs accumulate locally without reaching the device.",
                    Subsystem::Printing,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("PRINTER_ATTRIBUTE_WORK_OFFLINE flag")
                .evidence(&[printer_evidence])
                .action(RecommendedAction::manual(
                    "Disable 'Use Printer Offline'",
                    "Open the printer queue and clear 'Use Printer Offline' in the printer menu.",
                )),
            );
        } else if blocking_status(&printer.status_label) {
            scope.add_finding(
                FindingDraft::new(
                    CODE_STATUS,
                    format!("Printer reports a problem: {}", printer.name),
                    format!(
                        "The device status is '{}'. Jobs may not print until the condition is cleared.",
                        printer.status_label
                    ),
                    Subsystem::Printing,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("Winspool PRINTER_INFO_2 Status flags")
                .evidence(&[printer_evidence])
                .cause("Paper, toner, door, connectivity or driver condition reported by the device")
                .action(RecommendedAction::manual(
                    "Clear the printer condition",
                    "Load paper, replace toner, close the door, or power-cycle the device, then resume the queue.",
                )),
            );
        }
    }

    for (printer, job) in blocked_jobs.iter().take(5) {
        scope.add_finding(
            FindingDraft::new(
                CODE_JOB_BLOCKED,
                format!("Print job is blocked on {printer}"),
                format!(
                    "Job '{}' ({}) reports '{}'.",
                    job.document
                        .clone()
                        .unwrap_or_else(|| "unnamed".to_string()),
                    job.id,
                    job.status_label
                ),
                Subsystem::Printing,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Winspool EnumJobs job status flags")
            .evidence(&[job_evidence])
            .dependencies(&[CODE_SPOOLER, CODE_STATUS, CODE_OFFLINE])
            .action(RecommendedAction::manual(
                "Clear the blocked job",
                "Open the queue, fix the printer condition, then restart or cancel the stuck job.",
            ))
            .action(
                RecommendedAction::repair(
                    "print.restart_spooler",
                    "Restart the print spooler",
                    "Restarts the spooler to clear a wedged queue, then verifies it is running.",
                )
                .admin()
                .disruptive(),
            ),
        );
    }

    if let Some(events) = &events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent print events: {}", events.summary(5)));
            if !spooler_running || !blocked_jobs.is_empty() {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Recent print spooler error events",
                        format!(
                            "{} warning/error events were recorded by the print subsystem in the last {} hours.",
                            problems.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Printing,
                        Severity::Low,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("Microsoft-Windows-PrintService/Admin and Microsoft-Windows-PrintSpooler")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_SPOOLER, CODE_STATUS, CODE_JOB_BLOCKED]),
                );
            }
        }
    }

    if snapshot.printers.len() > 1 {
        scope.note(format!(
            "Printer summary: {}",
            snapshot
                .printers
                .iter()
                .take(8)
                .map(printer_note)
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }

    Ok(scope.finish(ID, NAME))
}
