//! Task Scheduler health: the Schedule service, registered tasks and recent
//! task failures from the TaskScheduler operational channel.

use async_trait::async_trait;
use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::services::{self, ServiceInfo};
use tx_platform::system;

use crate::events;
use crate::util;

pub const ID: &str = "task-scheduler";
pub const NAME: &str = "Task Scheduler";

const CODE_SERVICE: &str = "TASKS-SERVICE-NOT-RUNNING";
const CODE_FAILURES: &str = "TASKS-RECENT-FAILURES";

const OPERATIONAL_CHANNEL: &str = "Microsoft-Windows-TaskScheduler/Operational";

#[derive(Debug, Clone, Serialize)]
struct TaskInventory {
    task_directory: String,
    files: usize,
    total_bytes: u64,
    error: Option<String>,
}

/// Count task definition files without reading them. Bounded by depth and
/// number of entries so a huge Tasks folder cannot stall the run.
fn inventory() -> TaskInventory {
    let dir = PathBuf::from(system::windows_directory())
        .join("System32")
        .join("Tasks");
    let mut inventory = TaskInventory {
        task_directory: dir.to_string_lossy().to_string(),
        files: 0,
        total_bytes: 0,
        error: None,
    };
    let mut stack = vec![(dir, 0usize)];
    let mut visited = 0usize;
    while let Some((current, depth)) = stack.pop() {
        if depth > 4 || visited > 5000 {
            continue;
        }
        match std::fs::read_dir(&current) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    visited += 1;
                    if visited > 5000 {
                        break;
                    }
                    let path = entry.path();
                    match entry.file_type() {
                        Ok(kind) if kind.is_dir() => stack.push((path, depth + 1)),
                        Ok(kind) if kind.is_file() => {
                            inventory.files += 1;
                            if let Ok(meta) = entry.metadata() {
                                inventory.total_bytes += meta.len();
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => {
                inventory.error = Some(format!("{}: {err}", current.display()));
                break;
            }
        }
    }
    inventory
}

pub struct TaskSchedulerTroubleshooter;

#[async_trait]
impl Troubleshooter for TaskSchedulerTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks the Schedule service, the task inventory and recent task failures."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Services
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Service.
    scope.step("Checking the Task Scheduler service");
    let started = Instant::now();
    let service: Option<ServiceInfo> =
        util::call("schedule service", Duration::from_secs(5), || {
            services::query("Schedule")
        })
        .await
        .ok()
        .and_then(|result| result.ok());
    let running = service
        .as_ref()
        .map(|info| info.is_running())
        .unwrap_or(false);
    let service_evidence = scope.evidence(
        "Service Control Manager",
        "task_service",
        "State of the Schedule service",
        &service,
    );
    util::record(
        &mut scope,
        "tasks-service",
        "Schedule service",
        if running {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        match &service {
            Some(info) => format!("Schedule is {} ({})", info.state, info.start_type),
            None => "Schedule could not be queried".to_string(),
        },
        started,
        vec![service_evidence],
    );

    // 2. Task inventory.
    let started = Instant::now();
    let inventory: TaskInventory = util::call("task inventory", Duration::from_secs(10), inventory)
        .await
        .unwrap_or_else(|err| TaskInventory {
            task_directory: String::new(),
            files: 0,
            total_bytes: 0,
            error: Some(err.to_string()),
        });
    let inventory_evidence = scope.evidence(
        "Task definition files",
        "task_inventory",
        "Number and size of registered task definitions",
        &inventory,
    );
    util::record(
        &mut scope,
        "tasks-inventory",
        "Registered tasks",
        if inventory.error.is_some() {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        format!(
            "{} task file(s), {} in {}{}",
            inventory.files,
            util::bytes(inventory.total_bytes),
            inventory.task_directory,
            inventory
                .error
                .as_ref()
                .map(|error| format!(" (inventory incomplete: {error})"))
                .unwrap_or_default()
        ),
        started,
        vec![inventory_evidence],
    );

    // 3. Task failure events.
    let task_events = if ctx.config.collect_event_logs {
        let specs = vec![events::spec(
            OPERATIONAL_CHANNEL,
            None,
            ctx.config.event_lookback_hours,
            ctx.config.max_events_per_query,
        )];
        Some(
            events::collect(
                &mut scope,
                "task scheduler events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if !running {
        let disabled = service
            .as_ref()
            .map(|info| info.is_disabled())
            .unwrap_or(false);
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVICE,
                "Task Scheduler service is not running",
                "The Schedule service is stopped, so maintenance tasks, update orchestration and application jobs cannot run.",
                Subsystem::Services,
                if disabled { Severity::High } else { Severity::Medium },
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for Schedule")
            .evidence(&[service_evidence])
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    "Start Task Scheduler",
                    "Starts the Schedule service and verifies the running state.",
                )
                .admin()
                .target("Schedule"),
            ),
        );
    }

    if let Some(events) = &task_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent task events: {}", events.summary(5)));
            scope.add_finding(
                FindingDraft::new(
                    CODE_FAILURES,
                    "Scheduled tasks failed recently",
                    format!(
                        "{} Task Scheduler warning/error events were recorded in the last {} hours.",
                        problems.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::Services,
                    Severity::Low,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("Microsoft-Windows-TaskScheduler/Operational")
                .evidence(&[events.evidence_id])
                .dependencies(&[CODE_SERVICE]),
            );
        }
        for error in events.error_notes() {
            scope.note(format!(
                "Task Scheduler channel: {error} (the operational log is often disabled by default)"
            ));
        }
    }

    Ok(scope.finish(ID, NAME))
}
