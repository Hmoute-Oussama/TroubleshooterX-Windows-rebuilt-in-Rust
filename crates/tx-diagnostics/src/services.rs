//! Services troubleshooter: core service health, auto-start failures and
//! Service Control Manager error events.
//!
//! Only services that are expected to run are treated as faults. Automatic
//! services may legitimately be stopped by trigger-start or demand policies, so
//! they are only reported when the service control manager also recorded an
//! exit code or a corresponding error event.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::eventlog::{EventQuerySpec, CHANNEL_SYSTEM};
use tx_platform::services::{self, ServiceInfo};

use crate::events;
use crate::util;

pub const ID: &str = "services";
pub const NAME: &str = "Windows Services";

const CODE_CORE_STOPPED: &str = "SERVICES-CORE-STOPPED";
const CODE_AUTO_FAILED: &str = "SERVICES-AUTO-START-FAILED";
const CODE_PENDING: &str = "SERVICES-STUCK-PENDING";
const CODE_EVENTS: &str = "SERVICES-SCM-ERROR-EVENTS";
const CODE_ENUMERATION: &str = "SERVICES-ENUMERATION-FAILED";

/// Services whose absence breaks a broad part of the system.
const CORE_SERVICES: &[(&str, &str)] = &[
    ("RpcSs", "Remote Procedure Call"),
    ("DcomLaunch", "DCOM Server Process Launcher"),
    ("EventLog", "Windows Event Log"),
    ("BFE", "Base Filtering Engine"),
    ("Dhcp", "DHCP Client"),
    ("Dnscache", "DNS Client"),
    ("NlaSvc", "Network Location Awareness"),
    ("LanmanWorkstation", "Workstation"),
];

const SCM_EVENT_IDS: [u32; 9] = [7000, 7001, 7009, 7011, 7023, 7031, 7034, 7043, 7040];

pub struct ServicesTroubleshooter;

#[async_trait]
impl Troubleshooter for ServicesTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks core and automatic services, stuck transitions and service control manager errors."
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

fn is_core(name: &str) -> Option<&'static str> {
    CORE_SERVICES
        .iter()
        .find(|(service, _)| service.eq_ignore_ascii_case(name))
        .map(|(_, label)| *label)
}

fn failed_exit(info: &ServiceInfo) -> bool {
    info.win32_exit_code != 0 || info.service_exit_code != 0
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Enumerate services.
    scope.step("Enumerating Windows services");
    let started = Instant::now();
    let all: Vec<ServiceInfo> = match util::call("service enumeration", Duration::from_secs(20), {
        services::query_all
    })
    .await
    {
        Ok(Ok(list)) => list,
        Ok(Err(err)) => {
            scope.error(format!("services could not be enumerated: {err}"));
            scope.add_finding(
                FindingDraft::new(
                    CODE_ENUMERATION,
                    "Service state could not be collected",
                    format!("The Service Control Manager enumeration failed: {err}"),
                    Subsystem::Services,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("EnumServicesStatusExW"),
            );
            return Ok(scope.finish(ID, NAME));
        }
        Err(err) => {
            scope.error(format!("service enumeration failed to run: {err}"));
            scope.add_finding(
                FindingDraft::new(
                    CODE_ENUMERATION,
                    "Service state could not be collected",
                    format!("The service probe did not complete: {err}"),
                    Subsystem::Services,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("EnumServicesStatusExW"),
            );
            return Ok(scope.finish(ID, NAME));
        }
    };

    let core: Vec<&ServiceInfo> = CORE_SERVICES
        .iter()
        .filter_map(|(name, _)| {
            all.iter()
                .find(|service| service.name.eq_ignore_ascii_case(name))
        })
        .collect();
    let core_stopped: Vec<&ServiceInfo> = core
        .iter()
        .copied()
        .filter(|service| !service.is_running())
        .collect();
    let auto_stopped: Vec<&ServiceInfo> = all
        .iter()
        .filter(|service| services::is_failed_auto_service(service))
        .collect();
    let auto_failed: Vec<&ServiceInfo> = all
        .iter()
        .filter(|service| {
            service.is_auto_start()
                && !service.is_running()
                && failed_exit(service)
                && is_core(&service.name).is_none()
        })
        .collect();
    let pending: Vec<&ServiceInfo> = all
        .iter()
        .filter(|service| service.is_start_pending() || service.is_stop_pending())
        .collect();

    let summary = serde_json::json!({
        "total": all.len(),
        "running": all.iter().filter(|s| s.is_running()).count(),
        "core": core.iter().map(|s| serde_json::json!({
            "name": s.name,
            "state": s.state,
            "start_type": s.start_type,
        })).collect::<Vec<_>>(),
        "core_stopped": core_stopped.iter().map(|s| &s.name).collect::<Vec<_>>(),
        "auto_stopped_count": auto_stopped.len(),
        "auto_failed": auto_failed.iter().map(|s| serde_json::json!({
            "name": s.name,
            "state": s.state,
            "win32_exit_code": s.win32_exit_code,
            "service_exit_code": s.service_exit_code,
        })).collect::<Vec<_>>(),
        "stuck_pending": pending.iter().map(|s| serde_json::json!({
            "name": s.name,
            "state": s.state,
        })).collect::<Vec<_>>(),
    });
    let service_evidence = scope.evidence(
        "Service Control Manager",
        "service_state",
        "Core, automatic and pending service state",
        &summary,
    );

    util::record(
        &mut scope,
        "services-core",
        "Core services",
        if core_stopped.is_empty() {
            CheckStatus::Passed
        } else if core_stopped
            .iter()
            .any(|service| service.is_auto_start() || service.is_disabled())
        {
            CheckStatus::Failed
        } else {
            CheckStatus::Warning
        },
        if core_stopped.is_empty() {
            format!("{} core services are running", core.len())
        } else {
            format!(
                "Not running: {}",
                core_stopped
                    .iter()
                    .map(|service| format!("{} ({})", service.name, service.state))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        started,
        vec![service_evidence],
    );

    util::record(
        &mut scope,
        "services-auto",
        "Automatic services",
        if all.is_empty() {
            CheckStatus::Skipped
        } else if auto_failed.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        format!(
            "{} auto-start services stopped ({} with a recorded exit code)",
            auto_stopped.len(),
            auto_failed.len()
        ),
        started,
        vec![service_evidence],
    );

    util::record(
        &mut scope,
        "services-pending",
        "Service transitions",
        if pending.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Warning
        },
        if pending.is_empty() {
            "No service is stuck in a start/stop transition".to_string()
        } else {
            pending
                .iter()
                .map(|service| format!("{} is {}", service.name, service.state))
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![service_evidence],
    );

    // 2. SCM error events.
    let mut scm_events = None;
    if ctx.config.collect_event_logs {
        let specs = vec![EventQuerySpec::new(
            CHANNEL_SYSTEM.to_string(),
            SCM_EVENT_IDS.to_vec(),
            ctx.config.event_lookback_hours,
        )
        .provider("Service Control Manager")
        .max(ctx.config.max_events_per_query)
        .level_max(3)];
        scm_events = Some(
            events::collect(
                &mut scope,
                "service control manager events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        );
    }

    // Findings: core services. A stopped demand-start service is often normal
    // (trigger start), so only automatic/disabled ones are a confirmed fault.
    for service in core_stopped.iter().take(8) {
        let label = is_core(&service.name).unwrap_or(&service.name);
        let hard_fault = service.is_auto_start() || service.is_disabled();
        scope.add_finding(
            FindingDraft::new(
                CODE_CORE_STOPPED,
                format!("Core service is not running: {label}"),
                format!(
                    "{} ({}) is {} and start type {}.{}",
                    label,
                    service.name,
                    service.state,
                    service.start_type,
                    if hard_fault {
                        " Windows components that depend on it may fail."
                    } else {
                        " It is demand-start, so it may start on demand; other results show whether anything depends on it right now."
                    }
                ),
                Subsystem::Services,
                if hard_fault { Severity::High } else { Severity::Low },
                if hard_fault {
                    Confidence::Confirmed
                } else {
                    Confidence::Probable
                },
            )
            .troubleshooter(ID)
            .detection("Service Control Manager enumeration")
            .evidence(&[service_evidence])
            .cause("Service stopped by policy, a crash, or a dependency failure")
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    format!("Start {label}"),
                    format!(
                        "Starts {} and verifies that it reaches the running state.",
                        service.name
                    ),
                )
                .admin()
                .target(service.name.clone()),
            ),
        );
    }

    // Findings: automatic services that exited with an error.
    for service in auto_failed.iter().take(6) {
        scope.add_finding(
            FindingDraft::new(
                CODE_AUTO_FAILED,
                format!("Automatic service failed: {}", service.display_name),
                format!(
                    "{} ({}) is {} with Win32 exit code {} and service exit code {}.",
                    service.display_name,
                    service.name,
                    service.state,
                    service.win32_exit_code,
                    service.service_exit_code
                ),
                Subsystem::Services,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service status exit codes (SERVICE_STATUS)")
            .evidence(&[service_evidence])
            .cause("The service binary failed at startup or crashed")
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    format!("Restart {}", service.display_name),
                    "Attempts a start, then reports whether the service stays running.",
                )
                .admin()
                .target(service.name.clone()),
            ),
        );
    }

    // Findings: stuck transitions.
    for service in pending.iter().take(4) {
        scope.add_finding(
            FindingDraft::new(
                CODE_PENDING,
                format!("Service is stuck: {}", service.display_name),
                format!(
                    "{} ({}) has been in the {} state. A pending transition usually means a hung service process.",
                    service.display_name, service.name, service.state
                ),
                Subsystem::Services,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager status polling")
            .evidence(&[service_evidence])
            .action(RecommendedAction::manual(
                "Restart the service or the machine",
                "Restart the service; if it does not respond, restart Windows to clear the pending transition.",
            )),
        );
    }

    if let Some(events) = &scm_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!(
                "Recent service control events: {}",
                events.summary(5)
            ));
            if !core_stopped.is_empty() || !auto_failed.is_empty() {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Service Control Manager reported failures",
                        format!(
                            "{} service control warning/error events were recorded in the last {} hours.",
                            problems.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Services,
                        Severity::Medium,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("System event log, provider 'Service Control Manager'")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_CORE_STOPPED, CODE_AUTO_FAILED]),
                );
            }
        }
    }

    if !auto_stopped.is_empty() {
        scope.note(format!(
            "{} automatic services are currently stopped; many are trigger-started and stopping is normal. Only services with an error exit code are reported.",
            auto_stopped.len()
        ));
    }

    Ok(scope.finish(ID, NAME))
}
