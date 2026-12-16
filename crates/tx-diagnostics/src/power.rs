//! Power, battery and crash reliability.
//!
//! Battery and AC state come from `GetSystemPowerStatus`; unexpected shutdowns
//! from Kernel-Power/BugCheck/EventLog events; crash dumps from the documented
//! dump locations. Uptime alone is never treated as a crash.

use async_trait::async_trait;
use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::eventlog::{EventQuerySpec, CHANNEL_SYSTEM};
use tx_platform::power::{self, PowerScheme, PowerStatus};
use tx_platform::system;

use crate::events;
use crate::util;

pub const ID: &str = "power";
pub const NAME: &str = "Power, Battery and Crash Reliability";

const CODE_UNEXPECTED: &str = "POWER-UNEXPECTED-SHUTDOWN";
const CODE_DUMPS: &str = "POWER-CRASH-DUMPS";
const CODE_BATTERY_CRITICAL: &str = "POWER-BATTERY-CRITICAL";
const CODE_BATTERY_LOW: &str = "POWER-BATTERY-LOW";
const CODE_STATUS: &str = "POWER-STATUS-UNAVAILABLE";

/// Kernel-Power 41, BugCheck 1001 and the EventLog unexpected-shutdown 6008.
const CRASH_EVENT_IDS: [u32; 3] = [41, 1001, 6008];

#[derive(Debug, Clone, Serialize)]
struct DumpReport {
    directory: String,
    minidumps: usize,
    newest_minidump: Option<String>,
    newest_age_days: Option<i64>,
    memory_dump_bytes: Option<u64>,
    error: Option<String>,
}

fn collect_dumps() -> DumpReport {
    let dir = PathBuf::from(system::windows_directory()).join("Minidump");
    let mut report = DumpReport {
        directory: dir.to_string_lossy().to_string(),
        minidumps: 0,
        newest_minidump: None,
        newest_age_days: None,
        memory_dump_bytes: None,
        error: None,
    };
    match std::fs::read_dir(&dir) {
        Ok(entries) => {
            let mut newest: Option<(std::time::SystemTime, String)> = None;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("dmp") {
                    continue;
                }
                report.minidumps += 1;
                if let Ok(meta) = entry.metadata() {
                    if let Ok(modified) = meta.modified() {
                        let name = path
                            .file_name()
                            .map(|name| name.to_string_lossy().to_string())
                            .unwrap_or_default();
                        if newest
                            .as_ref()
                            .map(|(time, _)| modified > *time)
                            .unwrap_or(true)
                        {
                            newest = Some((modified, name));
                        }
                    }
                }
            }
            if let Some((modified, name)) = newest {
                report.newest_age_days = modified
                    .elapsed()
                    .ok()
                    .map(|elapsed| (elapsed.as_secs() / 86_400) as i64);
                report.newest_minidump = Some(name);
            }
        }
        Err(err) => report.error = Some(err.to_string()),
    }
    let kernel_dump = PathBuf::from(system::windows_directory()).join("MEMORY.DMP");
    report.memory_dump_bytes = std::fs::metadata(kernel_dump).ok().map(|meta| meta.len());
    report
}

pub struct PowerTroubleshooter;

#[async_trait]
impl Troubleshooter for PowerTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Samples AC/battery state and power scheme, and reports unexpected shutdowns and crash dumps."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::System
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

    // 1. AC/battery state.
    scope.step("Reading power and battery state");
    let started = Instant::now();
    let status: Option<PowerStatus> =
        match util::call("power status", Duration::from_secs(5), power::status).await {
            Ok(Ok(status)) => Some(status),
            Ok(Err(err)) => {
                scope.error(format!("power status could not be read: {err}"));
                None
            }
            Err(err) => {
                scope.error(format!("power status probe failed to run: {err}"));
                None
            }
        };
    let scheme: Option<PowerScheme> =
        util::call("power scheme", Duration::from_secs(5), power::active_scheme)
            .await
            .ok()
            .flatten();
    let status_evidence = scope.evidence(
        "GetSystemPowerStatus / PowrProf",
        "power_status",
        "AC line, battery charge and active power scheme",
        &(status.clone(), scheme.clone()),
    );
    util::record(
        &mut scope,
        "power-status",
        "Power state",
        match &status {
            None => CheckStatus::Error,
            Some(status)
                if status.battery_present
                    && status.ac_line_code == 0
                    && status.battery_percent.map(|p| p <= 20).unwrap_or(false) =>
            {
                CheckStatus::Warning
            }
            Some(_) => CheckStatus::Passed,
        },
        match &status {
            Some(status) => format!(
                "{}; battery {}; charge {}; scheme {}",
                status.ac_line,
                if status.battery_present {
                    status.battery_state.clone()
                } else {
                    "not present".to_string()
                },
                status
                    .battery_percent
                    .map(|percent| format!("{percent}%"))
                    .unwrap_or_else(|| "unknown".to_string()),
                scheme
                    .as_ref()
                    .and_then(|scheme| scheme.friendly_name.clone())
                    .unwrap_or_else(|| scheme
                        .as_ref()
                        .map(|scheme| scheme.guid.clone())
                        .unwrap_or_else(|| "unknown".to_string()))
            ),
            None => "Power state is unavailable".to_string(),
        },
        started,
        vec![status_evidence],
    );

    // 2. Crash dumps.
    let started = Instant::now();
    let dumps: DumpReport = util::call("crash dumps", Duration::from_secs(8), collect_dumps)
        .await
        .unwrap_or_else(|err| DumpReport {
            directory: String::new(),
            minidumps: 0,
            newest_minidump: None,
            newest_age_days: None,
            memory_dump_bytes: None,
            error: Some(err.to_string()),
        });
    let dump_evidence = scope.evidence(
        "Minidump and MEMORY.DMP files",
        "crash_dumps",
        "Kernel crash dumps present on disk",
        &dumps,
    );
    util::record(
        &mut scope,
        "power-dumps",
        "Crash dumps",
        if dumps.minidumps == 0 && dumps.memory_dump_bytes.is_none() {
            CheckStatus::Passed
        } else if dumps
            .newest_age_days
            .map(|days| days <= 30)
            .unwrap_or(false)
        {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        format!(
            "{} minidump(s){}; MEMORY.DMP {}",
            dumps.minidumps,
            dumps
                .newest_minidump
                .as_ref()
                .map(|name| format!(
                    " (newest {name}, {} day(s) old)",
                    dumps
                        .newest_age_days
                        .map(|days| days.to_string())
                        .unwrap_or_else(|| "?".to_string())
                ))
                .unwrap_or_default(),
            dumps
                .memory_dump_bytes
                .map(util::bytes)
                .unwrap_or_else(|| "absent".to_string())
        ),
        started,
        vec![dump_evidence],
    );

    // 3. Unexpected shutdowns and bugchecks.
    let mut crash_events = None;
    if ctx.config.collect_event_logs {
        let specs = vec![EventQuerySpec::new(
            CHANNEL_SYSTEM.to_string(),
            CRASH_EVENT_IDS.to_vec(),
            ctx.config.event_lookback_hours,
        )
        .max(ctx.config.max_events_per_query)
        .level_max(3)];
        crash_events = Some(
            events::collect(&mut scope, "crash events", specs, Duration::from_secs(15)).await?,
        );
    }

    // Findings.
    match &status {
        None => {
            scope.add_finding(
                FindingDraft::new(
                    CODE_STATUS,
                    "Power state could not be read",
                    "GetSystemPowerStatus did not return a usable result, so battery and AC state are unknown.",
                    Subsystem::System,
                    Severity::Low,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("GetSystemPowerStatus")
                .evidence(&[status_evidence]),
            );
        }
        Some(status) if status.battery_present => {
            if let (Some(percent), 0) = (status.battery_percent, status.ac_line_code) {
                if percent <= 10 {
                    scope.add_finding(
                        FindingDraft::new(
                            CODE_BATTERY_CRITICAL,
                            "Battery is critically low",
                            format!(
                                "The battery is at {percent}% and the charger is not connected. The machine may shut down without warning."
                            ),
                            Subsystem::System,
                            Severity::High,
                            Confidence::Confirmed,
                        )
                        .troubleshooter(ID)
                        .detection("GetSystemPowerStatus battery life percent")
                        .evidence(&[status_evidence])
                        .action(RecommendedAction::manual(
                            "Connect the charger",
                            "Plug in the power adapter and let the battery charge before continuing heavy work.",
                        )),
                    );
                } else if percent <= 20 {
                    scope.add_finding(
                        FindingDraft::new(
                            CODE_BATTERY_LOW,
                            "Battery is low",
                            format!(
                                "The battery is at {percent}% and the charger is not connected."
                            ),
                            Subsystem::System,
                            Severity::Medium,
                            Confidence::Confirmed,
                        )
                        .troubleshooter(ID)
                        .detection("GetSystemPowerStatus battery life percent")
                        .evidence(&[status_evidence])
                        .action(RecommendedAction::manual(
                            "Connect the charger",
                            "Plug in the power adapter to avoid an unexpected shutdown.",
                        )),
                    );
                }
            }
            if status.battery_percent.is_none() {
                scope.note("The battery is present but Windows reports an unknown charge level.");
            }
        }
        Some(status) => {
            scope.note(format!(
                "No battery is reported (AC line: {}, flag {}). This is normal on desktops.",
                status.ac_line, status.battery_flag
            ));
        }
    }
    if let Some(scheme) = &scheme {
        scope.note(format!(
            "Active power scheme: {} ({})",
            scheme
                .friendly_name
                .clone()
                .unwrap_or_else(|| "unnamed".to_string()),
            scheme.guid
        ));
    }

    if let Some(events) = &crash_events {
        let crashes = events.problem_events();
        if !crashes.is_empty() {
            scope.note(format!(
                "Recent crash/shutdown events: {}",
                events.summary(5)
            ));
            scope.add_finding(
                FindingDraft::new(
                    CODE_UNEXPECTED,
                    "Unexpected shutdown or bugcheck was recorded",
                    format!(
                        "{} Kernel-Power/BugCheck/unexpected-shutdown event(s) were recorded in the last {} hours. These indicate a crash, power loss or forced reset, not a clean restart.",
                        crashes.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::System,
                    Severity::High,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("System event log, event IDs 41 (Kernel-Power), 1001 (BugCheck), 6008 (EventLog)")
                .evidence(&[events.evidence_id])
                .cause("Driver or hardware fault, overheating, power loss, or a hard reset")
                .action(RecommendedAction::manual(
                    "Analyse the crash dumps",
                    "Inspect C:\\Windows\\Minidump with a dump analyser (WinDbg) or post the newest dump in a support issue. Check recent driver updates and hardware.",
                )),
            );
        }
    }

    if dumps
        .newest_age_days
        .map(|days| days <= 30)
        .unwrap_or(false)
    {
        scope.add_finding(
            FindingDraft::new(
                CODE_DUMPS,
                "Recent crash dumps are present",
                format!(
                    "{} minidump(s) exist in {}; the newest is {} ({} day(s) old){}.",
                    dumps.minidumps,
                    dumps.directory,
                    dumps.newest_minidump.clone().unwrap_or_default(),
                    dumps.newest_age_days.unwrap_or_default(),
                    dumps
                        .memory_dump_bytes
                        .map(|bytes| format!(" and MEMORY.DMP is {}", util::bytes(bytes)))
                        .unwrap_or_default()
                ),
                Subsystem::System,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Files in C:\\Windows\\Minidump and MEMORY.DMP")
            .evidence(&[dump_evidence])
            .dependencies(&[CODE_UNEXPECTED])
            .action(RecommendedAction::manual(
                "Analyse the newest dump",
                "Open the dump with WinDbg (or upload it to a trusted analyser) to identify the failing driver.",
            )),
        );
    }

    Ok(scope.finish(ID, NAME))
}
