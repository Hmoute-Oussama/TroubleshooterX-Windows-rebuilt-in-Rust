//! Windows Update troubleshooter.
//!
//! Reads the update services, Windows Update policy keys, the last successful
//! scan/install timestamps recorded by the Update Orchestrator, pending reboot
//! markers and the WindowsUpdateClient event channel. No update is installed
//! or changed; this module never calls the Windows Update Agent API to mutate
//! state.

use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::eventlog;
use tx_platform::registry::{self, HKLM};
use tx_platform::services::{self, ServiceInfo};
use tx_platform::system;

use crate::events;
use crate::util;

pub const ID: &str = "windows-update";
pub const NAME: &str = "Windows Update";

const CODE_SERVICE_DISABLED: &str = "WU-SERVICE-DISABLED";
const CODE_POLICY_DISABLED: &str = "WU-POLICY-DISABLED";
const CODE_POLICY_MANAGED: &str = "WU-MANAGED-BY-POLICY";
const CODE_STALE_SCAN: &str = "WU-SCAN-STALE";
const CODE_PENDING_REBOOT: &str = "WU-REBOOT-PENDING";
const CODE_EVENTS: &str = "WU-ERROR-EVENTS";

const POLICY_WU_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const POLICY_AU_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";

const DETECT_RESULTS: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Detect";
const INSTALL_RESULTS: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install";

const CORE_SERVICES: &[&str] = &["wuauserv", "UsoSvc", "BITS"];

pub struct WindowsUpdateTroubleshooter;

#[async_trait]
impl Troubleshooter for WindowsUpdateTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks update services, update policies, last scan/install times, pending restarts and update errors."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::WindowsUpdate
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn parse_wu_time(value: &str) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    for format in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, format) {
            return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
        }
    }
    None
}

fn read_string_opt(subkey: &str, value: &str) -> Option<String> {
    registry::read_string(HKLM, subkey, value)
        .ok()
        .flatten()
        .filter(|text| !text.trim().is_empty())
}

fn read_u32_opt(subkey: &str, value: &str) -> Option<u32> {
    registry::read_u32(HKLM, subkey, value).ok().flatten()
}

struct UpdateState {
    services: Vec<(String, Result<ServiceInfo, String>)>,
    policy: serde_json::Value,
    last_detect: Option<String>,
    last_install: Option<String>,
    detect_error: Option<String>,
    install_error: Option<String>,
    wu_server: Option<String>,
    no_auto_update: bool,
    target_release: Option<String>,
    reboot: system::RebootStatus,
}

fn read_state() -> UpdateState {
    let mut services = Vec::new();
    for name in CORE_SERVICES {
        let result = services::query(name).map_err(|err| err.to_string());
        services.push(((*name).to_string(), result));
    }

    let policy = serde_json::json!({
        "no_auto_update": read_u32_opt(POLICY_AU_KEY, "NoAutoUpdate"),
        "use_wu_server": read_u32_opt(POLICY_AU_KEY, "UseWUServer"),
        "wsus_server": read_string_opt(POLICY_WU_KEY, "WUServer"),
        "update_server": read_string_opt(POLICY_WU_KEY, "UpdateServiceUrlAlternate"),
        "defer_quality_updates": read_u32_opt(POLICY_WU_KEY, "DeferQualityUpdates"),
        "defer_feature_updates": read_u32_opt(POLICY_WU_KEY, "DeferFeatureUpdates"),
        "target_release_version": read_string_opt(POLICY_WU_KEY, "TargetReleaseVersion"),
        "target_release_info": read_string_opt(POLICY_WU_KEY, "TargetReleaseVersionInfo"),
        "disable_os_upgrades": read_u32_opt(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "DisableOSUpgrades"),
        "driver_policy": read_u32_opt(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "ExcludeWUDriversInQualityUpdate"),
        "au_options": read_u32_opt(POLICY_AU_KEY, "AUOptions"),
    });

    let last_detect =
        registry::read_string(HKLM, DETECT_RESULTS, "LastSuccessTime").unwrap_or_default();
    let detect_error = registry::read_string(HKLM, DETECT_RESULTS, "LastError")
        .ok()
        .flatten()
        .filter(|v| !v.is_empty() && v != "0");
    let last_install = registry::read_string(HKLM, INSTALL_RESULTS, "LastSuccessTime")
        .ok()
        .flatten();
    let install_error = registry::read_string(HKLM, INSTALL_RESULTS, "LastError")
        .ok()
        .flatten()
        .filter(|v| !v.is_empty() && v != "0");

    let no_auto_update = read_u32_opt(POLICY_AU_KEY, "NoAutoUpdate").unwrap_or(0) != 0;
    let wu_server = read_string_opt(POLICY_WU_KEY, "WUServer");
    let target_release = read_string_opt(POLICY_WU_KEY, "TargetReleaseVersionInfo");

    UpdateState {
        services,
        policy,
        last_detect,
        last_install,
        detect_error,
        install_error,
        wu_server,
        no_auto_update,
        target_release,
        reboot: system::reboot_status(),
    }
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Services, policies and update history from the registry.
    scope.step("Reading update services, policies and history");
    let started = Instant::now();
    let state: UpdateState =
        match util::call("update state", Duration::from_secs(15), read_state).await {
            Ok(state) => state,
            Err(err) => {
                scope.error(format!("update state could not be read: {err}"));
                UpdateState {
                    services: Vec::new(),
                    policy: serde_json::Value::Null,
                    last_detect: None,
                    last_install: None,
                    detect_error: None,
                    install_error: None,
                    wu_server: None,
                    no_auto_update: false,
                    target_release: None,
                    reboot: system::RebootStatus {
                        pending: false,
                        markers: Vec::new(),
                    },
                }
            }
        };

    let service_json: Vec<serde_json::Value> = state
        .services
        .iter()
        .map(|(name, result)| match result {
            Ok(info) => serde_json::json!({
                "name": name,
                "state": info.state,
                "start_type": info.start_type,
                "disabled": info.is_disabled(),
                "running": info.is_running(),
            }),
            Err(err) => serde_json::json!({ "name": name, "error": err }),
        })
        .collect();
    let state_evidence = scope.evidence(
        "Windows Update registry and Service Control Manager",
        "windows_update_state",
        "Update services, policies, scan/install history, restart markers",
        &serde_json::json!({
            "services": service_json,
            "policy": state.policy,
            "last_detect": state.last_detect,
            "detect_error": state.detect_error,
            "last_install": state.last_install,
            "install_error": state.install_error,
            "pending_reboot": state.reboot.pending,
            "reboot_markers": state.reboot.markers,
        }),
    );

    let disabled_services: Vec<&str> = state
        .services
        .iter()
        .filter_map(|(name, result)| match result {
            Ok(info) if info.is_disabled() => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let wuauserv_disabled = state
        .services
        .iter()
        .find(|(name, _)| name == "wuauserv")
        .map(|(_, result)| match result {
            Ok(info) => info.is_disabled(),
            Err(_) => false,
        })
        .unwrap_or(false);

    let last_detect_parsed = state.last_detect.as_deref().and_then(parse_wu_time);
    let detect_age_days =
        last_detect_parsed.map(|time| (Utc::now() - time).num_hours() as f64 / 24.0);

    util::record(
        &mut scope,
        "wu-services",
        "Update services",
        if disabled_services.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        state
            .services
            .iter()
            .map(|(name, result)| match result {
                Ok(info) => format!("{name} is {} ({})", info.state, info.start_type),
                Err(err) => format!("{name} could not be queried: {err}"),
            })
            .collect::<Vec<_>>()
            .join("; "),
        started,
        vec![state_evidence],
    );

    util::record(
        &mut scope,
        "wu-policy",
        "Update policy",
        if state.no_auto_update || state.wu_server.is_some() {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        if state.no_auto_update {
            "Automatic updates are disabled by policy (NoAutoUpdate=1)".to_string()
        } else if let Some(server) = &state.wu_server {
            format!("Updates are directed to a WSUS server: {server}")
        } else if let Some(target) = &state.target_release {
            format!("Feature updates are pinned to version {target} by policy")
        } else {
            "No restrictive Windows Update policy was found".to_string()
        },
        started,
        vec![state_evidence],
    );

    util::record(
        &mut scope,
        "wu-history",
        "Update history",
        if last_detect_parsed.is_none() {
            CheckStatus::Skipped
        } else if detect_age_days.unwrap_or(0.0) > 7.0 {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        format!(
            "Last successful scan: {}; last successful install: {}",
            state.last_detect.as_deref().unwrap_or("not recorded"),
            state.last_install.as_deref().unwrap_or("not recorded")
        ),
        started,
        vec![state_evidence],
    );

    // 2. Windows Update Client events.
    let mut wu_events = None;
    if ctx.config.collect_event_logs {
        let specs = vec![events::spec(
            eventlog::CHANNEL_WU,
            None,
            ctx.config.event_lookback_hours,
            ctx.config.max_events_per_query,
        )];
        wu_events = Some(
            events::collect(
                &mut scope,
                "windows update events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        );
    }

    // Findings.
    if wuauserv_disabled {
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVICE_DISABLED,
                "Windows Update service is disabled",
                "The wuauserv service is set to Disabled, so Windows cannot scan for or install updates.",
                Subsystem::WindowsUpdate,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager start type for wuauserv")
            .evidence(&[state_evidence])
            .cause("Manual configuration or a third-party privacy/optimisation tool")
            .admin(true)
            .action(RecommendedAction::manual(
                "Re-enable Windows Update",
                "Set the wuauserv start type back to Manual (trigger start) in Services or run 'sc config wuauserv start= demand' as administrator.",
            )),
        );
    } else if !disabled_services.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVICE_DISABLED,
                "An update support service is disabled",
                format!(
                    "Disabled services: {}. Update downloads or scheduling may fail.",
                    disabled_services.join(", ")
                ),
                Subsystem::WindowsUpdate,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager start types")
            .evidence(&[state_evidence])
            .admin(true)
            .action(RecommendedAction::manual(
                "Restore the service start type",
                "Set UsoSvc/BITS back to Manual (trigger start) in Services.",
            )),
        );
    }

    if state.no_auto_update {
        scope.add_finding(
            FindingDraft::new(
                CODE_POLICY_DISABLED,
                "Automatic updates are disabled by policy",
                "The policy NoAutoUpdate=1 prevents Windows Update from automatically checking for updates.",
                Subsystem::WindowsUpdate,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\\NoAutoUpdate")
            .evidence(&[state_evidence])
            .cause("Domain or local group policy configuration")
            .admin(true)
            .action(RecommendedAction::manual(
                "Review Windows Update policy",
                "Check gpedit.msc or the WSUS/Intune policy. Remove the policy only if this machine is not intentionally managed.",
            )),
        );
    }

    if let Some(server) = &state.wu_server {
        scope.add_finding(
            FindingDraft::new(
                CODE_POLICY_MANAGED,
                "Windows Update is managed by a WSUS server",
                format!(
                    "Computers in this policy receive updates from {server}. If that server is unreachable, scans fail even though the internet works."
                ),
                Subsystem::WindowsUpdate,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\WUServer")
            .evidence(&[state_evidence])
            .cause("Enterprise update management")
            .action(RecommendedAction::manual(
                "Verify the update server is reachable",
                "Confirm the WSUS address with IT, or remove the policy on a personal machine.",
            )),
        );
    }

    match (&state.last_detect, detect_age_days) {
        (Some(value), Some(days)) if days > 7.0 => {
            scope.add_finding(
                FindingDraft::new(
                    CODE_STALE_SCAN,
                    "Windows Update has not checked for updates recently",
                    format!(
                        "The last recorded successful update scan was {value} ({:.1} days ago).{}",
                        days,
                        state
                            .detect_error
                            .as_ref()
                            .map(|code| format!(" The last scan error code was {code}."))
                            .unwrap_or_default()
                    ),
                    Subsystem::WindowsUpdate,
                    if days > 30.0 { Severity::High } else { Severity::Medium },
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("WindowsUpdate\\Auto Update\\Results\\Detect registry key")
                .evidence(&[state_evidence])
                .cause("Update service disabled, no network path to the update server, or a failing scan component")
                .dependencies(&[CODE_SERVICE_DISABLED, CODE_POLICY_DISABLED, CODE_POLICY_MANAGED])
                .action(
                    RecommendedAction::repair(
                        "wu.restart_services",
                        "Restart Windows Update services",
                        "Starts wuauserv, UsoSvc and BITS if needed, then verifies each state.",
                    )
                    .admin(),
                )
                .action(RecommendedAction::manual(
                    "Check for updates manually",
                    "Open Settings > Windows Update and run 'Check for updates'; inspect the shown error code if it fails.",
                )),
            );
        }
        (Some(value), _) => {
            scope.note(format!("Last successful update scan: {value}"));
        }
        (None, _) if !wuauserv_disabled && !state.no_auto_update && state.wu_server.is_none() => {
            // The legacy Detect results key is absent on many modern builds,
            // where the Update Orchestrator keeps history instead. Absence is
            // not proof of a fault, so this stays a note.
            scope.note(
                "No LastSuccessTime is recorded under WindowsUpdate\\Auto Update\\Results\\Detect. Modern builds may store update history elsewhere, so this alone is not treated as a fault.",
            );
        }
        _ => {}
    }

    if let Some(value) = &state.last_detect {
        if parse_wu_time(value).is_none() {
            scope.note(format!(
                "Last update scan timestamp was not in a recognised format: {value}"
            ));
        }
    }
    if let Some(error) = &state.detect_error {
        scope.note(format!("Last recorded update scan error: {error}"));
    }
    if let Some(error) = &state.install_error {
        scope.note(format!("Last recorded update install error: {error}"));
    }

    let wu_reboot = state.reboot.markers.iter().any(|marker| {
        marker.present && matches!(marker.source.as_str(), "WindowsUpdate" | "WU-Services")
    });
    if state.reboot.pending {
        let sources = state
            .reboot
            .markers
            .iter()
            .filter(|marker| marker.present)
            .map(|marker| marker.source.clone())
            .collect::<Vec<_>>()
            .join(", ");
        if wu_reboot {
            scope.add_finding(
                FindingDraft::new(
                    CODE_PENDING_REBOOT,
                    "Windows Update requires a restart",
                    format!(
                        "Update servicing is waiting for a restart (markers: {sources}). New updates may not install until it completes."
                    ),
                    Subsystem::WindowsUpdate,
                    Severity::Low,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("WindowsUpdate reboot markers in the registry")
                .evidence(&[state_evidence])
                .action(RecommendedAction::manual(
                    "Restart Windows",
                    "Save your work and restart to finish installing pending updates.",
                )),
            );
        } else {
            scope.note(format!(
                "A restart is pending from {sources}, but Windows Update itself did not request it."
            ));
        }
    }

    if let Some(events) = &wu_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent update events: {}", events.summary(5)));
            let has_finding = detect_age_days.map(|days| days > 7.0).unwrap_or(false);
            if has_finding {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Windows Update Client logged errors",
                        format!(
                            "{} update client warning/error events were recorded in the last {} hours.",
                            problems.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::WindowsUpdate,
                        Severity::Low,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("Microsoft-Windows-WindowsUpdateClient/Operational")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_STALE_SCAN]),
                );
            }
        }
    }

    Ok(scope.finish(ID, NAME))
}
