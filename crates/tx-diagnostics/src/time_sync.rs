//! Time service and clock configuration.
//!
//! Checks that the Windows Time service is healthy, whether automatic
//! synchronization is configured, and whether the Time-Service logged recent
//! errors. Actual clock skew cannot be measured offline, so it is not claimed.

use async_trait::async_trait;
use serde::Serialize;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::registry::{read_string, read_u32, HKLM};
use tx_platform::services::{self, ServiceInfo};

use crate::events;
use crate::util;

pub const ID: &str = "time";
pub const NAME: &str = "Time and Clock Synchronization";

const CODE_SERVICE: &str = "TIME-SERVICE-NOT-RUNNING";
const CODE_SYNC_DISABLED: &str = "TIME-AUTO-SYNC-DISABLED";
const CODE_EVENTS: &str = "TIME-SERVICE-ERRORS";

const W32TIME_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters";
const NTP_CLIENT: &str = r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient";
const TIME_ZONE: &str = r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation";

#[derive(Debug, Clone, Serialize)]
struct TimeState {
    service: Option<ServiceInfo>,
    service_error: Option<String>,
    sync_type: Option<String>,
    ntp_server: Option<String>,
    ntp_client_enabled: Option<u32>,
    special_poll_interval: Option<u32>,
    time_zone_key: Option<String>,
    active_bias_minutes: Option<u32>,
}

fn collect_state() -> TimeState {
    let (service, service_error) = match services::query("W32Time") {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err.to_string())),
    };
    let reg_u32 = |path: &str, value: &str| read_u32(HKLM, path, value).ok().flatten();
    let reg_string = |path: &str, value: &str| read_string(HKLM, path, value).ok().flatten();
    TimeState {
        service,
        service_error,
        sync_type: reg_string(W32TIME_PARAMETERS, "Type"),
        ntp_server: reg_string(W32TIME_PARAMETERS, "NtpServer"),
        ntp_client_enabled: reg_u32(NTP_CLIENT, "Enabled"),
        special_poll_interval: reg_u32(NTP_CLIENT, "SpecialPollInterval"),
        time_zone_key: reg_string(TIME_ZONE, "TimeZoneKeyName"),
        active_bias_minutes: reg_u32(TIME_ZONE, "ActiveTimeBias"),
    }
}

pub struct TimeTroubleshooter;

#[async_trait]
impl Troubleshooter for TimeTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks the Windows Time service, NTP configuration, time zone and Time-Service errors."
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

fn utc_offset_label(bias_minutes: Option<u32>) -> String {
    match bias_minutes {
        Some(bias) => {
            let offset = -(bias as i64);
            let sign = if offset >= 0 { '+' } else { '-' };
            let absolute = offset.abs();
            format!("UTC{sign}{}:{:02}", absolute / 60, absolute % 60)
        }
        None => "unknown offset".to_string(),
    }
}

/// A time source that cannot synchronize the clock.
fn sync_disabled(state: &TimeState) -> bool {
    let type_disabled = state
        .sync_type
        .as_deref()
        .map(|value| value.eq_ignore_ascii_case("NoSync"))
        .unwrap_or(false);
    let client_disabled = state.ntp_client_enabled == Some(0);
    type_disabled || client_disabled
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Service and configuration.
    scope.step("Reading time service configuration");
    let started = Instant::now();
    let state: TimeState =
        match util::call("time state", Duration::from_secs(10), collect_state).await {
            Ok(state) => state,
            Err(err) => {
                scope.error(format!("time configuration could not be read: {err}"));
                TimeState {
                    service: None,
                    service_error: Some(err.to_string()),
                    sync_type: None,
                    ntp_server: None,
                    ntp_client_enabled: None,
                    special_poll_interval: None,
                    time_zone_key: None,
                    active_bias_minutes: None,
                }
            }
        };
    let running = state
        .service
        .as_ref()
        .map(|info| info.is_running())
        .unwrap_or(false);
    let time_service_disabled = state
        .service
        .as_ref()
        .map(|info| info.is_disabled())
        .unwrap_or(false);
    let time_service_auto = state
        .service
        .as_ref()
        .map(|info| info.is_auto_start())
        .unwrap_or(false);
    let evidence = scope.evidence(
        "Service Control Manager and W32Time registry",
        "time_state",
        "Time service state, sync type, NTP source and time zone",
        &state,
    );
    util::record(
        &mut scope,
        "time-service",
        "Windows Time service",
        if running {
            CheckStatus::Passed
        } else if time_service_disabled || time_service_auto {
            CheckStatus::Failed
        } else {
            CheckStatus::Warning
        },
        match &state.service {
            Some(info) => format!("W32Time is {} ({})", info.state, info.start_type),
            None => format!(
                "W32Time could not be queried: {}",
                state.service_error.clone().unwrap_or_default()
            ),
        },
        started,
        vec![evidence],
    );

    let configured = !sync_disabled(&state);
    util::record(
        &mut scope,
        "time-configuration",
        "Clock synchronization",
        if configured {
            CheckStatus::Passed
        } else {
            CheckStatus::Warning
        },
        format!(
            "sync type={:?}; NTP client enabled={:?}; server={:?}; poll interval={:?}; time zone={:?}; UTC offset={}",
            state.sync_type,
            state.ntp_client_enabled,
            state.ntp_server,
            state.special_poll_interval,
            state.time_zone_key,
            utc_offset_label(state.active_bias_minutes)
        ),
        started,
        vec![evidence],
    );

    // 2. Time-Service events.
    let time_events = if ctx.config.collect_event_logs {
        let specs = vec![events::spec(
            tx_platform::eventlog::CHANNEL_SYSTEM,
            Some("Microsoft-Windows-Time-Service"),
            ctx.config.event_lookback_hours,
            ctx.config.max_events_per_query,
        )];
        Some(
            events::collect(
                &mut scope,
                "time service events",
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
        let disabled = time_service_disabled;
        // W32Time is demand-start on many systems, so a stopped service is
        // only a finding when it is disabled or configured automatic.
        if disabled || time_service_auto {
            scope.add_finding(
                FindingDraft::new(
                    CODE_SERVICE,
                    "Windows Time service is not running",
                    "W32Time is stopped or unavailable. The clock can drift, which breaks TLS, authentication and update timestamps.",
                    Subsystem::System,
                    if disabled { Severity::High } else { Severity::Medium },
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("Service Control Manager query for W32Time")
                .evidence(&[evidence])
                .admin(true)
                .action(RecommendedAction::manual(
                    "Start the Windows Time service",
                    "Run 'sc config w32time start= demand' and 'net start w32time' as administrator, then 'w32tm /resync'.",
                )),
            );
        } else {
            scope.note(
                "W32Time is demand-start and currently stopped; Windows starts it when time synchronization is requested. This is not treated as a fault.",
            );
        }
    } else if sync_disabled(&state) {
        scope.add_finding(
            FindingDraft::new(
                CODE_SYNC_DISABLED,
                "Automatic clock synchronization is disabled",
                format!(
                    "The time service runs, but synchronization is configured off (type {:?}, NTP client enabled {:?}).",
                    state.sync_type, state.ntp_client_enabled
                ),
                Subsystem::System,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("W32Time Parameters\\Type and NtpClient\\Enabled registry values")
            .evidence(&[evidence])
            .admin(true)
            .action(RecommendedAction::manual(
                "Re-enable clock synchronization",
                "As administrator run 'w32tm /config /syncfromflags:manual /update' (or restore the domain settings) and restart w32time.",
            )),
        );
    }

    if let Some(events) = &time_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent time service events: {}", events.summary(5)));
            scope.add_finding(
                FindingDraft::new(
                    CODE_EVENTS,
                    "The Time-Service reported errors",
                    format!(
                        "{} Time-Service warning/error events were recorded in the last {} hours.",
                        problems.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::System,
                    Severity::Low,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("System event log, provider 'Microsoft-Windows-Time-Service'")
                .evidence(&[events.evidence_id])
                .dependencies(&[CODE_SERVICE, CODE_SYNC_DISABLED]),
            );
        }
    }

    if state
        .ntp_server
        .as_deref()
        .map(|server| server.trim().is_empty())
        .unwrap_or(true)
        && state
            .sync_type
            .as_deref()
            .map(|value| value.eq_ignore_ascii_case("NT5DS"))
            .unwrap_or(false)
    {
        scope.note(
            "No manual NTP peer is configured, but the domain hierarchy (NT5DS) supplies time through the domain controller.",
        );
    }
    scope.note(
        "Actual clock skew cannot be measured offline; compare with time.windows.com or your domain controller if timestamps look wrong.",
    );

    Ok(scope.finish(ID, NAME))
}
