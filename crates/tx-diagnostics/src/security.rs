//! Security posture: Defender, firewall, UAC, Secure Boot, SMB1 and recent
//! Defender events.
//!
//! The module reports what the configuration actually says. A disabled
//! Defender component can be legitimate when third-party antivirus is
//! registered, so it is reported as a medium-confidence configuration problem
//! rather than a malware verdict.

use async_trait::async_trait;
use serde::Serialize;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::eventlog::EventQuerySpec;
use tx_platform::net::{self, FirewallProfile};
use tx_platform::registry::{read_string, read_u32, HKLM};
use tx_platform::services::{self, ServiceInfo};
use tx_platform::system;

use crate::events;
use crate::util;

pub const ID: &str = "security";
pub const NAME: &str = "Security and Protection";

const CODE_DEFENDER_DISABLED: &str = "SEC-DEFENDER-DISABLED";
const CODE_DEFENDER_STOPPED: &str = "SEC-DEFENDER-STOPPED";
const CODE_REALTIME_OFF: &str = "SEC-REALTIME-OFF";
const CODE_FIREWALL_OFF: &str = "SEC-FIREWALL-OFF";
const CODE_UAC_OFF: &str = "SEC-UAC-DISABLED";
const CODE_SMB1: &str = "SEC-SMB1-ENABLED";
const CODE_SECURE_BOOT: &str = "SEC-SECUREBOOT-OFF";
const CODE_DEFENDER_EVENTS: &str = "SEC-DEFENDER-EVENTS";

const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const DEFENDER_SETTINGS: &str = r"SOFTWARE\Microsoft\Windows Defender";
const DEFENDER_REALTIME_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const DEFENDER_REALTIME_SETTINGS: &str =
    r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
const DEFENDER_SIGNATURES: &str = r"SOFTWARE\Microsoft\Windows Defender\Signature Updates";
const DEFENDER_FEATURES: &str = r"SOFTWARE\Microsoft\Windows Defender\Features";
const UAC_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const SMB_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const SMB_CLIENT_LEGACY: &str = r"SYSTEM\CurrentControlSet\Services\mrxsmb10";
const RDP_TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";

/// Defender detection/failure events worth reporting.
const DEFENDER_EVENT_IDS: [u32; 9] = [1006, 1007, 1008, 1009, 1015, 1116, 1117, 5001, 5007];

#[derive(Debug, Clone, Serialize)]
struct SecurityState {
    defender_service: Option<ServiceInfo>,
    defender_service_error: Option<String>,
    policy_disable_antispyware: Option<u32>,
    settings_disable_antispyware: Option<u32>,
    policy_disable_realtime: Option<u32>,
    settings_disable_realtime: Option<u32>,
    tamper_protection: Option<u32>,
    signature_version: Option<String>,
    signature_update_status: Option<u32>,
    firewall: Vec<FirewallProfile>,
    enable_lua: Option<u32>,
    smb1_server: Option<u32>,
    smb1_client_start: Option<u32>,
    rdp_deny_connections: Option<u32>,
    secure_boot: Option<bool>,
}

fn collect_state() -> SecurityState {
    let (defender_service, defender_service_error) = match services::query("WinDefend") {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err.to_string())),
    };
    let reg_u32 = |path: &str, value: &str| read_u32(HKLM, path, value).ok().flatten();
    let reg_string = |path: &str, value: &str| read_string(HKLM, path, value).ok().flatten();
    SecurityState {
        defender_service,
        defender_service_error,
        policy_disable_antispyware: reg_u32(DEFENDER_POLICY, "DisableAntiSpyware"),
        settings_disable_antispyware: reg_u32(DEFENDER_SETTINGS, "DisableAntiSpyware"),
        policy_disable_realtime: reg_u32(DEFENDER_REALTIME_POLICY, "DisableRealtimeMonitoring"),
        settings_disable_realtime: reg_u32(DEFENDER_REALTIME_SETTINGS, "DisableRealtimeMonitoring"),
        tamper_protection: reg_u32(DEFENDER_FEATURES, "TamperProtection"),
        signature_version: reg_string(DEFENDER_SIGNATURES, "SignatureVersion"),
        signature_update_status: reg_u32(DEFENDER_SIGNATURES, "SignatureUpdateStatus"),
        firewall: net::firewall_profiles(),
        enable_lua: reg_u32(UAC_KEY, "EnableLUA"),
        smb1_server: reg_u32(SMB_SERVER, "SMB1"),
        smb1_client_start: reg_u32(SMB_CLIENT_LEGACY, "Start"),
        rdp_deny_connections: reg_u32(RDP_TERMINAL_SERVER, "fDenyTSConnections"),
        secure_boot: system::os_info().secure_boot,
    }
}

pub struct SecurityTroubleshooter;

#[async_trait]
impl Troubleshooter for SecurityTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks Defender, firewall profiles, UAC, Secure Boot, SMB1 and recent protection events."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Security
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn enabled_flag(value: Option<u32>) -> bool {
    value == Some(1)
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Configuration state (services, registry, firewall).
    scope.step("Reading protection configuration");
    let started = Instant::now();
    let state: SecurityState = util::call("security state", Duration::from_secs(15), collect_state)
        .await
        .unwrap_or_else(|err| {
            scope.error(format!("security configuration could not be read: {err}"));
            SecurityState {
                defender_service: None,
                defender_service_error: Some(err.to_string()),
                policy_disable_antispyware: None,
                settings_disable_antispyware: None,
                policy_disable_realtime: None,
                settings_disable_realtime: None,
                tamper_protection: None,
                signature_version: None,
                signature_update_status: None,
                firewall: Vec::new(),
                enable_lua: None,
                smb1_server: None,
                smb1_client_start: None,
                rdp_deny_connections: None,
                secure_boot: None,
            }
        });
    let evidence = scope.evidence(
        "Security Center, Service Control Manager, registry",
        "security_state",
        "Defender, firewall, UAC, Secure Boot and SMB configuration",
        &state,
    );

    let defender_disabled = state
        .defender_service
        .as_ref()
        .map(|info| info.is_disabled())
        .unwrap_or(false)
        || enabled_flag(state.policy_disable_antispyware)
        || enabled_flag(state.settings_disable_antispyware);
    let defender_running = state
        .defender_service
        .as_ref()
        .map(|info| info.is_running())
        .unwrap_or(false);
    let realtime_off = enabled_flag(state.policy_disable_realtime)
        || enabled_flag(state.settings_disable_realtime);
    let firewall_off: Vec<&FirewallProfile> = state
        .firewall
        .iter()
        .filter(|profile| profile.enabled == Some(false))
        .collect();
    let public_firewall_off = firewall_off
        .iter()
        .any(|profile| profile.profile == "Public");

    util::record(
        &mut scope,
        "security-defender",
        "Microsoft Defender",
        if defender_disabled || realtime_off {
            CheckStatus::Failed
        } else if !defender_running {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        match &state.defender_service {
            Some(info) => format!(
                "WinDefend is {} ({}); real-time protection {}; signatures {}",
                info.state,
                info.start_type,
                if realtime_off {
                    "disabled"
                } else {
                    "not reported as disabled"
                },
                state
                    .signature_version
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string())
            ),
            None => format!(
                "WinDefend could not be queried: {}",
                state.defender_service_error.clone().unwrap_or_default()
            ),
        },
        started,
        vec![evidence],
    );

    util::record(
        &mut scope,
        "security-firewall",
        "Firewall",
        if public_firewall_off {
            CheckStatus::Failed
        } else if !firewall_off.is_empty() {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        state
            .firewall
            .iter()
            .map(|profile| {
                format!(
                    "{}: {}",
                    profile.profile,
                    match profile.enabled {
                        Some(true) => "enabled",
                        Some(false) => "disabled",
                        None => "unknown",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
        started,
        vec![evidence],
    );

    util::record(
        &mut scope,
        "security-baseline",
        "Security baseline",
        if state.enable_lua == Some(0) || state.smb1_server == Some(1) {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        format!(
            "UAC EnableLUA={:?}; SMB1 server={:?}; SMB1 client start={:?}; Secure Boot={:?}",
            state.enable_lua, state.smb1_server, state.smb1_client_start, state.secure_boot
        ),
        started,
        vec![evidence],
    );

    // 2. Defender events.
    let defender_events = if ctx.config.collect_event_logs {
        let specs = vec![EventQuerySpec::new(
            "Microsoft-Windows-Windows Defender/Operational".to_string(),
            DEFENDER_EVENT_IDS.to_vec(),
            ctx.config.event_lookback_hours,
        )
        .max(ctx.config.max_events_per_query)
        .level_max(3)];
        Some(
            events::collect(
                &mut scope,
                "defender events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if defender_disabled || realtime_off {
        scope.add_finding(
            FindingDraft::new(
                CODE_DEFENDER_DISABLED,
                "Microsoft Defender protection is disabled",
                format!(
                    "Defender configuration reports disabled components (service disabled: {}, policy DisableAntiSpyware: {:?}, policy DisableRealtimeMonitoring: {:?}, settings DisableRealtimeMonitoring: {:?}).",
                    state
                        .defender_service
                        .as_ref()
                        .map(|info| info.is_disabled())
                        .unwrap_or(false),
                    state.policy_disable_antispyware,
                    state.policy_disable_realtime,
                    state.settings_disable_realtime
                ),
                Subsystem::Security,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager and Windows Defender registry configuration")
            .evidence(&[evidence])
            .cause("Third-party antivirus, a privacy tool, malware, or a deliberate policy")
            .admin(true)
            .action(RecommendedAction::manual(
                "Review Defender settings",
                "Open Windows Security > Virus & threat protection. If another antivirus is installed, confirm it is active and up to date; otherwise re-enable Defender (Manage settings / Services).",
            )),
        );
    } else if !defender_running {
        scope.add_finding(
            FindingDraft::new(
                CODE_DEFENDER_STOPPED,
                "Microsoft Defender service is not running",
                format!(
                    "WinDefend is {}. Real-time scanning may be handled by another antivirus.",
                    state
                        .defender_service
                        .as_ref()
                        .map(|info| info.state.clone())
                        .unwrap_or_else(|| "unavailable".to_string())
                ),
                Subsystem::Security,
                Severity::Medium,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for WinDefend")
            .evidence(&[evidence])
            .admin(true)
            .action(RecommendedAction::manual(
                "Check registered antivirus",
                "Open Windows Security to see which antivirus is active; start WinDefend only if none is.",
            )),
        );
    }

    if realtime_off {
        scope.add_finding(
            FindingDraft::new(
                CODE_REALTIME_OFF,
                "Defender real-time protection is turned off",
                "The registry reports DisableRealtimeMonitoring=1, so files are not scanned as they are used.",
                Subsystem::Security,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("DisableRealtimeMonitoring registry values")
            .evidence(&[evidence])
            .cause("Policy, third-party antivirus, or tampering")
            .admin(true)
            .action(RecommendedAction::manual(
                "Turn real-time protection back on",
                "Windows Security > Virus & threat protection > Manage settings > Real-time protection.",
            )),
        );
    }

    for profile in firewall_off.iter().take(3) {
        scope.add_finding(
            FindingDraft::new(
                CODE_FIREWALL_OFF,
                format!("Windows Firewall is disabled for the {} profile", profile.profile),
                "Inbound traffic is no longer filtered for this profile, which increases exposure on untrusted networks.",
                Subsystem::Security,
                if profile.profile == "Public" {
                    Severity::High
                } else {
                    Severity::Medium
                },
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM firewall profile EnableFirewall registry value")
            .evidence(&[evidence])
            .cause("Third-party firewall or deliberate configuration")
            .admin(true)
            .action(RecommendedAction::manual(
                "Re-enable Windows Firewall",
                "Windows Security > Firewall & network protection, or 'Set-NetFirewallProfile -All -Enabled True' as administrator (unless a third-party firewall is active).",
            )),
        );
    }

    if state.enable_lua == Some(0) {
        scope.add_finding(
            FindingDraft::new(
                CODE_UAC_OFF,
                "User Account Control is disabled",
                "EnableLUA=0 turns off UAC, so every process runs with the full user token and admin actions are not prompted.",
                Subsystem::Security,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA")
            .evidence(&[evidence])
            .admin(true)
            .action(RecommendedAction::manual(
                "Re-enable UAC",
                "Set EnableLUA=1 in Registry Editor or via Group Policy, then restart.",
            )),
        );
    }

    if state.smb1_server == Some(1) {
        scope.add_finding(
            FindingDraft::new(
                CODE_SMB1,
                "SMBv1 server is enabled",
                "SMBv1 is an obsolete protocol with known vulnerabilities (for example WannaCry). It is only needed by very old devices.",
                Subsystem::Security,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\SMB1")
            .evidence(&[evidence])
            .admin(true)
            .action(RecommendedAction::manual(
                "Disable SMBv1",
                "Control Panel > Programs > Turn Windows features on or off > uncheck SMB 1.0/CIFS File Sharing Support, or 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'.",
            )),
        );
    }

    if state.secure_boot == Some(false) {
        scope.add_finding(
            FindingDraft::new(
                CODE_SECURE_BOOT,
                "Secure Boot is not active",
                "Firmware reports Secure Boot as disabled. This is expected on legacy BIOS or some dual-boot machines, but it weakens boot-time protection.",
                Subsystem::Security,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("UEFI Secure Boot state from the firmware")
            .evidence(&[evidence])
            .action(RecommendedAction::manual(
                "Review firmware settings",
                "If your machine supports UEFI, enable Secure Boot in firmware settings; otherwise ignore this.",
            )),
        );
    }

    if let Some(events) = &defender_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent Defender events: {}", events.summary(5)));
            let detections = problems
                .iter()
                .filter(|event| matches!(event.event_id, 1116 | 1117 | 1006 | 1007))
                .count();
            if detections > 0 {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_DEFENDER_EVENTS,
                        "Defender recorded threat detections",
                        format!(
                            "{detections} detection event(s) and {} other warning/error events in the last {} hours were recorded by Microsoft Defender.",
                            problems.len().saturating_sub(detections),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Security,
                        Severity::High,
                        Confidence::Confirmed,
                    )
                    .troubleshooter(ID)
                    .detection("Microsoft-Windows-Windows Defender/Operational")
                    .evidence(&[events.evidence_id])
                    .action(RecommendedAction::manual(
                        "Review detections in Windows Security",
                        "Open Windows Security > Protection history, inspect each detection and act on it.",
                    )),
                );
            }
        }
    }

    if let Some(deny) = state.rdp_deny_connections {
        scope.note(format!(
            "Remote Desktop is {} (fDenyTSConnections={deny}).",
            if deny == 0 { "enabled" } else { "disabled" }
        ));
    }
    if state.signature_update_status.unwrap_or(0) != 0 {
        scope.note(format!(
            "Defender signature update status is {:?}; signatures may be stale (version {}).",
            state.signature_update_status,
            state
                .signature_version
                .clone()
                .unwrap_or_else(|| "unknown".to_string())
        ));
    }
    if state.tamper_protection.is_some() {
        scope.note(format!(
            "Defender tamper protection value: {:?}",
            state.tamper_protection
        ));
    }

    Ok(scope.finish(ID, NAME))
}
