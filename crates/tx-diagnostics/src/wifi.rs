//! Wi-Fi troubleshooter using the native WLAN API.
//!
//! The module reports the radio state, association state, signal quality and
//! the cached visible-network list. It never triggers a scan that would change
//! radio behaviour, and it never reads or stores Wi-Fi keys.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::services;
use tx_platform::wlan::{self, AvailableNetwork, RadioState, WlanInterface};

use crate::events;
use crate::util;

pub const ID: &str = "wifi";
pub const NAME: &str = "Wi-Fi";

const CODE_SERVICE_STOPPED: &str = "WIFI-SERVICE-STOPPED";
const CODE_RADIO_OFF: &str = "WIFI-RADIO-OFF";
const CODE_DISCONNECTED: &str = "WIFI-DISCONNECTED";
const CODE_WEAK_SIGNAL: &str = "WIFI-WEAK-SIGNAL";
const CODE_OPEN_NETWORK: &str = "WIFI-OPEN-NETWORK";
const CODE_NO_VISIBLE: &str = "WIFI-NO-VISIBLE-NETWORKS";
const CODE_NO_PROFILE: &str = "WIFI-NO-SAVED-NETWORK";
const CODE_EVENTS: &str = "WIFI-RECENT-ERROR-EVENTS";

pub struct WifiTroubleshooter;

#[async_trait]
impl Troubleshooter for WifiTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks the WLAN service, radio state, association, signal quality and saved network availability."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Wifi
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

    // 1. WLAN service.
    scope.step("Checking the WLAN AutoConfig service");
    let started = Instant::now();
    let service = util::call("WLAN service", Duration::from_secs(5), || {
        services::query("WlanSvc")
    })
    .await;
    let service_ok = service
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(|info| info.is_running())
        .unwrap_or(false);
    let service_value = match &service {
        Ok(Ok(info)) => serde_json::json!({
            "state": info.state,
            "start_type": info.start_type,
            "running": info.is_running(),
        }),
        Ok(Err(err)) => serde_json::json!({ "error": err.to_string() }),
        Err(err) => serde_json::json!({ "error": err.to_string() }),
    };
    let service_evidence = scope.evidence(
        "Service Control Manager",
        "wlan_service",
        "State of the WlanSvc service",
        &service_value,
    );
    util::record(
        &mut scope,
        "wlan-service",
        "WLAN AutoConfig service",
        if service_ok {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        match &service {
            Ok(Ok(info)) => format!("WlanSvc is {} ({})", info.state, info.start_type),
            Ok(Err(err)) => format!("WlanSvc could not be queried: {err}"),
            Err(err) => format!("WlanSvc query failed: {err}"),
        },
        started,
        vec![service_evidence],
    );

    // 2. Interfaces.
    scope.step("Enumerating wireless interfaces");
    let started = Instant::now();
    let interfaces = util::call("WLAN interfaces", Duration::from_secs(10), wlan::interfaces).await;
    let interfaces: Vec<WlanInterface> = match interfaces {
        Ok(Ok(list)) => list,
        Ok(Err(err)) => {
            scope.error(format!(
                "wireless interfaces could not be enumerated: {err}"
            ));
            Vec::new()
        }
        Err(err) => {
            scope.error(format!(
                "wireless interfaces could not be enumerated: {err}"
            ));
            Vec::new()
        }
    };
    let interface_evidence = scope.evidence(
        "WLAN API",
        "wlan_interfaces",
        "Wireless interface state and association",
        &interfaces,
    );
    util::record(
        &mut scope,
        "wlan-interfaces",
        "Wireless interfaces",
        if interfaces.is_empty() {
            CheckStatus::Skipped
        } else {
            CheckStatus::Passed
        },
        if interfaces.is_empty() {
            "No wireless interface is present".to_string()
        } else {
            interfaces
                .iter()
                .map(wlan::interface_summary)
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![interface_evidence],
    );

    // 3. Radio state and visible networks per interface.
    let radio_started = Instant::now();
    let mut radios: Vec<(String, Vec<RadioState>)> = Vec::new();
    let mut networks: Vec<(String, Vec<AvailableNetwork>)> = Vec::new();
    for interface in &interfaces {
        if let Ok(states) = util::call("WLAN radio state", Duration::from_secs(5), {
            let guid = interface.guid.clone();
            move || wlan::radio_state(&guid)
        })
        .await
        {
            match states {
                Ok(states) => radios.push((interface.guid.clone(), states)),
                Err(err) => scope.error(format!(
                    "radio state for {} could not be read: {err}",
                    interface.description
                )),
            }
        }
        if let Ok(result) = util::call("WLAN network list", Duration::from_secs(10), {
            let guid = interface.guid.clone();
            move || wlan::available_networks(&guid)
        })
        .await
        {
            match result {
                Ok(list) => networks.push((interface.guid.clone(), list)),
                Err(err) => scope.error(format!(
                    "visible networks for {} could not be read: {err}",
                    interface.description
                )),
            }
        }
    }
    let radio_evidence = scope.evidence(
        "WLAN API",
        "wlan_radio_state",
        "Software and hardware radio state per interface",
        &radios,
    );
    let network_evidence = scope.evidence(
        "WLAN API",
        "wlan_visible_networks",
        "Cached visible networks (SSID, signal, security, profile presence)",
        &networks,
    );

    let radio_off: Vec<&(String, Vec<RadioState>)> = radios
        .iter()
        .filter(|(_, states)| {
            !states.is_empty()
                && states
                    .iter()
                    .any(|state| !state.software_radio_on || !state.hardware_radio_on)
        })
        .collect();
    util::record(
        &mut scope,
        "wlan-radio",
        "Wireless radio",
        if radios.is_empty() {
            CheckStatus::Skipped
        } else if radio_off.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if radios.is_empty() {
            "Radio state is unavailable".to_string()
        } else {
            radios
                .iter()
                .flat_map(|(_, states)| states.iter())
                .map(|state| {
                    format!(
                        "phy {} software={} hardware={}",
                        state.phy_index, state.software_radio_on, state.hardware_radio_on
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        },
        radio_started,
        vec![radio_evidence],
    );

    let connected: Vec<&WlanInterface> = interfaces
        .iter()
        .filter(|interface| interface.state_code == 1)
        .collect();
    let visible_total: usize = networks.iter().map(|(_, list)| list.len()).sum();
    util::record(
        &mut scope,
        "wlan-visible-networks",
        "Visible networks",
        if networks.is_empty() {
            CheckStatus::Skipped
        } else if visible_total == 0 {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        format!(
            "{} visible networks across {} interfaces; connected={}",
            visible_total,
            networks.len(),
            connected.len()
        ),
        started,
        vec![network_evidence],
    );

    // 4. Event log.
    let events = if ctx.config.collect_event_logs {
        let specs = vec![events::spec(
            tx_platform::eventlog::CHANNEL_WLAN,
            None,
            ctx.config.event_lookback_hours,
            ctx.config.max_events_per_query,
        )];
        Some(
            events::collect(
                &mut scope,
                "wifi error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if !service_ok && !interfaces.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVICE_STOPPED,
                "WLAN AutoConfig service is not running",
                "Wireless interfaces exist but WlanSvc is stopped, so Windows cannot manage associations.",
                Subsystem::Wifi,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for WlanSvc")
            .evidence(&[service_evidence])
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    "Start the WLAN AutoConfig service",
                    "Starts WlanSvc and verifies it reaches the running state.",
                )
                .admin()
                .target("WlanSvc"),
            ),
        );
    }

    if !radio_off.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_RADIO_OFF,
                "Wi-Fi radio is turned off",
                "At least one wireless radio reports either the software or hardware radio switch as off.",
                Subsystem::Wifi,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("WlanQueryInterface radio state")
            .cause("Airplane mode, a hardware switch, or the Windows Wi-Fi toggle")
            .evidence(&[radio_evidence])
            .action(RecommendedAction::manual(
                "Turn the Wi-Fi radio on",
                "Use the Windows Wi-Fi toggle, the keyboard function key, or the hardware switch, and disable Airplane mode.",
            )),
        );
    } else if !interfaces.is_empty() && connected.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_DISCONNECTED,
                "Wireless interface is not connected",
                "A wireless interface is present and its radio is on, but it is not associated with a network.",
                Subsystem::Wifi,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("WLAN interface association state")
            .evidence(&[interface_evidence])
            .action(RecommendedAction::manual(
                "Connect to a wireless network",
                "Select a network in the Wi-Fi flyout and reconnect.",
            )),
        );
    }

    for interface in &connected {
        if let Some(quality) = interface.signal_quality {
            if quality < 30 {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_WEAK_SIGNAL,
                        "Weak Wi-Fi signal",
                        format!(
                            "{} reports {}% signal quality while connected to {:?}.",
                            interface.description, quality, interface.connected_ssid
                        ),
                        Subsystem::Wifi,
                        Severity::Medium,
                        Confidence::Confirmed,
                    )
                    .troubleshooter(ID)
                    .detection("WLAN connection attributes (signal quality)")
                    .cause("Distance from the access point, interference, or a bad antenna")
                    .evidence(&[interface_evidence])
                    .action(RecommendedAction::manual(
                        "Move closer or change band",
                        "Reduce distance/obstacles, or prefer the 5 GHz band when available.",
                    )),
                );
            }
        }
        if interface.security_enabled == Some(false) {
            scope.add_finding(
                FindingDraft::new(
                    CODE_OPEN_NETWORK,
                    "Connected to an open wireless network",
                    format!(
                        "The connection to {:?} does not use link-layer security.",
                        interface.connected_ssid
                    ),
                    Subsystem::Wifi,
                    Severity::Low,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("WLAN security attributes")
                .evidence(&[interface_evidence])
                .action(RecommendedAction::manual(
                    "Prefer a secured network",
                    "Open networks expose traffic to nearby observers; use WPA2/WPA3 where possible.",
                )),
            );
        }
    }

    if !interfaces.is_empty() && connected.is_empty() && visible_total == 0 {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_VISIBLE,
                "No wireless networks are visible",
                "The radio is on but the adapter reports no visible network. The access point may be out of range or the radio is not scanning.",
                Subsystem::Wifi,
                Severity::Medium,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("WLAN available network list")
            .evidence(&[network_evidence])
            .action(RecommendedAction::manual(
                "Move closer to the access point",
                "Verify the router is broadcasting and that the machine is within range.",
            )),
        );
    } else if !interfaces.is_empty() && connected.is_empty() && visible_total > 0 {
        let has_profile = networks
            .iter()
            .flat_map(|(_, list)| list.iter())
            .any(|network| network.has_profile);
        if !has_profile {
            scope.add_finding(
                FindingDraft::new(
                    CODE_NO_PROFILE,
                    "No saved profile matches visible networks",
                    "Visible networks exist but none has a saved profile, so Windows cannot reconnect automatically.",
                    Subsystem::Wifi,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("WLAN available network list profile flags")
                .evidence(&[network_evidence])
                .action(RecommendedAction::manual(
                    "Connect and save the network",
                    "Select the network and enter its credentials; Windows will save the profile.",
                )),
            );
        }
    }

    if let Some(events) = &events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent WLAN events: {}", events.summary(5)));
            // Failed connection attempts are normal while roaming, so events
            // only corroborate a fault when the adapter is actually unable to
            // connect. A healthy association stays a note.
            if !interfaces.is_empty() && connected.is_empty() {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Recent WLAN AutoConfig error events",
                        format!(
                            "{} warning/error events were recorded by WLAN AutoConfig in the last {} hours.",
                            problems.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Wifi,
                        Severity::Medium,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("Microsoft-Windows-WLAN-AutoConfig/Operational")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_RADIO_OFF, CODE_DISCONNECTED]),
                );
            }
        }
    }

    if interfaces.is_empty() {
        scope.note("No wireless adapter is installed; Wi-Fi diagnostics are limited to confirming that fact.");
    }

    Ok(scope.finish(ID, NAME))
}
