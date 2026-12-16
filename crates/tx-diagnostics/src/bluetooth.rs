//! Bluetooth troubleshooter.
//!
//! Uses the native Bluetooth API plus Configuration Manager device health.
//! Discovery/inquiry is never started; only already-known devices and the
//! radio's own state are inspected.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::bluetooth::{self, BluetoothDevice, BluetoothRadio};
use tx_platform::devices::{self, DeviceInfo};
use tx_platform::services;

use crate::events;
use crate::util;

pub const ID: &str = "bluetooth";
pub const NAME: &str = "Bluetooth";

const CODE_SERVICE_STOPPED: &str = "BT-SUPPORT-SERVICE-STOPPED";
const CODE_RADIO_ERROR: &str = "BT-RADIO-QUERY-FAILED";
const CODE_DEVICE_PROBLEM: &str = "BT-DEVICE-PROBLEM";
const CODE_EVENTS: &str = "BT-RECENT-ERROR-EVENTS";

pub struct BluetoothTroubleshooter;

#[async_trait]
impl Troubleshooter for BluetoothTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks Bluetooth radios, paired devices, the support service and PnP device health without starting discovery."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Bluetooth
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

    // 1. Support service.
    scope.step("Checking the Bluetooth support service");
    let started = Instant::now();
    let service = util::call("bluetooth service", Duration::from_secs(5), || {
        services::query("bthserv")
    })
    .await;
    let service_running = service
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(|info| info.is_running())
        .unwrap_or(false);
    let service_evidence = scope.evidence(
        "Service Control Manager",
        "bluetooth_service",
        "State of the bthserv service",
        &match &service {
            Ok(Ok(info)) => serde_json::json!({
                "state": info.state,
                "start_type": info.start_type,
                "running": info.is_running(),
            }),
            Ok(Err(err)) => serde_json::json!({ "error": err.to_string() }),
            Err(err) => serde_json::json!({ "error": err.to_string() }),
        },
    );
    util::record(
        &mut scope,
        "bt-service",
        "Bluetooth support service",
        if service_running {
            CheckStatus::Passed
        } else {
            CheckStatus::Warning
        },
        match &service {
            Ok(Ok(info)) => format!("bthserv is {} ({})", info.state, info.start_type),
            Ok(Err(err)) => format!("bthserv could not be queried: {err}"),
            Err(err) => format!("bthserv query failed: {err}"),
        },
        started,
        vec![service_evidence],
    );

    // 2. Radios.
    scope.step("Enumerating Bluetooth radios");
    let started = Instant::now();
    let radio_result = util::call(
        "bluetooth radios",
        Duration::from_secs(10),
        bluetooth::radios,
    )
    .await;
    let (radios, radio_error): (Vec<BluetoothRadio>, Option<String>) = match radio_result {
        Ok(Ok(radios)) => (radios, None),
        Ok(Err(err)) => {
            scope.error(format!("Bluetooth radio enumeration failed: {err}"));
            (Vec::new(), Some(err.to_string()))
        }
        Err(err) => {
            scope.error(format!("Bluetooth radio enumeration failed to run: {err}"));
            (Vec::new(), Some(err.to_string()))
        }
    };
    let radio_evidence = scope.evidence(
        "Bluetooth API",
        "bluetooth_radios",
        "Local radios and their address/manufacturer",
        &radios,
    );
    util::record(
        &mut scope,
        "bt-radios",
        "Bluetooth radios",
        if radio_error.is_some() {
            CheckStatus::Error
        } else if radios.is_empty() {
            CheckStatus::Skipped
        } else {
            CheckStatus::Passed
        },
        match &radio_error {
            Some(error) => format!("Radio enumeration failed: {error}"),
            None if radios.is_empty() => "No Bluetooth radio is present".to_string(),
            None => radios
                .iter()
                .map(|radio| {
                    format!(
                        "{} [{}] {}",
                        if radio.name.is_empty() {
                            "unnamed radio"
                        } else {
                            &radio.name
                        },
                        radio.address,
                        radio.manufacturer
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
        },
        started,
        vec![radio_evidence],
    );

    // 3. Known devices.
    scope.step("Reading known Bluetooth devices");
    let started = Instant::now();
    let known_devices: Vec<BluetoothDevice> = if radios.is_empty() {
        Vec::new()
    } else {
        match util::call(
            "bluetooth devices",
            Duration::from_secs(10),
            bluetooth::known_devices,
        )
        .await
        {
            Ok(Ok(devices)) => devices,
            Ok(Err(err)) => {
                scope.error(format!("known Bluetooth devices could not be read: {err}"));
                Vec::new()
            }
            Err(err) => {
                scope.error(format!("known Bluetooth device query failed to run: {err}"));
                Vec::new()
            }
        }
    };
    let device_evidence = scope.evidence(
        "Bluetooth API",
        "bluetooth_known_devices",
        "Paired/remembered/connected devices",
        &known_devices,
    );
    let connected = known_devices
        .iter()
        .filter(|device| device.connected)
        .count();
    util::record(
        &mut scope,
        "bt-devices",
        "Known Bluetooth devices",
        if radios.is_empty() {
            CheckStatus::Skipped
        } else {
            CheckStatus::Passed
        },
        format!(
            "{} known devices, {} connected",
            known_devices.len(),
            connected
        ),
        started,
        vec![device_evidence],
    );

    // 4. Bluetooth PnP devices.
    scope.step("Checking Bluetooth device health");
    let started = Instant::now();
    let bt_devices: Vec<DeviceInfo> =
        match util::call("bluetooth device class", Duration::from_secs(15), || {
            devices::devices_of_class("Bluetooth")
        })
        .await
        {
            Ok(Ok(devices)) => devices,
            Ok(Err(err)) => {
                scope.error(format!("Bluetooth devices could not be enumerated: {err}"));
                Vec::new()
            }
            Err(err) => {
                scope.error(format!("Bluetooth device enumeration failed to run: {err}"));
                Vec::new()
            }
        };
    let problem_devices: Vec<&DeviceInfo> = bt_devices
        .iter()
        .filter(|device| device.has_problem)
        .collect();
    let pnp_evidence = scope.evidence(
        "Configuration Manager",
        "bluetooth_devices",
        "Bluetooth class devices and problem codes",
        &bt_devices,
    );
    util::record(
        &mut scope,
        "bt-pnp-devices",
        "Bluetooth devices",
        if bt_devices.is_empty() {
            CheckStatus::Skipped
        } else if problem_devices.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if bt_devices.is_empty() {
            "No Bluetooth class device is present".to_string()
        } else {
            format!(
                "{} Bluetooth devices, {} with problem codes",
                bt_devices.len(),
                problem_devices.len()
            )
        },
        started,
        vec![pnp_evidence],
    );

    // 5. Event log.
    let events = if ctx.config.collect_event_logs {
        let specs = vec![
            events::spec(
                tx_platform::eventlog::CHANNEL_BLUETOOTH,
                None,
                ctx.config.event_lookback_hours,
                ctx.config.max_events_per_query,
            ),
            events::spec(
                tx_platform::eventlog::CHANNEL_SYSTEM,
                Some("BTHUSB"),
                ctx.config.event_lookback_hours,
                ctx.config.max_events_per_query,
            ),
        ];
        Some(
            events::collect(
                &mut scope,
                "bluetooth error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if let Some(error) = &radio_error {
        if !service_running {
            scope.add_finding(
                FindingDraft::new(
                    CODE_SERVICE_STOPPED,
                    "Bluetooth support service is not running",
                    "bthserv is stopped and the Bluetooth API cannot enumerate radios. The service is trigger-started by the API when hardware exists, so a persistent failure points at the service or driver.",
                    Subsystem::Bluetooth,
                    Severity::High,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("Service Control Manager + Bluetooth API")
                .evidence(&[service_evidence, radio_evidence])
                .admin(true)
                .action(
                    RecommendedAction::repair(
                        "service.start",
                        "Start the Bluetooth support service",
                        "Starts bthserv and verifies the resulting state.",
                    )
                    .admin()
                    .target("bthserv"),
                ),
            );
        } else {
            scope.add_finding(
                FindingDraft::new(
                    CODE_RADIO_ERROR,
                    "Bluetooth radios could not be queried",
                    format!("The Bluetooth API failed while bthserv is running: {error}"),
                    Subsystem::Bluetooth,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("BluetoothFindFirstRadio / BluetoothGetRadioInfo")
                .evidence(&[radio_evidence])
                .action(RecommendedAction::manual(
                    "Check the Bluetooth adapter in Device Manager",
                    "Verify the adapter has no error code and that its driver is current.",
                )),
            );
        }
    }

    for device in problem_devices.iter().take(5) {
        scope.add_finding(
            FindingDraft::new(
                CODE_DEVICE_PROBLEM,
                format!("Bluetooth device problem: {}", devices::friendly_or_desc(device)),
                format!(
                    "{} reports problem code {}: {}.",
                    devices::friendly_or_desc(device),
                    device.problem_code,
                    device.problem_label
                ),
                Subsystem::Bluetooth,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configuration Manager device status")
            .cause("Failed driver, disabled radio, or a device that needs to be re-paired")
            .evidence(&[pnp_evidence])
            .action(RecommendedAction::manual(
                "Re-pair or reinstall the device",
                "Remove the pairing, then pair again; if the adapter itself has an error code, update its driver.",
            )),
        );
    }

    if radios.is_empty() && radio_error.is_none() {
        scope.note("No Bluetooth radio is installed or enabled on this machine.");
    } else if !known_devices.is_empty() && connected == 0 {
        scope.note(format!(
            "{} paired/remembered devices are present, none currently connected. Bluetooth keeps pairings without an active link, so this is not itself a fault.",
            known_devices.len()
        ));
    }

    if let Some(events) = &events {
        let problems = events.problem_events();
        if !problems.is_empty()
            && (!service_running || radio_error.is_some() || !problem_devices.is_empty())
        {
            scope.note(format!("Recent Bluetooth events: {}", events.summary(5)));
            scope.add_finding(
                FindingDraft::new(
                    CODE_EVENTS,
                    "Recent Bluetooth error events",
                    format!(
                        "{} warning/error events were recorded by the Bluetooth stack in the last {} hours.",
                        problems.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::Bluetooth,
                    Severity::Low,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("Bluetooth and BTHUSB event channels")
                .evidence(&[events.evidence_id])
                .dependencies(&[CODE_SERVICE_STOPPED, CODE_DEVICE_PROBLEM, CODE_RADIO_ERROR]),
            );
        }
    }

    Ok(scope.finish(ID, NAME))
}
