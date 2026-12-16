//! Devices troubleshooter using SetupAPI and the Configuration Manager.
//!
//! Every present device with a non-zero problem code is reported with its
//! class, instance ID and driver information. Error events are supplementary:
//! they only become a finding when the device tree itself reports a problem.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::devices::{self, DeviceInfo};
use tx_platform::eventlog::{EventQuerySpec, CHANNEL_DEVICE, CHANNEL_SYSTEM};
use tx_platform::system;

use crate::events;
use crate::util;

pub const ID: &str = "devices";
pub const NAME: &str = "Devices and Drivers";

const CODE_ENUMERATION: &str = "DEVICES-ENUMERATION-FAILED";
const CODE_DEVICE_PROBLEM: &str = "DEVICES-PROBLEM-CODE";
const CODE_NEEDS_RESTART: &str = "DEVICES-RESTART-REQUIRED";
const CODE_EVENTS: &str = "DEVICES-PNP-ERROR-EVENTS";

pub struct DevicesTroubleshooter;

#[async_trait]
impl Troubleshooter for DevicesTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Enumerates present devices and reports Configuration Manager problem codes and PnP errors."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Devices
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn device_line(device: &DeviceInfo) -> String {
    format!(
        "{} [{}] code {} ({})",
        devices::friendly_or_desc(device),
        device.class,
        device.problem_code,
        device.problem_label
    )
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Present devices and their problem codes.
    scope.step("Enumerating present devices");
    let started = Instant::now();
    let all: Vec<DeviceInfo> = match util::call("device enumeration", Duration::from_secs(30), {
        devices::enumerate_present
    })
    .await
    {
        Ok(Ok(list)) => list,
        Ok(Err(err)) => {
            scope.error(format!("devices could not be enumerated: {err}"));
            scope.add_finding(
                FindingDraft::new(
                    CODE_ENUMERATION,
                    "Device tree could not be enumerated",
                    format!("SetupAPI returned an error: {err}"),
                    Subsystem::Devices,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("SetupDiGetClassDevs / SetupDiEnumDeviceInfo"),
            );
            return Ok(scope.finish(ID, NAME));
        }
        Err(err) => {
            scope.error(format!("device enumeration failed to run: {err}"));
            scope.add_finding(
                FindingDraft::new(
                    CODE_ENUMERATION,
                    "Device tree could not be enumerated",
                    format!("The device probe did not complete: {err}"),
                    Subsystem::Devices,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("SetupDiGetClassDevs / SetupDiEnumDeviceInfo"),
            );
            return Ok(scope.finish(ID, NAME));
        }
    };

    let problems: Vec<&DeviceInfo> = all.iter().filter(|device| device.has_problem).collect();
    let restart_required: Vec<&DeviceInfo> = problems
        .iter()
        .copied()
        .filter(|device| device.problem_code == 14)
        .collect();
    let others: Vec<&DeviceInfo> = problems
        .iter()
        .copied()
        .filter(|device| device.problem_code != 14)
        .collect();

    let evidence = scope.evidence(
        "Configuration Manager",
        "device_tree",
        "Present devices with problem codes, drivers and instance IDs",
        &problems,
    );
    util::record(
        &mut scope,
        "devices-enumeration",
        "Device tree",
        if problems.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if problems.is_empty() {
            format!("{} present devices, none reports a problem code", all.len())
        } else {
            format!(
                "{} present devices, {} with a problem code: {}",
                all.len(),
                problems.len(),
                problems
                    .iter()
                    .take(6)
                    .map(|device| device_line(device))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        },
        started,
        vec![evidence],
    );

    // 2. Pending reboot (drivers and servicing often need one).
    let started = Instant::now();
    let reboot = util::call(
        "reboot markers",
        Duration::from_secs(5),
        system::reboot_status,
    )
    .await
    .unwrap_or_else(|err| {
        scope.error(format!("reboot markers could not be read: {err}"));
        system::RebootStatus {
            pending: false,
            markers: Vec::new(),
        }
    });
    let reboot_evidence = scope.evidence(
        "Registry reboot markers",
        "device_reboot",
        "Pending reboot markers relevant to driver installation",
        &reboot.markers,
    );
    util::record(
        &mut scope,
        "devices-reboot",
        "Pending restart",
        if reboot.pending {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        if reboot.pending {
            format!(
                "A restart is pending: {}",
                reboot
                    .markers
                    .iter()
                    .filter(|marker| marker.present)
                    .map(|marker| marker.description.clone())
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        } else {
            "No pending restart marker was found".to_string()
        },
        started,
        vec![reboot_evidence],
    );

    // 3. PnP error events.
    let mut pnp_events = None;
    if ctx.config.collect_event_logs {
        let specs = vec![
            EventQuerySpec::new(
                CHANNEL_DEVICE.to_string(),
                Vec::new(),
                ctx.config.event_lookback_hours,
            )
            .max(ctx.config.max_events_per_query)
            .level_max(3),
            EventQuerySpec::new(
                CHANNEL_SYSTEM.to_string(),
                Vec::new(),
                ctx.config.event_lookback_hours,
            )
            .provider("Microsoft-Windows-Kernel-PnP")
            .max(ctx.config.max_events_per_query)
            .level_max(3),
        ];
        pnp_events = Some(
            events::collect(
                &mut scope,
                "device PnP events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        );
    }

    // Findings.
    for device in others.iter().take(10) {
        let disabled = device.problem_code == 22;
        scope.add_finding(
            FindingDraft::new(
                CODE_DEVICE_PROBLEM,
                format!("Device problem: {}", devices::friendly_or_desc(device)),
                format!(
                    "{} reports problem code {} ({}). Class {}, driver {} {}.",
                    device.instance_id,
                    device.problem_code,
                    device.problem_label,
                    device.class,
                    device.driver_provider.clone().unwrap_or_else(|| "unknown".to_string()),
                    device.driver_version.clone().unwrap_or_default()
                ),
                Subsystem::Devices,
                if disabled { Severity::Medium } else { Severity::High },
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configuration Manager device status via SetupDiGetDeviceRegistryPropertyW")
            .evidence(&[evidence])
            .cause(device.problem_label.clone())
            .action(RecommendedAction::manual(
                if disabled {
                    "Enable the device"
                } else {
                    "Update or reinstall the driver"
                },
                if disabled {
                    "Open Device Manager, open the device and choose 'Enable device'."
                } else {
                    "Open Device Manager, update the driver, or uninstall the device and scan for hardware changes."
                },
            )),
        );
    }

    if !restart_required.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NEEDS_RESTART,
                "Devices are waiting for a restart",
                format!(
                    "{} device(s) report code 14 (restart required): {}.",
                    restart_required.len(),
                    restart_required
                        .iter()
                        .take(6)
                        .map(|device| devices::friendly_or_desc(device))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Subsystem::Devices,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configuration Manager problem code 14")
            .evidence(&[evidence])
            .cause("A driver installation or update completed but needs a restart")
            .action(RecommendedAction::manual(
                "Restart Windows",
                "Save your work and restart so the pending driver changes can complete.",
            )),
        );
    }

    if let Some(events) = &pnp_events {
        let problems_events = events.problem_events();
        if !problems_events.is_empty() {
            scope.note(format!("Recent device events: {}", events.summary(5)));
            if !others.is_empty() {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Recent Plug and Play errors",
                        format!(
                            "{} device configuration warning/error events were recorded in the last {} hours.",
                            problems_events.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Devices,
                        Severity::Low,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("Microsoft-Windows-Kernel-PnP/Configuration and System logs")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_DEVICE_PROBLEM]),
                );
            }
        }
    }

    if reboot.pending && restart_required.is_empty() {
        scope.note(
            "A restart is pending, but no present device reports problem code 14. The marker may come from servicing or an application install.",
        );
    }

    Ok(scope.finish(ID, NAME))
}
