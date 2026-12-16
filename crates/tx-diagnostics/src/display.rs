//! Display troubleshooter: adapters, monitors, current modes, display-class
//! devices and display driver timeout (TDR) events.
//!
//! Hybrid systems expose adapters that are intentionally inactive; those are
//! recorded as notes, while only the attached desktop and display-class device
//! problems produce findings.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::devices::{self, DeviceInfo};
use tx_platform::display::{self, DisplayAdapter};
use tx_platform::eventlog::{EventQuerySpec, CHANNEL_SYSTEM};

use crate::events;
use crate::util;

pub const ID: &str = "display";
pub const NAME: &str = "Display and Graphics";

const CODE_ENUMERATION: &str = "DISPLAY-ENUMERATION-FAILED";
const CODE_NO_ACTIVE: &str = "DISPLAY-NO-ACTIVE-ADAPTER";
const CODE_NO_PRIMARY_MODE: &str = "DISPLAY-NO-MODE";
const CODE_LOW_RESOLUTION: &str = "DISPLAY-LOW-RESOLUTION";
const CODE_DEVICE_PROBLEM: &str = "DISPLAY-DEVICE-PROBLEM";
const CODE_TDR: &str = "DISPLAY-DRIVER-RESET";
const CODE_EVENTS: &str = "DISPLAY-ERROR-EVENTS";

const TDR_EVENT_IDS: [u32; 3] = [4101, 4102, 4103];

pub struct DisplayTroubleshooter;

#[async_trait]
impl Troubleshooter for DisplayTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks display adapters and modes, monitor attachment, graphics driver problems and TDR events."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Display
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

    // 1. Adapters and modes.
    scope.step("Enumerating display adapters");
    let started = Instant::now();
    let adapters: Vec<DisplayAdapter> =
        match util::call("display adapters", Duration::from_secs(10), {
            display::adapters
        })
        .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(err)) => {
                scope.error(format!("display adapters could not be enumerated: {err}"));
                scope.add_finding(
                    FindingDraft::new(
                        CODE_ENUMERATION,
                        "Display adapters could not be enumerated",
                        format!("GDI returned an error: {err}"),
                        Subsystem::Display,
                        Severity::High,
                        Confidence::Confirmed,
                    )
                    .troubleshooter(ID)
                    .detection("EnumDisplayDevicesW"),
                );
                return Ok(scope.finish(ID, NAME));
            }
            Err(err) => {
                scope.error(format!("display enumeration failed to run: {err}"));
                scope.add_finding(
                    FindingDraft::new(
                        CODE_ENUMERATION,
                        "Display adapters could not be enumerated",
                        format!("The display probe did not complete: {err}"),
                        Subsystem::Display,
                        Severity::High,
                        Confidence::Confirmed,
                    )
                    .troubleshooter(ID)
                    .detection("EnumDisplayDevicesW"),
                );
                return Ok(scope.finish(ID, NAME));
            }
        };

    let attached: Vec<&DisplayAdapter> = adapters
        .iter()
        .filter(|adapter| adapter.attached_to_desktop && !adapter.mirroring_driver)
        .collect();
    let primary = display::primary_adapter(&adapters);
    let adapter_evidence = scope.evidence(
        "GDI display APIs",
        "display_adapters",
        "Adapters, current modes and attached monitors",
        &adapters,
    );
    util::record(
        &mut scope,
        "display-adapters",
        "Display adapters",
        if attached.is_empty() {
            CheckStatus::Failed
        } else {
            CheckStatus::Passed
        },
        if adapters.is_empty() {
            "No display adapter was enumerated".to_string()
        } else {
            adapters
                .iter()
                .map(display::adapter_summary)
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![adapter_evidence],
    );

    // 2. Current mode of the primary attached adapter.
    let started = Instant::now();
    let primary_mode = primary.and_then(|adapter| {
        adapter.width.zip(adapter.height).map(|(width, height)| {
            (
                adapter,
                width,
                height,
                adapter.refresh_hz,
                adapter.bits_per_pixel,
            )
        })
    });
    util::record(
        &mut scope,
        "display-mode",
        "Desktop mode",
        match primary_mode {
            Some((_, width, height, _, _)) if width < 1024 || height < 768 => CheckStatus::Warning,
            Some(_) => CheckStatus::Passed,
            None => CheckStatus::Warning,
        },
        match primary_mode {
            Some((adapter, width, height, refresh, bits)) => format!(
                "{}: {width}x{height}, {:?} bpp, {:?} Hz",
                adapter.description, bits, refresh
            ),
            None => "No attached adapter reports a current display mode".to_string(),
        },
        started,
        vec![adapter_evidence],
    );

    // 3. Display-class devices and drivers.
    scope.step("Checking display devices");
    let started = Instant::now();
    let display_devices: Vec<DeviceInfo> =
        match util::call("display devices", Duration::from_secs(15), || {
            devices::devices_of_class("DISPLAY")
        })
        .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(err)) => {
                scope.error(format!("display devices could not be enumerated: {err}"));
                Vec::new()
            }
            Err(err) => {
                scope.error(format!("display device enumeration failed to run: {err}"));
                Vec::new()
            }
        };
    let problem_devices: Vec<&DeviceInfo> = display_devices
        .iter()
        .filter(|device| device.has_problem)
        .collect();
    let device_evidence = scope.evidence(
        "Configuration Manager",
        "display_devices",
        "Display-class devices, drivers and problem codes",
        &display_devices,
    );
    util::record(
        &mut scope,
        "display-devices",
        "Display devices",
        if display_devices.is_empty() {
            CheckStatus::Skipped
        } else if problem_devices.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if display_devices.is_empty() {
            "No display-class device was enumerated".to_string()
        } else {
            format!(
                "{} display devices, {} with problem codes",
                display_devices.len(),
                problem_devices.len()
            )
        },
        started,
        vec![device_evidence],
    );

    // 4. Display driver and kernel display events.
    let mut display_events = None;
    let mut tdr_events = None;
    if ctx.config.collect_event_logs {
        let display_specs = vec![
            EventQuerySpec::new(
                CHANNEL_SYSTEM.to_string(),
                TDR_EVENT_IDS.to_vec(),
                ctx.config.event_lookback_hours,
            )
            .provider("Display")
            .max(ctx.config.max_events_per_query)
            .level_max(3),
            EventQuerySpec::new(
                CHANNEL_SYSTEM.to_string(),
                Vec::new(),
                ctx.config.event_lookback_hours,
            )
            .provider("Microsoft-Windows-DxgKrnl")
            .max(ctx.config.max_events_per_query)
            .level_max(3),
        ];
        display_events = Some(
            events::collect(
                &mut scope,
                "display error events",
                display_specs,
                Duration::from_secs(15),
            )
            .await?,
        );
        tdr_events = Some(
            events::collect(
                &mut scope,
                "display driver reset events",
                vec![EventQuerySpec::new(
                    CHANNEL_SYSTEM.to_string(),
                    TDR_EVENT_IDS.to_vec(),
                    ctx.config.event_lookback_hours,
                )
                .provider("Display")
                .max(ctx.config.max_events_per_query)
                .level_max(3)],
                Duration::from_secs(15),
            )
            .await?,
        );
    }

    // Findings.
    if attached.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_ACTIVE,
                "No display adapter is attached to the desktop",
                "Windows reports no adapter attached to the desktop. The graphics driver may not have started.",
                Subsystem::Display,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("DISPLAY_DEVICE_ATTACHED_TO_DESKTOP flag")
            .evidence(&[adapter_evidence])
            .cause("Graphics driver failure, disabled adapter, or a headless session")
            .action(RecommendedAction::manual(
                "Check the graphics driver",
                "Open Device Manager and inspect the display adapter; update or reinstall its driver, then restart.",
            )),
        );
    }

    if let Some((adapter, width, height, _, _)) = primary_mode {
        if width < 1024 || height < 768 {
            scope.add_finding(
                FindingDraft::new(
                    CODE_LOW_RESOLUTION,
                    "Desktop resolution is unusually low",
                    format!(
                        "{} is running at {width}x{height}. Text and applications may not fit.",
                        adapter.description
                    ),
                    Subsystem::Display,
                    Severity::Low,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("EnumDisplaySettingsW current mode")
                .evidence(&[adapter_evidence])
                .action(RecommendedAction::manual(
                    "Set a supported resolution",
                    "Open Settings > System > Display and choose a resolution the monitor reports as recommended.",
                )),
            );
        }
    } else if !attached.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_PRIMARY_MODE,
                "No current display mode is available",
                "An adapter is attached but EnumDisplaySettingsW returned no current mode.",
                Subsystem::Display,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("EnumDisplaySettingsW")
            .evidence(&[adapter_evidence]),
        );
    }

    for device in problem_devices.iter().take(6) {
        scope.add_finding(
            FindingDraft::new(
                CODE_DEVICE_PROBLEM,
                format!(
                    "Display device problem: {}",
                    devices::friendly_or_desc(device)
                ),
                format!(
                    "{} reports problem code {} ({}). Driver {} {}.",
                    device.instance_id,
                    device.problem_code,
                    device.problem_label,
                    device
                        .driver_provider
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string()),
                    device.driver_version.clone().unwrap_or_default()
                ),
                Subsystem::Display,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configuration Manager device status")
            .evidence(&[device_evidence])
            .cause(device.problem_label.clone())
            .action(RecommendedAction::manual(
                "Update or reinstall the graphics driver",
                "Use Device Manager or the GPU vendor's installer, then restart Windows.",
            )),
        );
    }

    if let Some(events) = &tdr_events {
        let resets = events.problem_events();
        if !resets.is_empty() {
            scope.note(format!(
                "Recent display driver resets: {}",
                events.summary(5)
            ));
            scope.add_finding(
                FindingDraft::new(
                    CODE_TDR,
                    "The display driver stopped responding and recovered",
                    format!(
                        "{} display driver timeout (TDR) event(s) were recorded in the last {} hours. The screen may have flashed or frozen briefly.",
                        resets.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::Display,
                    if resets.len() >= 3 { Severity::High } else { Severity::Medium },
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("System event log, provider 'Display', event 4101/4102/4103")
                .evidence(&[events.evidence_id])
                .cause("GPU driver hang, overheating, unstable overclock, or failing hardware")
                .action(RecommendedAction::manual(
                    "Update or roll back the graphics driver",
                    "Install the latest vendor driver (or the previous stable one), check temperatures, and remove GPU overclocks.",
                )),
            );
        }
    }

    if let Some(events) = &display_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent display events: {}", events.summary(5)));
            if problems.len() >= 3 && !problem_devices.is_empty() {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Recent graphics kernel errors",
                        format!(
                            "{} display/DxgKrnl warning or error events were recorded in the last {} hours.",
                            problems.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Display,
                        Severity::Low,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("System event log, providers 'Display' and 'Microsoft-Windows-DxgKrnl'")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_TDR, CODE_DEVICE_PROBLEM]),
                );
            }
        }
    }

    let inactive: Vec<&DisplayAdapter> = adapters
        .iter()
        .filter(|adapter| !adapter.attached_to_desktop && !adapter.mirroring_driver)
        .collect();
    if !inactive.is_empty() {
        scope.note(format!(
            "{} adapter(s) are present but not attached to the desktop (normal for hybrid graphics): {}",
            inactive.len(),
            inactive
                .iter()
                .map(|adapter| adapter.description.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    Ok(scope.finish(ID, NAME))
}
