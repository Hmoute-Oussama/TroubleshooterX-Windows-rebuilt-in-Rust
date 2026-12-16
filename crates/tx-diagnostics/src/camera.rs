//! Camera and webcam privacy.
//!
//! Checks the Frame Server service, camera-class devices with problem codes,
//! and the camera consent setting that Windows applies to applications.

use async_trait::async_trait;
use serde::Serialize;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::devices::{self, DeviceInfo};
use tx_platform::registry::{read_string, HKCU, HKLM};
use tx_platform::services::{self, ServiceInfo};

use crate::util;

pub const ID: &str = "camera";
pub const NAME: &str = "Camera and Webcam";

const CODE_SERVICE: &str = "CAM-SERVICE-STOPPED";
const CODE_PRIVACY: &str = "CAM-PRIVACY-DENIED";
const CODE_DEVICE: &str = "CAM-DEVICE-PROBLEM";

const CONSENT_USER: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";
const CONSENT_MACHINE: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";

#[derive(Debug, Clone, Serialize)]
struct CameraState {
    frame_server: Option<ServiceInfo>,
    devices: Vec<DeviceInfo>,
    consent_user: Option<String>,
    consent_machine: Option<String>,
}

fn collect_state() -> CameraState {
    let frame_server = services::query("FrameServer").ok();
    let mut devices = devices::devices_of_class("Camera").unwrap_or_default();
    if let Ok(more) = devices::devices_of_class("Image") {
        for device in more {
            if !devices
                .iter()
                .any(|existing| existing.instance_id == device.instance_id)
            {
                devices.push(device);
            }
        }
    }
    CameraState {
        frame_server,
        devices,
        consent_user: read_string(HKCU, CONSENT_USER, "Value").ok().flatten(),
        consent_machine: read_string(HKLM, CONSENT_MACHINE, "Value").ok().flatten(),
    }
}

fn consent_denied(value: &Option<String>) -> bool {
    value
        .as_deref()
        .map(|text| text.eq_ignore_ascii_case("Deny"))
        .unwrap_or(false)
}

pub struct CameraTroubleshooter;

#[async_trait]
impl Troubleshooter for CameraTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks the Frame Server service, camera devices and the app camera permission."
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

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    scope.step("Checking camera service, devices and privacy");
    let started = Instant::now();
    let state: CameraState = util::call("camera state", Duration::from_secs(20), collect_state)
        .await
        .unwrap_or_else(|err| {
            scope.error(format!("camera state could not be read: {err}"));
            CameraState {
                frame_server: None,
                devices: Vec::new(),
                consent_user: None,
                consent_machine: None,
            }
        });

    let service_running = state
        .frame_server
        .as_ref()
        .map(|info| info.is_running())
        .unwrap_or(false);
    let frame_server_disabled = state
        .frame_server
        .as_ref()
        .map(|info| info.is_disabled())
        .unwrap_or(false);
    let frame_server_auto = state
        .frame_server
        .as_ref()
        .map(|info| info.is_auto_start())
        .unwrap_or(false);
    let problem_devices: Vec<&DeviceInfo> = state
        .devices
        .iter()
        .filter(|device| device.has_problem)
        .collect();
    let privacy_denied =
        consent_denied(&state.consent_user) || consent_denied(&state.consent_machine);
    let evidence = scope.evidence(
        "Frame Server, Configuration Manager, ConsentStore",
        "camera_state",
        "Camera service, devices and app consent",
        &state,
    );

    util::record(
        &mut scope,
        "camera-service",
        "Frame Server",
        if service_running {
            CheckStatus::Passed
        } else if frame_server_disabled || frame_server_auto {
            CheckStatus::Failed
        } else {
            CheckStatus::Warning
        },
        match &state.frame_server {
            Some(info) => format!("FrameServer is {} ({})", info.state, info.start_type),
            None => "FrameServer could not be queried".to_string(),
        },
        started,
        vec![evidence],
    );
    util::record(
        &mut scope,
        "camera-devices",
        "Camera devices",
        if state.devices.is_empty() {
            CheckStatus::Skipped
        } else if problem_devices.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if state.devices.is_empty() {
            "No camera device was found".to_string()
        } else {
            format!(
                "{} camera device(s), {} with problem codes",
                state.devices.len(),
                problem_devices.len()
            )
        },
        started,
        vec![evidence],
    );
    util::record(
        &mut scope,
        "camera-privacy",
        "Camera permission",
        if privacy_denied {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        format!(
            "per-user consent={:?}; machine policy={:?}",
            state.consent_user, state.consent_machine
        ),
        started,
        vec![evidence],
    );

    // Findings.
    if !service_running && (frame_server_disabled || frame_server_auto) {
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVICE,
                "Windows Camera Frame Server is not running",
                "FrameServer brokers camera streams; when it is stopped, applications cannot open the camera.",
                Subsystem::Devices,
                if frame_server_disabled {
                    Severity::High
                } else {
                    Severity::Medium
                },
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for FrameServer")
            .evidence(&[evidence])
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    "Start the Frame Server",
                    "Starts FrameServer and verifies the running state.",
                )
                .admin()
                .target("FrameServer"),
            ),
        );
    } else if !service_running {
        scope.note(
            "FrameServer is demand-start and currently stopped; Windows starts it when a camera application opens the device. This is not treated as a fault.",
        );
    }

    if privacy_denied {
        scope.add_finding(
            FindingDraft::new(
                CODE_PRIVACY,
                "Camera access is denied for applications",
                "The ConsentStore camera value is Deny, so apps cannot use the webcam even when the hardware works.",
                Subsystem::Devices,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("CapabilityAccessManager ConsentStore webcam value")
            .evidence(&[evidence])
            .action(RecommendedAction::manual(
                "Allow camera access",
                "Settings > Privacy & security > Camera: enable 'Camera access' and 'Let apps access your camera'.",
            )),
        );
    }

    for device in problem_devices.iter().take(5) {
        scope.add_finding(
            FindingDraft::new(
                CODE_DEVICE,
                format!("Camera device problem: {}", devices::friendly_or_desc(device)),
                format!(
                    "{} reports problem code {} ({}).",
                    device.instance_id, device.problem_code, device.problem_label
                ),
                Subsystem::Devices,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configuration Manager device status")
            .evidence(&[evidence])
            .action(RecommendedAction::manual(
                "Reinstall the camera driver",
                "In Device Manager, update or uninstall the camera device, then scan for hardware changes.",
            )),
        );
    }

    if state.devices.is_empty() {
        scope.note(
            "No camera device was enumerated; privacy checks still reflect the configured consent.",
        );
    }

    Ok(scope.finish(ID, NAME))
}
