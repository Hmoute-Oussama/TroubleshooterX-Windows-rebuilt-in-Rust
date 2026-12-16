//! Audio troubleshooter using the Core Audio endpoint enumerator.
//!
//! Reports real endpoint states (active, disabled, unplugged, not present),
//! the defaults for render and capture, the audio services, and any audio
//! device with a PnP problem code.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::audio::{self, AudioSnapshot};
use tx_platform::devices::{self, DeviceInfo};
use tx_platform::services;

use crate::events;
use crate::util;

pub const ID: &str = "audio";
pub const NAME: &str = "Audio Playback and Recording";

const CODE_AUDIO_SERVICE: &str = "AUDIO-SERVICE-STOPPED";
const CODE_SNAPSHOT_ERROR: &str = "AUDIO-ENUMERATION-FAILED";
const CODE_NO_RENDER: &str = "AUDIO-NO-ACTIVE-OUTPUT";
const CODE_NO_DEFAULT_RENDER: &str = "AUDIO-NO-DEFAULT-OUTPUT";
const CODE_NO_CAPTURE: &str = "AUDIO-NO-ACTIVE-INPUT";
const CODE_DEVICE_PROBLEM: &str = "AUDIO-DEVICE-PROBLEM";
const CODE_EVENTS: &str = "AUDIO-RECENT-ERROR-EVENTS";

pub struct AudioTroubleshooter;

#[async_trait]
impl Troubleshooter for AudioTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Enumerates Core Audio endpoints, defaults, audio services and audio PnP device health."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Audio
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

    // 1. Services.
    scope.step("Checking audio services");
    let started = Instant::now();
    let audio_service = util::call("audio service", Duration::from_secs(5), || {
        services::query("Audiosrv")
    })
    .await;
    let builder_service = util::call("audio endpoint builder", Duration::from_secs(5), || {
        services::query("AudioEndpointBuilder")
    })
    .await;
    let audio_running = audio_service
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(|info| info.is_running())
        .unwrap_or(false);
    let builder_running = builder_service
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(|info| info.is_running())
        .unwrap_or(false);
    let service_evidence = scope.evidence(
        "Service Control Manager",
        "audio_services",
        "Audiosrv and AudioEndpointBuilder state",
        &serde_json::json!({
            "audiosrv": match &audio_service {
                Ok(Ok(info)) => serde_json::json!({"state": info.state, "start_type": info.start_type, "running": info.is_running()}),
                Ok(Err(err)) => serde_json::json!({"error": err.to_string()}),
                Err(err) => serde_json::json!({"error": err.to_string()}),
            },
            "audio_endpoint_builder": match &builder_service {
                Ok(Ok(info)) => serde_json::json!({"state": info.state, "start_type": info.start_type, "running": info.is_running()}),
                Ok(Err(err)) => serde_json::json!({"error": err.to_string()}),
                Err(err) => serde_json::json!({"error": err.to_string()}),
            },
        }),
    );
    util::record(
        &mut scope,
        "audio-services",
        "Audio services",
        if audio_running && builder_running {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        format!("Audiosrv running={audio_running}; AudioEndpointBuilder running={builder_running}"),
        started,
        vec![service_evidence],
    );

    // 2. Core Audio endpoints (COM on a worker thread).
    scope.step("Enumerating audio endpoints");
    let started = Instant::now();
    let snapshot: AudioSnapshot =
        util::call("audio endpoints", Duration::from_secs(15), audio::snapshot)
            .await
            .unwrap_or_else(|err| {
                scope.error(format!("audio endpoint enumeration failed to run: {err}"));
                AudioSnapshot {
                    default_render: None,
                    default_capture: None,
                    endpoints: Vec::new(),
                    active_render_count: 0,
                    active_capture_count: 0,
                    source: "unavailable".to_string(),
                    error: Some(err.to_string()),
                }
            });
    let endpoint_evidence = scope.evidence(
        "Windows Core Audio (IMMDeviceEnumerator)",
        "audio_endpoints",
        "Endpoint states and defaults",
        &snapshot,
    );
    let endpoint_count = snapshot.endpoints.len();
    util::record(
        &mut scope,
        "audio-endpoints",
        "Audio endpoints",
        if snapshot.error.is_some() {
            CheckStatus::Error
        } else if snapshot.active_render_count == 0 {
            CheckStatus::Failed
        } else if snapshot.default_render.is_none() {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        match &snapshot.error {
            Some(error) => format!("Enumeration failed: {error}"),
            None => format!(
                "{} endpoints: {} active render, {} active capture; default output={:?}",
                endpoint_count,
                snapshot.active_render_count,
                snapshot.active_capture_count,
                snapshot.default_render
            ),
        },
        started,
        vec![endpoint_evidence],
    );

    // 3. Audio PnP devices.
    scope.step("Checking audio device health");
    let started = Instant::now();
    let media_devices: Vec<DeviceInfo> =
        match util::call("audio devices", Duration::from_secs(15), || {
            devices::devices_of_class("MEDIA")
        })
        .await
        {
            Ok(Ok(devices)) => devices,
            Ok(Err(err)) => {
                scope.error(format!("audio devices could not be enumerated: {err}"));
                Vec::new()
            }
            Err(err) => {
                scope.error(format!("audio device enumeration failed to run: {err}"));
                Vec::new()
            }
        };
    let problem_devices: Vec<&DeviceInfo> = media_devices
        .iter()
        .filter(|device| device.has_problem)
        .collect();
    let device_evidence = scope.evidence(
        "Configuration Manager",
        "audio_devices",
        "Audio class devices and problem codes",
        &media_devices,
    );
    util::record(
        &mut scope,
        "audio-devices",
        "Audio devices",
        if media_devices.is_empty() {
            CheckStatus::Skipped
        } else if problem_devices.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if media_devices.is_empty() {
            "No audio class device is present".to_string()
        } else {
            format!(
                "{} audio devices, {} with problem codes",
                media_devices.len(),
                problem_devices.len()
            )
        },
        started,
        vec![device_evidence],
    );

    // 4. Event log.
    let events = if ctx.config.collect_event_logs {
        let specs = vec![events::spec(
            tx_platform::eventlog::CHANNEL_AUDIO,
            None,
            ctx.config.event_lookback_hours,
            ctx.config.max_events_per_query,
        )];
        Some(
            events::collect(
                &mut scope,
                "audio error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if !audio_running || !builder_running {
        let stopped = [
            (!audio_running).then_some("Audiosrv"),
            (!builder_running).then_some("AudioEndpointBuilder"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        scope.add_finding(
            FindingDraft::new(
                CODE_AUDIO_SERVICE,
                "Audio service is not running",
                format!("{stopped} is stopped, so audio endpoints may be missing or silent."),
                Subsystem::Audio,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for Audiosrv and AudioEndpointBuilder")
            .evidence(&[service_evidence])
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    "Start the audio service",
                    "Starts Audiosrv/AudioEndpointBuilder and verifies the running state.",
                )
                .admin()
                .target(if !audio_running {
                    "Audiosrv"
                } else {
                    "AudioEndpointBuilder"
                }),
            ),
        );
    }

    if let Some(error) = &snapshot.error {
        scope.add_finding(
            FindingDraft::new(
                CODE_SNAPSHOT_ERROR,
                "Audio endpoints could not be enumerated",
                format!("Core Audio returned an error: {error}"),
                Subsystem::Audio,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("IMMDeviceEnumerator::EnumAudioEndpoints")
            .evidence(&[endpoint_evidence])
            .dependencies(&[CODE_AUDIO_SERVICE]),
        );
    } else {
        if snapshot.active_render_count == 0 {
            scope.add_finding(
                FindingDraft::new(
                    CODE_NO_RENDER,
                    "No active audio output",
                    format!(
                        "{} audio endpoints exist but none is in the active state.",
                        endpoint_count
                    ),
                    Subsystem::Audio,
                    Severity::High,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("Core Audio endpoint state flags")
                .cause("Output device disabled, unplugged, or its driver failed to start")
                .evidence(&[endpoint_evidence])
                .action(RecommendedAction::manual(
                    "Enable an output device",
                    "Open Settings > System > Sound and enable an output device, or reconnect it.",
                )),
            );
        } else if snapshot.default_render.is_none() {
            scope.add_finding(
                FindingDraft::new(
                    CODE_NO_DEFAULT_RENDER,
                    "No default audio output is selected",
                    "Active output endpoints exist but Windows has no default render device.",
                    Subsystem::Audio,
                    Severity::High,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("IMMDeviceEnumerator::GetDefaultAudioEndpoint")
                .evidence(&[endpoint_evidence])
                .action(RecommendedAction::manual(
                    "Choose a default output",
                    "Select an output device in Settings > System > Sound.",
                )),
            );
        }

        if snapshot.active_capture_count == 0 && endpoint_count > 0 {
            scope.add_finding(
                FindingDraft::new(
                    CODE_NO_CAPTURE,
                    "No active audio input",
                    "Microphone/capture endpoints exist but none is active.",
                    Subsystem::Audio,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("Core Audio capture endpoint states")
                .evidence(&[endpoint_evidence])
                .action(RecommendedAction::manual(
                    "Enable a microphone",
                    "Check Settings > System > Sound > Input and the microphone privacy setting.",
                )),
            );
        }
    }

    for device in problem_devices.iter().take(5) {
        scope.add_finding(
            FindingDraft::new(
                CODE_DEVICE_PROBLEM,
                format!(
                    "Audio device problem: {}",
                    devices::friendly_or_desc(device)
                ),
                format!(
                    "{} reports problem code {}: {}.",
                    devices::friendly_or_desc(device),
                    device.problem_code,
                    device.problem_label
                ),
                Subsystem::Audio,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configuration Manager device status")
            .cause("Missing or failed driver, or a disabled device")
            .evidence(&[device_evidence])
            .action(RecommendedAction::manual(
                "Reinstall or enable the audio device",
                "Use Device Manager to update the driver or enable the device, then restart audio.",
            )),
        );
    }

    if let Some(events) = &events {
        let problems = events.problem_events();
        if !problems.is_empty()
            && (snapshot.active_render_count == 0 || !problem_devices.is_empty() || !audio_running)
        {
            scope.note(format!("Recent audio events: {}", events.summary(5)));
            scope.add_finding(
                FindingDraft::new(
                    CODE_EVENTS,
                    "Recent audio error events",
                    format!(
                        "{} warning/error events were recorded by the audio stack in the last {} hours.",
                        problems.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::Audio,
                    Severity::Medium,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("Microsoft-Windows-Audio/Operational")
                .evidence(&[events.evidence_id])
                .dependencies(&[CODE_NO_RENDER, CODE_DEVICE_PROBLEM, CODE_AUDIO_SERVICE]),
            );
        }
    }

    Ok(scope.finish(ID, NAME))
}
