//! Storage troubleshooter: volumes, physical disk health, paging files and
//! disk-level event log errors.
//!
//! Capacity thresholds are deterministic. SMART predict-failure is only
//! reported when the device itself answers the query; an unsupported query is
//! preserved as a note instead of being treated as a healthy verdict.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::eventlog::{EventQuerySpec, CHANNEL_SYSTEM};
use tx_platform::storage::{self, StorageSnapshot, VolumeInfo};

use crate::events;
use crate::util;

pub const ID: &str = "storage";
pub const NAME: &str = "Storage and Disk Health";

const CODE_ENUMERATION: &str = "STORAGE-ENUMERATION-FAILED";
const CODE_CRITICAL_FREE: &str = "STORAGE-CRITICAL-FREE-SPACE";
const CODE_LOW_FREE: &str = "STORAGE-LOW-FREE-SPACE";
const CODE_VOLUME_ERROR: &str = "STORAGE-VOLUME-UNREADABLE";
const CODE_SMART: &str = "STORAGE-SMART-PREDICTED-FAILURE";
const CODE_NO_PAGEFILE: &str = "STORAGE-NO-PAGEFILE";
const CODE_PAGEFILE_MISSING: &str = "STORAGE-PAGEFILE-PATH-MISSING";
const CODE_EVENTS: &str = "STORAGE-DISK-ERROR-EVENTS";

const DISK_EVENT_IDS: [u32; 8] = [7, 9, 11, 51, 55, 98, 129, 153];

pub struct StorageTroubleshooter;

#[async_trait]
impl Troubleshooter for StorageTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Reports volume capacity, physical disk identity and SMART status, paging files and disk errors."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Storage
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn free_percent(volume: &VolumeInfo) -> f64 {
    if volume.total_bytes == 0 {
        0.0
    } else {
        volume.free_bytes as f64 / volume.total_bytes as f64 * 100.0
    }
}

fn fixed_volume(volume: &VolumeInfo) -> bool {
    volume.drive_type_code == 3 && volume.total_bytes > 0
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Volumes, disks and paging files in one bounded worker call.
    scope.step("Collecting volume, disk and paging-file state");
    let started = Instant::now();
    let snapshot: StorageSnapshot = match util::call(
        "storage snapshot",
        Duration::from_secs(25),
        storage::snapshot,
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(err) => {
            scope.error(format!("storage enumeration failed to run: {err}"));
            scope.add_finding(
                FindingDraft::new(
                    CODE_ENUMERATION,
                    "Storage state could not be collected",
                    format!("The storage probe did not complete: {err}"),
                    Subsystem::Storage,
                    Severity::Medium,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("GetDiskFreeSpaceExW / IOCTL_STORAGE_QUERY_PROPERTY"),
            );
            return Ok(scope.finish(ID, NAME));
        }
    };
    let volume_evidence = scope.evidence(
        "Win32 volumes",
        "storage_volumes",
        "Logical volumes with capacity and free space",
        &snapshot.volumes,
    );
    let disk_evidence = scope.evidence(
        "Storage IOCTLs",
        "storage_disks",
        "Physical disks, bus type and SMART predict-failure answer",
        &snapshot.disks,
    );
    let paging_evidence = scope.evidence(
        "PagingFiles registry value",
        "storage_paging",
        "Configured paging files and whether their paths exist",
        &snapshot.paging_files,
    );

    let fixed: Vec<&VolumeInfo> = snapshot
        .volumes
        .iter()
        .filter(|v| fixed_volume(v))
        .collect();
    let inaccessible: Vec<&VolumeInfo> = snapshot
        .volumes
        .iter()
        .filter(|v| !v.accessible && v.error.is_some())
        .collect();
    let critical: Vec<&VolumeInfo> = fixed
        .iter()
        .copied()
        .filter(|v| v.free_bytes < 1024 * 1024 * 1024 || free_percent(v) < 5.0)
        .collect();
    let low: Vec<&VolumeInfo> = fixed
        .iter()
        .copied()
        .filter(|v| {
            !critical.iter().any(|critical| critical.drive == v.drive)
                && (v.free_bytes < 5 * 1024 * 1024 * 1024 || free_percent(v) < 10.0)
        })
        .collect();

    util::record(
        &mut scope,
        "storage-volumes",
        "Volumes",
        if fixed.is_empty() {
            CheckStatus::Skipped
        } else if !critical.is_empty() {
            CheckStatus::Failed
        } else if !low.is_empty() || !inaccessible.is_empty() {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        if snapshot.volumes.is_empty() {
            "No volume was enumerated".to_string()
        } else {
            snapshot
                .volumes
                .iter()
                .take(8)
                .map(storage::volume_summary)
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![volume_evidence],
    );

    // 2. Disk health.
    let started = Instant::now();
    let failing: Vec<_> = snapshot
        .disks
        .iter()
        .filter(|disk| disk.predicting_failure == Some(true))
        .collect();
    util::record(
        &mut scope,
        "storage-disks",
        "Physical disks",
        if snapshot.disks.is_empty() {
            CheckStatus::Skipped
        } else if failing.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if snapshot.disks.is_empty() {
            "No physical disk was enumerated".to_string()
        } else {
            format!(
                "{} disks, {} predicting failure{}",
                snapshot.disks.len(),
                failing.len(),
                if snapshot.disk_notes.is_empty() {
                    String::new()
                } else {
                    format!("; notes: {}", snapshot.disk_notes.join("; "))
                }
            )
        },
        started,
        vec![disk_evidence],
    );

    // 3. Paging files.
    let started = Instant::now();
    let missing_pagefiles: Vec<_> = snapshot
        .paging_files
        .iter()
        .filter(|file| file.exists == Some(false))
        .collect();
    util::record(
        &mut scope,
        "storage-paging",
        "Paging files",
        if snapshot.paging_files.is_empty() {
            CheckStatus::Warning
        } else if missing_pagefiles.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Warning
        },
        if snapshot.paging_files.is_empty() {
            "No paging file is configured".to_string()
        } else {
            snapshot
                .paging_files
                .iter()
                .map(|file| {
                    format!(
                        "{} (initial={:?} MB, maximum={:?} MB, exists={:?})",
                        file.path.clone().unwrap_or_else(|| file.raw.clone()),
                        file.initial_mb,
                        file.maximum_mb,
                        file.exists
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![paging_evidence],
    );

    // 4. Disk errors from the System log.
    let mut disk_events = None;
    if ctx.config.collect_event_logs {
        let specs = vec![
            EventQuerySpec::new(
                CHANNEL_SYSTEM.to_string(),
                DISK_EVENT_IDS.to_vec(),
                ctx.config.event_lookback_hours,
            )
            .provider("disk")
            .max(ctx.config.max_events_per_query)
            .level_max(3),
            EventQuerySpec::new(
                CHANNEL_SYSTEM.to_string(),
                vec![55, 98, 140],
                ctx.config.event_lookback_hours,
            )
            .provider("Ntfs")
            .max(ctx.config.max_events_per_query)
            .level_max(3),
        ];
        disk_events = Some(
            events::collect(
                &mut scope,
                "disk error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        );
    }

    // Findings.
    for volume in critical.iter().take(4) {
        scope.add_finding(
            FindingDraft::new(
                CODE_CRITICAL_FREE,
                format!("Critically low free space on {}", volume.drive),
                format!(
                    "{} has {} free of {} ({:.1}% free). Windows and applications may fail to write or update.",
                    volume.drive,
                    storage::format_bytes(volume.free_bytes),
                    storage::format_bytes(volume.total_bytes),
                    free_percent(volume)
                ),
                Subsystem::Storage,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetDiskFreeSpaceExW")
            .evidence(&[volume_evidence])
            .cause("Large files, updates, logs or insufficient disk capacity")
            .action(RecommendedAction::manual(
                "Free disk space",
                "Remove unneeded files, empty the Recycle Bin, or move data to another volume; then re-run the check.",
            )),
        );
    }
    for volume in low.iter().take(4) {
        scope.add_finding(
            FindingDraft::new(
                CODE_LOW_FREE,
                format!("Low free space on {}", volume.drive),
                format!(
                    "{} has {} free of {} ({:.1}% free).",
                    volume.drive,
                    storage::format_bytes(volume.free_bytes),
                    storage::format_bytes(volume.total_bytes),
                    free_percent(volume)
                ),
                Subsystem::Storage,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetDiskFreeSpaceExW")
            .evidence(&[volume_evidence])
            .action(RecommendedAction::manual(
                "Reclaim disk space",
                "Review the largest folders and remove or relocate unneeded data.",
            )),
        );
    }
    for volume in inaccessible.iter().take(4) {
        scope.add_finding(
            FindingDraft::new(
                CODE_VOLUME_ERROR,
                format!("Volume {} cannot be read", volume.drive),
                format!(
                    "{} reports {}.",
                    volume.drive,
                    volume.error.clone().unwrap_or_else(|| "an unknown error".to_string())
                ),
                Subsystem::Storage,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetDiskFreeSpaceExW / GetVolumeInformationW")
            .evidence(&[volume_evidence])
            .action(RecommendedAction::manual(
                "Check the volume",
                "Verify the drive is connected and healthy; run chkdsk only after backing up important data.",
            )),
        );
    }
    for disk in failing.iter().take(4) {
        scope.add_finding(
            FindingDraft::new(
                CODE_SMART,
                format!(
                    "Disk predicts imminent failure: {}",
                    disk.model.clone().unwrap_or_else(|| disk.device_path.clone())
                ),
                format!(
                    "{} ({}) reports a SMART predict-failure condition. Back up data and replace the disk.",
                    disk.device_path,
                    disk.model.clone().unwrap_or_else(|| "unknown model".to_string())
                ),
                Subsystem::Storage,
                Severity::Critical,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("IOCTL_STORAGE_PREDICT_FAILURE")
            .evidence(&[disk_evidence])
            .cause("The drive firmware detected degrading media or mechanics")
            .action(RecommendedAction::manual(
                "Back up and replace the disk",
                "Copy important data to another drive now and arrange replacement; do not rely on this disk.",
            )),
        );
    }
    if snapshot.paging_files.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_PAGEFILE,
                "No paging file is configured",
                "Windows has no paging file. Memory-intensive applications can fail to start and crash dumps cannot be written.",
                Subsystem::Storage,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PagingFiles")
            .evidence(&[paging_evidence])
            .action(RecommendedAction::manual(
                "Configure a system-managed paging file",
                "Open System Properties > Advanced > Performance > Advanced > Virtual memory and enable automatic management.",
            )),
        );
    }
    for file in missing_pagefiles.iter().take(2) {
        scope.add_finding(
            FindingDraft::new(
                CODE_PAGEFILE_MISSING,
                "Configured paging file path does not exist",
                format!(
                    "The registry lists {} but the file is absent. On a system-managed layout this can also mean it has not been created yet.",
                    file.path.clone().unwrap_or_else(|| file.raw.clone())
                ),
                Subsystem::Storage,
                Severity::Low,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("PagingFiles registry value compared with the filesystem")
            .evidence(&[paging_evidence])
            .action(RecommendedAction::manual(
                "Review virtual memory settings",
                "Open virtual memory settings and confirm the configured drive and size, then restart.",
            )),
        );
    }

    if let Some(events) = &disk_events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent disk events: {}", events.summary(5)));
            let severe = problems
                .iter()
                .any(|event| matches!(event.event_id, 7 | 9 | 11 | 55));
            scope.add_finding(
                FindingDraft::new(
                    CODE_EVENTS,
                    "Disk or filesystem errors were logged",
                    format!(
                        "{} disk/NTFS warning or error events were recorded in the last {} hours.",
                        problems.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::Storage,
                    if severe { Severity::High } else { Severity::Medium },
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("System event log, providers 'disk' and 'Ntfs'")
                .evidence(&[events.evidence_id])
                .cause("Bad sectors, cabling, controller resets or filesystem corruption")
                .dependencies(&[CODE_SMART])
                .action(RecommendedAction::manual(
                    "Verify the disk and cabling",
                    "Back up data, check SMART with the vendor tool, and run a scheduled chkdsk /scan.",
                )),
            );
        } else if !snapshot.disk_notes.is_empty() {
            scope.note(format!(
                "Disk health queries reported: {}",
                snapshot.disk_notes.join("; ")
            ));
        }
    }

    Ok(scope.finish(ID, NAME))
}
