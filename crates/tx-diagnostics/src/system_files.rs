//! System files troubleshooter.
//!
//! Verifies that core Windows binaries exist and carry a version resource, and
//! reads the tail of the CBS servicing log for recorded corruption or repair
//! failures. It never runs `sfc` or `DISM` because both can modify the system;
//! those are recommended as explicit manual administrator actions instead.

use async_trait::async_trait;
use serde::Serialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::system;

use crate::util;

pub const ID: &str = "system-files";
pub const NAME: &str = "System Files and Servicing";

const CODE_CORE_MISSING: &str = "SYSFILES-CORE-MISSING";
const CODE_VERSION_MISSING: &str = "SYSFILES-NO-VERSION-RESOURCE";
const CODE_VERSION_MISMATCH: &str = "SYSFILES-VERSION-MISMATCH";
const CODE_CBS_CORRUPT: &str = "SYSFILES-CBS-REPAIR-FAILURE";
const CODE_CBS_UNREADABLE: &str = "SYSFILES-CBS-LOG-UNREADABLE";
const CODE_REBOOT_PENDING: &str = "SYSFILES-SERVICING-REBOOT";

const CORE_SYSTEM32_FILES: &[&str] = &[
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "advapi32.dll",
    "user32.dll",
    "gdi32.dll",
    "rpcrt4.dll",
    "svchost.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "cmd.exe",
    "conhost.exe",
];

#[derive(Debug, Clone, Serialize)]
struct CoreFile {
    name: String,
    path: String,
    exists: bool,
    size_bytes: u64,
    version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct CbsReport {
    path: String,
    readable: bool,
    bytes_scanned: u64,
    file_size_bytes: u64,
    error: Option<String>,
    hits: Vec<String>,
}

pub struct SystemFilesTroubleshooter;

#[async_trait]
impl Troubleshooter for SystemFilesTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks core system binaries, version resources, pending servicing restarts and the CBS log."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::SystemFiles
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn inspect_core(path: &Path) -> CoreFile {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    match std::fs::metadata(path) {
        Ok(meta) => CoreFile {
            name,
            path: path.to_string_lossy().to_string(),
            exists: true,
            size_bytes: meta.len(),
            version: system::file_version(path),
        },
        Err(_) => CoreFile {
            name,
            path: path.to_string_lossy().to_string(),
            exists: false,
            size_bytes: 0,
            version: None,
        },
    }
}

fn collect_core_files() -> Vec<CoreFile> {
    let system32 = system::system32();
    let root = PathBuf::from(system::windows_directory());
    let mut out = Vec::new();
    for name in CORE_SYSTEM32_FILES {
        out.push(inspect_core(&system32.join(name)));
    }
    out.push(inspect_core(&root.join("explorer.exe")));
    out
}

fn scan_cbs_log(path: PathBuf, max_bytes: u64) -> CbsReport {
    let path_text = path.to_string_lossy().to_string();
    let mut report = CbsReport {
        path: path_text,
        readable: false,
        bytes_scanned: 0,
        file_size_bytes: 0,
        error: None,
        hits: Vec::new(),
    };
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(err) => {
            report.error = Some(err.to_string());
            return report;
        }
    };
    let size = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(err) => {
            report.error = Some(err.to_string());
            return report;
        }
    };
    report.file_size_bytes = size;
    if size > max_bytes {
        let start = size - max_bytes;
        if let Err(err) = file.seek(SeekFrom::Start(start)) {
            report.error = Some(err.to_string());
            return report;
        }
    }
    let mut bytes = Vec::new();
    if let Err(err) = file.take(max_bytes).read_to_end(&mut bytes) {
        report.error = Some(err.to_string());
        return report;
    }
    report.readable = true;
    report.bytes_scanned = bytes.len() as u64;

    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let matched = lower.contains("cannot repair member file")
            || lower.contains("failed to repair")
            || lower.contains("repair failed")
            || lower.contains("is corrupt")
            || lower.contains("corrupt file")
            || lower.contains("cbs corruption");
        if matched && report.hits.len() < 12 {
            let trimmed: String = line.chars().take(400).collect();
            report.hits.push(trimmed);
        }
    }
    report
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Core binaries.
    scope.step("Checking core system binaries");
    let started = Instant::now();
    let files: Vec<CoreFile> = match util::call("core system files", Duration::from_secs(16), {
        collect_core_files
    })
    .await
    {
        Ok(files) => files,
        Err(err) => {
            scope.error(format!("core file inspection failed to run: {err}"));
            Vec::new()
        }
    };
    let missing: Vec<&CoreFile> = files
        .iter()
        .filter(|file| !file.exists || file.size_bytes == 0)
        .collect();
    let unversioned: Vec<&CoreFile> = files
        .iter()
        .filter(|file| file.exists && file.size_bytes > 0 && file.version.is_none())
        .collect();
    let file_evidence = scope.evidence(
        "File metadata and version resources",
        "core_system_files",
        "Existence, size and PE file version of core Windows binaries",
        &files,
    );
    util::record(
        &mut scope,
        "sysfiles-core",
        "Core binaries",
        if files.is_empty() {
            CheckStatus::Skipped
        } else if !missing.is_empty() {
            CheckStatus::Failed
        } else {
            CheckStatus::Passed
        },
        if files.is_empty() {
            "No system binary was inspected".to_string()
        } else {
            format!(
                "{} binaries inspected, {} missing or empty, {} without version resource",
                files.len(),
                missing.len(),
                unversioned.len()
            )
        },
        started,
        vec![file_evidence],
    );

    let os = util::call("os version", Duration::from_secs(5), system::os_info)
        .await
        .unwrap_or_else(|err| {
            scope.error(format!("OS version could not be read: {err}"));
            system::OsInfo {
                computer_name: system::computer_name(),
                os_name: "Windows".to_string(),
                display_version: String::new(),
                build: String::new(),
                ubr: None,
                edition: String::new(),
                installation_type: String::new(),
                architecture: system::architecture().to_string(),
                uptime_seconds: system::uptime_seconds(),
                last_boot: None,
                elevated: false,
                integrity: None,
                secure_boot: None,
                notes: Vec::new(),
            }
        });
    let version_mismatches: Vec<&CoreFile> = files
        .iter()
        .filter(|file| {
            file.version
                .as_deref()
                .and_then(|version| {
                    let mut parts = version.split('.');
                    let major = parts.next()?;
                    let minor = parts.next()?;
                    let build = parts.next()?;
                    let expected_prefix = os.build.split('.').next().unwrap_or(&os.build);
                    Some(major == "10" && minor == "0" && build != expected_prefix)
                })
                .unwrap_or(false)
        })
        .collect();
    if !version_mismatches.is_empty() {
        scope.note(format!(
            "{} core binaries report a build different from OS build {} (a pending update can explain this): {}",
            version_mismatches.len(),
            os.build,
            version_mismatches
                .iter()
                .take(6)
                .map(|file| format!(
                    "{} {}",
                    file.name,
                    file.version.clone().unwrap_or_default()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // 2. CBS log tail.
    scope.step("Reading the servicing log");
    let started = Instant::now();
    let cbs_path = PathBuf::from(system::windows_directory())
        .join("Logs")
        .join("CBS")
        .join("CBS.log");
    let cbs: CbsReport = match util::call("CBS log scan", Duration::from_secs(15), move || {
        scan_cbs_log(cbs_path, 1024 * 1024)
    })
    .await
    {
        Ok(report) => report,
        Err(err) => CbsReport {
            path: String::new(),
            readable: false,
            bytes_scanned: 0,
            file_size_bytes: 0,
            error: Some(format!("worker did not complete: {err}")),
            hits: Vec::new(),
        },
    };
    let cbs_evidence = scope.evidence(
        "CBS log",
        "cbs_log",
        "Tail of the Component Based Servicing log scanned for repair failures",
        &cbs,
    );
    util::record(
        &mut scope,
        "sysfiles-cbs",
        "Servicing log",
        if !cbs.readable {
            CheckStatus::Skipped
        } else if cbs.hits.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if cbs.hits.is_empty() && cbs.readable {
            format!(
                "No repair failure in the last {} bytes of {}",
                cbs.bytes_scanned, cbs.path
            )
        } else if cbs.hits.is_empty() {
            format!(
                "CBS log could not be read{}",
                cbs.error
                    .as_ref()
                    .map(|err| format!(": {err}"))
                    .unwrap_or_default()
            )
        } else {
            format!(
                "{} repair-failure line(s) found in the CBS log tail",
                cbs.hits.len()
            )
        },
        started,
        vec![cbs_evidence],
    );

    // 3. Pending servicing reboot markers.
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
        "servicing_reboot",
        "Component Based Servicing and Session Manager restart markers",
        &reboot.markers,
    );
    let servicing_reboot = reboot
        .markers
        .iter()
        .any(|marker| marker.present && marker.source == "CBS");
    util::record(
        &mut scope,
        "sysfiles-reboot",
        "Servicing restart",
        if servicing_reboot {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        },
        if servicing_reboot {
            "Component Based Servicing has a pending reboot".to_string()
        } else {
            "No servicing restart marker is present".to_string()
        },
        started,
        vec![reboot_evidence],
    );

    // Findings.
    for file in missing.iter().take(6) {
        scope.add_finding(
            FindingDraft::new(
                CODE_CORE_MISSING,
                format!("Core system binary is missing or empty: {}", file.name),
                format!(
                    "{} was not found or has zero length. Windows components that load it may fail.",
                    file.path
                ),
                Subsystem::SystemFiles,
                Severity::Critical,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("File existence and size check in the Windows directory")
            .evidence(&[file_evidence])
            .cause("Incomplete update, failed servicing operation, or modification by malware")
            .admin(true)
            .action(RecommendedAction::manual(
                "Repair the system image",
                "Run 'DISM /Online /Cleanup-Image /RestoreHealth' and then 'sfc /scannow' from an elevated prompt, and restart.",
            )),
        );
    }

    for file in unversioned.iter().take(4) {
        scope.add_finding(
            FindingDraft::new(
                CODE_VERSION_MISSING,
                format!("System binary has no version resource: {}", file.name),
                format!(
                    "{} exists ({} bytes) but GetFileVersionInfo returned no fixed version block.",
                    file.path,
                    file.size_bytes
                ),
                Subsystem::SystemFiles,
                Severity::Low,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("GetFileVersionInfoW / VerQueryValueW")
            .evidence(&[file_evidence])
            .action(RecommendedAction::manual(
                "Verify the file publisher",
                "Check the digital signature in file properties; if it is not Microsoft-signed, run a full security scan.",
            )),
        );
    }

    if let Some(first) = version_mismatches.first() {
        scope.add_finding(
            FindingDraft::new(
                CODE_VERSION_MISMATCH,
                "Core binaries are not all on the running OS build",
                format!(
                    "For example {} reports version {}, while the OS build is {}. An update is likely staged for reboot.",
                    first.name,
                    first.version.clone().unwrap_or_default(),
                    os.build
                ),
                Subsystem::SystemFiles,
                Severity::Low,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("PE version resources compared with the OS build number")
            .evidence(&[file_evidence])
            .cause("A cumulative update replaced some binaries and needs a restart")
            .action(RecommendedAction::manual(
                "Restart Windows",
                "Restart so staged servicing updates complete, then re-run the check.",
            )),
        );
    }

    if !cbs.hits.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_CBS_CORRUPT,
                "Servicing log records corruption or failed repair",
                format!(
                    "The last {} bytes of {} contain {} matching line(s), for example: {}",
                    cbs.bytes_scanned,
                    cbs.path,
                    cbs.hits.len(),
                    cbs.hits
                        .iter()
                        .take(2)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" | ")
                ),
                Subsystem::SystemFiles,
                Severity::High,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("Case-insensitive scan of the CBS.log tail")
            .evidence(&[cbs_evidence])
            .cause("Component store corruption that Windows could not repair automatically")
            .admin(true)
            .action(RecommendedAction::manual(
                "Repair the component store",
                "From an elevated prompt run 'DISM /Online /Cleanup-Image /RestoreHealth', then 'sfc /scannow', and restart.",
            )),
        );
    }

    if servicing_reboot {
        scope.add_finding(
            FindingDraft::new(
                CODE_REBOOT_PENDING,
                "Servicing operations are waiting for a restart",
                "Component Based Servicing has queued changes that only complete after a restart. System file checks may be unreliable until then.",
                Subsystem::SystemFiles,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending")
            .evidence(&[reboot_evidence])
            .action(RecommendedAction::manual(
                "Restart Windows",
                "Save your work and restart, then re-run the system files troubleshooter.",
            )),
        );
    } else if reboot.pending {
        scope.note(
            "A restart is pending from a non-servicing source; see the Windows Update or devices results for details.",
        );
    }

    if !cbs.readable {
        scope.note(format!(
            "{}: servicing log analysis needs elevation or an unmodified log file ({}: {})",
            CODE_CBS_UNREADABLE,
            cbs.path,
            cbs.error.as_deref().unwrap_or("unknown error")
        ));
    }

    Ok(scope.finish(ID, NAME))
}
