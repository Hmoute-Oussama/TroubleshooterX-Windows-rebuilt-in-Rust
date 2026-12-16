//! Startup registrations: Run/RunOnce entries whose executable no longer
//! exists, plus a summary of what starts with the user session.
//!
//! Only registry Run keys are enumerated by the platform layer; entries that
//! Task Manager disabled through StartupApproved flags are not filtered.

use async_trait::async_trait;
use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::process::{self, StartupEntry};

use crate::util;

pub const ID: &str = "startup";
pub const NAME: &str = "Startup Programs";

const CODE_MISSING: &str = "STARTUP-MISSING-TARGET";

#[derive(Debug, Clone, Serialize)]
struct StartupCheck {
    entry: StartupEntry,
    executable: Option<String>,
    exists: Option<bool>,
    note: Option<String>,
}

pub struct StartupTroubleshooter;

#[async_trait]
impl Troubleshooter for StartupTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks Run/RunOnce startup entries and reports ones whose executable is missing."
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

fn expand_env(input: &str) -> String {
    let pairs = [
        ("%programfiles(x86)%", "ProgramFiles(x86)"),
        ("%programfiles%", "ProgramFiles"),
        ("%programw6432%", "ProgramW6432"),
        ("%programdata%", "ProgramData"),
        ("%systemroot%", "SystemRoot"),
        ("%windir%", "SystemRoot"),
        ("%localappdata%", "LOCALAPPDATA"),
        ("%appdata%", "APPDATA"),
        ("%userprofile%", "USERPROFILE"),
        ("%systemdrive%", "SystemDrive"),
    ];
    let mut out = input.to_string();
    for (placeholder, variable) in pairs {
        if !out.to_ascii_lowercase().contains(placeholder) {
            continue;
        }
        let Some(value) = std::env::var(variable).ok() else {
            continue;
        };
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(position) = lower.find(placeholder) else {
                break;
            };
            out.replace_range(position..position + placeholder.len(), &value);
        }
    }
    out
}

/// Best-effort executable path from a Run command line.
fn extract_executable(command: &str) -> Option<PathBuf> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        // Unquoted commands are ambiguous when the path contains spaces.
        // Stop at the first `.exe` when present, otherwise take the first token.
        let lower = trimmed.to_ascii_lowercase();
        match lower.find(".exe") {
            Some(position) => &trimmed[..position + 4],
            None => trimmed.split_whitespace().next()?,
        }
    };
    let expanded = expand_env(raw);
    let path = PathBuf::from(&expanded);
    if path.is_absolute() {
        Some(path)
    } else {
        None
    }
}

fn inspect(entries: Vec<StartupEntry>) -> Vec<StartupCheck> {
    entries
        .into_iter()
        .map(|entry| {
            let executable = extract_executable(&entry.command);
            let (exists, note) = match &executable {
                Some(path) => (
                    Some(path.exists()),
                    if path.exists() {
                        None
                    } else {
                        Some("the executable does not exist".to_string())
                    },
                ),
                None => (
                    None,
                    Some("the command is relative or uses a shell launcher; existence cannot be checked".to_string()),
                ),
            };
            StartupCheck {
                entry,
                executable: executable.map(|path| path.to_string_lossy().to_string()),
                exists,
                note,
            }
        })
        .collect()
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Enumerate and resolve startup entries.
    scope.step("Enumerating startup entries");
    let started = Instant::now();
    let checks: Vec<StartupCheck> =
        match util::call("startup entries", Duration::from_secs(10), || {
            inspect(process::startup_entries())
        })
        .await
        {
            Ok(checks) => checks,
            Err(err) => {
                scope.error(format!("startup entries could not be read: {err}"));
                Vec::new()
            }
        };
    let missing: Vec<&StartupCheck> = checks
        .iter()
        .filter(|check| check.exists == Some(false))
        .collect();
    let unresolved: Vec<&StartupCheck> = checks
        .iter()
        .filter(|check| check.exists.is_none())
        .collect();
    let evidence = scope.evidence(
        "Run/RunOnce registry keys",
        "startup_entries",
        "Startup entries with their resolved executable and existence result",
        &checks,
    );
    util::record(
        &mut scope,
        "startup-entries",
        "Startup entries",
        if checks.is_empty() {
            CheckStatus::Skipped
        } else if missing.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        if checks.is_empty() {
            "No startup entry was found".to_string()
        } else {
            format!(
                "{} entries, {} with a missing executable, {} unresolved",
                checks.len(),
                missing.len(),
                unresolved.len()
            )
        },
        started,
        vec![evidence],
    );

    // Findings.
    for check in missing.iter().take(10) {
        scope.add_finding(
            FindingDraft::new(
                CODE_MISSING,
                format!("Startup entry points to a missing file: {}", check.entry.name),
                format!(
                    "{} registers '{}' from {} ({}), but {} does not exist. The software was probably uninstalled incompletely.",
                    check.entry.name,
                    check.entry.command,
                    check.entry.location,
                    check.entry.scope,
                    check.executable.clone().unwrap_or_default()
                ),
                Subsystem::System,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Run/RunOnce enumeration plus filesystem existence check")
            .evidence(&[evidence])
            .cause("Leftover entry from uninstalled or moved software")
            .action(RecommendedAction::manual(
                "Remove or fix the startup entry",
                "If the program is gone, delete the value in Task Manager > Startup apps or in the named Run key; if it moved, update the path.",
            )),
        );
    }

    for check in unresolved.iter().take(3) {
        scope.note(format!(
            "Startup entry '{}' could not be resolved to a file: {} ({})",
            check.entry.name,
            check.entry.command,
            check.note.clone().unwrap_or_default()
        ));
    }

    if let Some(first) = unresolved.first() {
        let _ = first;
    }
    if checks.len() > 25 {
        scope.note(format!(
            "{} startup entries are registered. Many entries slow down sign-in; review Task Manager > Startup apps.",
            checks.len()
        ));
    }
    if checks
        .iter()
        .any(|check| check.entry.location.contains("RunOnce"))
    {
        scope.note(
            "RunOnce entries are removed by Windows after they run once, so a missing target there is usually harmless.",
        );
    }

    Ok(scope.finish(ID, NAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_and_unquoted_commands() {
        assert_eq!(
            extract_executable(r#""C:\Program Files\App\app.exe" --background"#),
            Some(PathBuf::from(r"C:\Program Files\App\app.exe"))
        );
        assert_eq!(
            extract_executable(r"C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL"),
            Some(PathBuf::from(r"C:\Windows\System32\rundll32.exe"))
        );
        assert_eq!(extract_executable("rundll32.exe foo.dll"), None);
    }

    #[test]
    fn expands_known_environment_variables() {
        let expanded = expand_env(r"%SystemRoot%\System32\notepad.exe");
        assert!(expanded
            .to_ascii_lowercase()
            .contains(r"\system32\notepad.exe"));
        assert!(!expanded.contains('%'));
    }
}
