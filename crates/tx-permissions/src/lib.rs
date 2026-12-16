//! Elevated operations: an allowlisted helper protocol and the elevation
//! request used to start it.
//!
//! The helper is deliberately not a general privileged executor. A request is a
//! closed enum of named operations with an optional validated target; the
//! helper refuses anything it does not understand and re-checks that it is
//! actually elevated before touching the system.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tx_core::RepairError;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PermissionError {
    #[error("the operation requires administrator privileges")]
    ElevationRequired,
    #[error("elevation was declined or failed: {0}")]
    ElevationFailed(String),
    #[error("the request is not valid: {0}")]
    InvalidRequest(String),
    #[error("platform error: {0}")]
    Platform(String),
    #[error("helper error: {0}")]
    Helper(String),
}

impl From<PermissionError> for RepairError {
    fn from(err: PermissionError) -> Self {
        match err {
            PermissionError::ElevationRequired => RepairError::PrivilegeRequired,
            PermissionError::InvalidRequest(msg) => RepairError::ValidationFailed(msg),
            other => RepairError::Execution(other.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, PermissionError>;

/// Current privilege situation of the running process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionStatus {
    pub elevated: bool,
    pub integrity_level: Option<String>,
    pub can_request_elevation: bool,
    pub notes: Vec<String>,
}

/// Inspect the current process token.
pub fn status() -> PermissionStatus {
    let elevated = tx_platform::elevation::is_elevated().unwrap_or(false);
    let integrity = tx_platform::elevation::integrity_level();
    let mut notes = Vec::new();
    if !elevated {
        notes.push(
            "Read-only diagnostics still run; repairs marked admin require elevation.".to_string(),
        );
    }
    if integrity.as_deref() == Some("High") || integrity.as_deref() == Some("System") {
        notes.push(format!(
            "Process integrity level is {}.",
            integrity.clone().unwrap_or_default()
        ));
    }
    PermissionStatus {
        elevated,
        integrity_level: integrity,
        can_request_elevation: !elevated,
        notes,
    }
}

/// Whether an operation with this admin requirement can run right now.
pub fn can_run(requires_admin: bool) -> bool {
    !requires_admin || status().elevated
}

// ---------------------------------------------------------------------------
// Helper protocol
// ---------------------------------------------------------------------------

/// Every privileged operation the helper will perform. Closed by design.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperOperation {
    /// Start one Windows service by name.
    StartService,
    /// Flush the DNS resolver cache.
    FlushDnsCache,
    /// Renew the DHCP lease of one adapter (interface index target).
    RenewDhcp,
    /// Restart the print spooler.
    RestartSpooler,
    /// Read-only: report the state of one service.
    QueryService,
}

impl HelperOperation {
    pub fn label(&self) -> &'static str {
        match self {
            Self::StartService => "Start service",
            Self::FlushDnsCache => "Flush DNS cache",
            Self::RenewDhcp => "Renew DHCP lease",
            Self::RestartSpooler => "Restart print spooler",
            Self::QueryService => "Query service",
        }
    }

    pub fn requires_target(&self) -> bool {
        matches!(
            self,
            Self::StartService | Self::QueryService | Self::RenewDhcp
        )
    }

    pub fn requires_admin(&self) -> bool {
        !matches!(self, Self::QueryService)
    }

    /// Reject anything that is not a plain service name or numeric index.
    pub fn validate_target(&self, target: Option<&str>) -> Result<Option<String>> {
        match (self.requires_target(), target) {
            (true, None) => Err(PermissionError::InvalidRequest(format!(
                "{} requires a target",
                self.label()
            ))),
            (true, Some(value)) => {
                let trimmed = value.trim();
                let valid = match self {
                    Self::RenewDhcp => trimmed.parse::<u32>().is_ok(),
                    _ => {
                        !trimmed.is_empty()
                            && trimmed.len() <= 128
                            && trimmed.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '$')
                            })
                    }
                };
                if valid {
                    Ok(Some(trimmed.to_string()))
                } else {
                    Err(PermissionError::InvalidRequest(format!(
                        "target '{trimmed}' is not valid for {}",
                        self.label()
                    )))
                }
            }
            (false, _) => Ok(None),
        }
    }
}

/// One request to the helper, exchanged as a single JSON object per line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperRequest {
    pub id: Uuid,
    pub operation: HelperOperation,
    pub target: Option<String>,
}

impl HelperRequest {
    pub fn new(operation: HelperOperation, target: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            operation,
            target,
        }
    }

    /// Validate the request before it is sent.
    pub fn validated(mut self) -> Result<Self> {
        self.target = self.operation.validate_target(self.target.as_deref())?;
        Ok(self)
    }
}

/// The helper's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperResponse {
    pub id: Uuid,
    pub ok: bool,
    pub message: String,
    pub output: Vec<String>,
}

impl HelperResponse {
    pub fn success(id: Uuid, message: impl Into<String>, output: Vec<String>) -> Self {
        Self {
            id,
            ok: true,
            message: message.into(),
            output,
        }
    }

    pub fn failure(id: Uuid, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            message: message.into(),
            output: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Elevation
// ---------------------------------------------------------------------------

/// Re-launch the given executable elevated through the shell ("runas").
/// The caller is responsible for giving the helper a bounded argument list.
pub fn request_elevation(exe: &std::path::Path, args: &[String]) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    if status().elevated {
        return Ok(());
    }
    let operation = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let parameters = wide(&quote_args(args));
    let directory = exe
        .parent()
        .map(|dir| wide(&dir.to_string_lossy()))
        .unwrap_or_else(|| wide(""));

    let instance = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(parameters.as_ptr()),
            PCWSTR(directory.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW returns a pseudo HINSTANCE; values > 32 mean success.
    let code = instance.0 as isize;
    if code > 32 {
        Ok(())
    } else {
        Err(PermissionError::ElevationFailed(format!(
            "ShellExecuteW returned {code} (2 = file not found, 5 = access denied, 31 = no association, 1223 = declined)"
        )))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Quote arguments for CreateProcess-style command lines.
fn quote_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"') {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Path of the helper next to the current executable.
pub fn helper_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join(if cfg!(windows) {
        "tx-helper.exe"
    } else {
        "tx-helper"
    });
    candidate.exists().then_some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_target_validation() {
        let request = HelperRequest::new(HelperOperation::StartService, Some("Spooler".into()));
        assert!(request.validated().is_ok());

        let request = HelperRequest::new(HelperOperation::StartService, Some("a; rm".into()));
        assert!(request.validated().is_err());

        let request = HelperRequest::new(HelperOperation::StartService, None);
        assert!(request.validated().is_err());
    }

    #[test]
    fn dhcp_target_must_be_numeric() {
        let request = HelperRequest::new(HelperOperation::RenewDhcp, Some("12".into()));
        assert!(request.validated().is_ok());
        let request = HelperRequest::new(HelperOperation::RenewDhcp, Some("Ethernet".into()));
        assert!(request.validated().is_err());
    }

    #[test]
    fn protocol_round_trips() {
        let request = HelperRequest::new(HelperOperation::FlushDnsCache, None);
        let json = serde_json::to_string(&request).unwrap();
        let parsed: HelperRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.operation, HelperOperation::FlushDnsCache);
        assert_eq!(parsed.id, request.id);
    }

    #[test]
    fn quoting_preserves_spaces() {
        assert_eq!(
            quote_args(&["--target".into(), "Some Service".into()]),
            "--target \"Some Service\""
        );
    }
}
