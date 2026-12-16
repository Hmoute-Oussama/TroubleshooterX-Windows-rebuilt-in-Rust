use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum DiagnosticError {
    #[error("troubleshooter '{0}' is unavailable: {1}")]
    Unavailable(String, String),
    #[error("diagnostic was cancelled")]
    Cancelled,
    #[error("platform error: {0}")]
    Platform(String),
    #[error("diagnostic timed out after {0} ms while {1}")]
    Timeout(u64, String),
    #[error("unknown troubleshooter '{0}'")]
    UnknownTroubleshooter(String),
    #[error("internal engine error: {0}")]
    Internal(String),
}

impl DiagnosticError {
    pub fn platform(e: impl std::fmt::Display) -> Self {
        Self::Platform(e.to_string())
    }
}

#[derive(Debug, Clone, Error)]
pub enum RepairError {
    #[error("repair '{0}' is not registered")]
    UnknownAction(String),
    #[error("repair requires administrator privileges")]
    PrivilegeRequired,
    #[error("precondition validation failed: {0}")]
    ValidationFailed(String),
    #[error("repair was cancelled")]
    Cancelled,
    #[error("repair is not supported on this system: {0}")]
    NotSupported(String),
    #[error("platform error: {0}")]
    Platform(String),
    #[error("execution failed: {0}")]
    Execution(String),
    #[error("rollback is not available: {0}")]
    RollbackUnavailable(String),
    #[error("repair failed verification: {0}")]
    VerificationFailed(String),
}

impl RepairError {
    pub fn platform(e: impl std::fmt::Display) -> Self {
        Self::Platform(e.to_string())
    }
}
