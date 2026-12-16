use crate::context::DiagnosticContext;
use crate::error::{DiagnosticError, RepairError};
use crate::types::*;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A diagnostic troubleshooter. Implementations must be read-only: any state
/// change belongs in a `RepairAction` executed by the repair engine.
#[async_trait]
pub trait Troubleshooter: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn subsystem(&self) -> Subsystem;
    /// Whether a full diagnostic needs elevation. Informational checks still
    /// run unelevated, and modules must report skipped privileged checks.
    fn prefers_elevation(&self) -> bool {
        false
    }
    async fn available(&self, ctx: &DiagnosticContext) -> Result<bool, DiagnosticError>;
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairRisk {
    Low,
    Medium,
    High,
}

impl RepairRisk {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low risk",
            Self::Medium => "Medium risk",
            Self::High => "High risk",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub ok: bool,
    pub summary: String,
    pub details: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationResult {
    pub fn valid(summary: impl Into<String>) -> Self {
        Self {
            ok: true,
            summary: summary.into(),
            details: Vec::new(),
            warnings: Vec::new(),
        }
    }
    pub fn invalid(summary: impl Into<String>) -> Self {
        Self {
            ok: false,
            summary: summary.into(),
            details: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairExecution {
    pub summary: String,
    pub operations: Vec<String>,
    pub output: Option<String>,
    pub changed: bool,
    pub requires_reboot: bool,
    pub snapshot: Option<SystemSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub resolved: bool,
    pub summary: String,
    pub evidence: Vec<String>,
}

/// A single, narrowly scoped repair operation.
#[async_trait]
pub trait RepairAction: Send + Sync {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn impact(&self) -> &'static str;
    fn risk(&self) -> RepairRisk;
    fn requires_admin(&self) -> bool;
    fn disruptive(&self) -> bool {
        false
    }
    fn reboot_may_be_required(&self) -> bool {
        false
    }
    fn supports_rollback(&self) -> bool {
        false
    }
    /// Optional stable target (service name, adapter id...) supplied by the UI.
    fn default_target(&self) -> Option<String> {
        None
    }
    async fn validate(&self, ctx: &RepairContext) -> Result<ValidationResult, RepairError>;
    async fn capture_state(
        &self,
        _ctx: &RepairContext,
    ) -> Result<Option<SystemSnapshot>, RepairError> {
        Ok(None)
    }
    async fn execute(&self, ctx: &RepairContext) -> Result<RepairExecution, RepairError>;
    async fn verify(&self, ctx: &RepairContext) -> Result<VerificationResult, RepairError>;
    async fn rollback(
        &self,
        _ctx: &RepairContext,
        _snapshot: &SystemSnapshot,
    ) -> Result<RepairExecution, RepairError> {
        Err(RepairError::RollbackUnavailable(
            "this repair does not implement rollback".into(),
        ))
    }
}

#[derive(Clone)]
pub struct RepairContext {
    pub cancel: tokio_util::sync::CancellationToken,
    pub elevated: bool,
    pub data_dir: std::path::PathBuf,
    pub target: Option<String>,
    pub parameters: serde_json::Value,
    pub progress: crate::context::ProgressSink,
}

impl RepairContext {
    pub fn new() -> Self {
        Self {
            cancel: tokio_util::sync::CancellationToken::new(),
            elevated: crate::util::is_process_elevated_hint(),
            data_dir: crate::util::default_data_dir(),
            target: None,
            parameters: serde_json::Value::Null,
            progress: crate::context::ProgressSink::default(),
        }
    }

    pub fn check_cancelled(&self) -> Result<(), RepairError> {
        if self.cancel.is_cancelled() {
            Err(RepairError::Cancelled)
        } else {
            Ok(())
        }
    }

    pub fn target_or(&self, default: &str) -> String {
        self.target.clone().unwrap_or_else(|| default.to_string())
    }
}

impl Default for RepairContext {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairAuditRecord {
    pub id: uuid::Uuid,
    pub action_id: String,
    pub action_title: String,
    pub finding_codes: Vec<String>,
    pub requested_at: DateTime<Utc>,
    pub approved_by_user: bool,
    pub elevated: bool,
    pub state: RepairState,
    pub operations: Vec<String>,
    pub snapshot: Option<SystemSnapshot>,
    pub execution_summary: Option<String>,
    pub verification: Option<VerificationResult>,
    pub error: Option<String>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairState {
    Proposed,
    AwaitingApproval,
    Validating,
    Executing,
    Verifying,
    Succeeded,
    Failed,
    PartiallySucceeded,
    Cancelled,
    RequiresReboot,
}

impl RepairState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Proposed => "Proposed",
            Self::AwaitingApproval => "Awaiting approval",
            Self::Validating => "Validating",
            Self::Executing => "Executing",
            Self::Verifying => "Verifying",
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
            Self::PartiallySucceeded => "Partially succeeded",
            Self::Cancelled => "Cancelled",
            Self::RequiresReboot => "Requires reboot",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::Failed
                | Self::PartiallySucceeded
                | Self::Cancelled
                | Self::RequiresReboot
        )
    }
}
