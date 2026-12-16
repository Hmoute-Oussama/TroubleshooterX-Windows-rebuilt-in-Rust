use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Subsystem a finding belongs to. Used for grouping and for the correlation
/// graph (network stack layers share a subsystem family).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subsystem {
    Network,
    Dns,
    Wifi,
    Bluetooth,
    Audio,
    WindowsUpdate,
    Printing,
    SystemFiles,
    Storage,
    Services,
    Devices,
    Display,
    Performance,
    Security,
    System,
}

impl Subsystem {
    pub fn label(self) -> &'static str {
        match self {
            Self::Network => "Network",
            Self::Dns => "DNS",
            Self::Wifi => "Wi-Fi",
            Self::Bluetooth => "Bluetooth",
            Self::Audio => "Audio",
            Self::WindowsUpdate => "Windows Update",
            Self::Printing => "Printing",
            Self::SystemFiles => "System files",
            Self::Storage => "Storage",
            Self::Services => "Services",
            Self::Devices => "Devices",
            Self::Display => "Display",
            Self::Performance => "Performance",
            Self::Security => "Security",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Informational",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

/// How strongly the collected evidence supports a finding.
///
/// * `Confirmed` - a direct observation proves the condition.
/// * `Probable`  - several observations agree but no single direct proof.
/// * `Potential` - configuration smells that may or may not cause harm.
/// * `Informational` - an observation worth surfacing, not a problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Informational,
    Potential,
    Probable,
    Confirmed,
}

impl Confidence {
    pub fn score(self) -> u8 {
        match self {
            Self::Informational => 10,
            Self::Potential => 45,
            Self::Probable => 75,
            Self::Confirmed => 95,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Informational => "Informational",
            Self::Potential => "Potential issue",
            Self::Probable => "Probable",
            Self::Confirmed => "Confirmed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    Warning,
    Failed,
    Skipped,
    Error,
    Cancelled,
}

impl CheckStatus {
    pub fn is_problem(self) -> bool {
        matches!(self, Self::Failed | Self::Error | Self::Warning)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Warning => "Warning",
            Self::Failed => "Failed",
            Self::Skipped => "Skipped",
            Self::Error => "Error",
            Self::Cancelled => "Cancelled",
        }
    }
}

/// A single deterministic diagnostic probe and its outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub evidence_ids: Vec<Uuid>,
}

/// Structured evidence item. `value` is always JSON so the UI/report can render
/// it generically while modules keep type safety.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: Uuid,
    pub source: String,
    pub category: String,
    pub collected_at: DateTime<Utc>,
    pub description: String,
    pub value: serde_json::Value,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecommendedAction {
    /// Identifier of a registered repair action, when an automated repair exists.
    pub repair_id: Option<String>,
    pub label: String,
    pub explanation: String,
    pub disruptive: bool,
    pub requires_admin: bool,
    /// Stable target for the repair (service name, adapter index...).
    #[serde(default)]
    pub target: Option<String>,
}

impl RecommendedAction {
    pub fn manual(label: impl Into<String>, explanation: impl Into<String>) -> Self {
        Self {
            repair_id: None,
            label: label.into(),
            explanation: explanation.into(),
            disruptive: false,
            requires_admin: false,
            target: None,
        }
    }

    pub fn repair(
        repair_id: impl Into<String>,
        label: impl Into<String>,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            repair_id: Some(repair_id.into()),
            label: label.into(),
            explanation: explanation.into(),
            disruptive: false,
            requires_admin: false,
            target: None,
        }
    }

    pub fn admin(mut self) -> Self {
        self.requires_admin = true;
        self
    }

    pub fn disruptive(mut self) -> Self {
        self.disruptive = true;
        self
    }

    /// Name the concrete object the repair will act on.
    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }
}

/// A diagnosed problem with the evidence that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    /// Stable machine-readable diagnostic code, e.g. `NET-GATEWAY-UNREACHABLE`.
    pub code: String,
    pub troubleshooter: String,
    pub subsystem: Subsystem,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub detection_method: String,
    pub possible_cause: Option<String>,
    pub recommended_actions: Vec<RecommendedAction>,
    pub requires_admin: bool,
    #[serde(default)]
    pub evidence_ids: Vec<Uuid>,
    /// Codes of findings that are *more fundamental* than this one. Used by the
    /// correlation engine; not persisted as user-facing content.
    #[serde(skip)]
    pub dependencies: Vec<String>,
    /// Set by the correlation engine.
    #[serde(default)]
    pub is_root_cause: bool,
    #[serde(default)]
    pub symptom_of: Option<Uuid>,
    #[serde(default)]
    pub correlated_symptom_ids: Vec<Uuid>,
}

/// A root cause conclusion derived from the finding dependency graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootCause {
    pub finding_id: Uuid,
    pub code: String,
    pub title: String,
    pub explanation: String,
    pub confidence: Confidence,
    pub evidence_ids: Vec<Uuid>,
    pub symptom_finding_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub id: Uuid,
    pub troubleshooter_id: String,
    pub troubleshooter_name: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
    pub root_causes: Vec<RootCause>,
    pub cancelled: bool,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Non-fatal collection errors, kept so a module never hides a failure.
    #[serde(default)]
    pub collection_errors: Vec<String>,
}

impl DiagnosticReport {
    pub fn problem_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= Severity::Low)
            .count()
    }

    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    pub fn find_evidence(&self, id: Uuid) -> Option<&Evidence> {
        self.evidence.iter().find(|e| e.id == id)
    }

    pub fn evidence_for(&self, finding: &Finding) -> Vec<&Evidence> {
        finding
            .evidence_ids
            .iter()
            .filter_map(|id| self.find_evidence(*id))
            .collect()
    }
}

/// A generic name/value snapshot captured before a repair so it can be audited
/// and, when supported, restored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub id: Uuid,
    pub kind: String,
    pub created_at: DateTime<Utc>,
    pub description: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformSummary {
    pub computer_name: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub architecture: String,
    pub elevated: bool,
    pub collected_at: DateTime<Utc>,
    pub extra: BTreeMap<String, String>,
}
