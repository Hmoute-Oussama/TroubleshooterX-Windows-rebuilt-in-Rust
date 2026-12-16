use crate::error::DiagnosticError;
use crate::types::*;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Tunable, serializable limits for a diagnostic session. Every probe must
/// respect these so that a single hung API can never hang the whole run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticConfig {
    pub network_timeout_ms: u64,
    pub dns_timeout_ms: u64,
    pub event_lookback_hours: u32,
    pub max_events_per_query: u32,
    pub max_evidence_chars: usize,
    pub max_event_xml_chars: usize,
    pub command_timeout_ms: u64,
    pub total_run_timeout_ms: u64,
    pub internet_probe_hosts: Vec<(String, u16)>,
    pub dns_probe_hosts: Vec<String>,
    pub collect_event_logs: bool,
}

impl Default for DiagnosticConfig {
    fn default() -> Self {
        Self {
            network_timeout_ms: 2_500,
            dns_timeout_ms: 4_000,
            event_lookback_hours: 72,
            max_events_per_query: 30,
            max_evidence_chars: 24_000,
            max_event_xml_chars: 6_000,
            command_timeout_ms: 180_000,
            total_run_timeout_ms: 600_000,
            internet_probe_hosts: vec![
                ("www.msftconnecttest.com".to_string(), 443),
                ("1.1.1.1".to_string(), 53),
            ],
            dns_probe_hosts: vec![
                "www.msftconnecttest.com".to_string(),
                "www.microsoft.com".to_string(),
            ],
            collect_event_logs: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgressEvent {
    Started {
        troubleshooter: String,
        at: chrono::DateTime<Utc>,
    },
    Step {
        troubleshooter: String,
        message: String,
    },
    Check {
        troubleshooter: String,
        check_id: String,
        title: String,
        status: CheckStatus,
    },
    Finished {
        troubleshooter: String,
        cancelled: bool,
        findings: usize,
        duration_ms: u64,
    },
    RepairStep {
        repair_id: String,
        message: String,
    },
}

/// Lightweight progress fan-out. Modules emit human readable steps; the engine
/// also emits lifecycle events. Used by the UI and by tracing.
#[derive(Clone, Default)]
pub struct ProgressSink {
    tx: Option<UnboundedSender<ProgressEvent>>,
}

impl ProgressSink {
    pub fn channel() -> (Self, tokio::sync::mpsc::UnboundedReceiver<ProgressEvent>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (Self { tx: Some(tx) }, rx)
    }

    pub fn emit(&self, event: ProgressEvent) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(event);
        }
    }

    pub fn step(&self, troubleshooter: &str, message: impl Into<String>) {
        let message = message.into();
        tracing::debug!(troubleshooter, %message, "diagnostic step");
        self.emit(ProgressEvent::Step {
            troubleshooter: troubleshooter.to_string(),
            message,
        });
    }
}

/// Everything a troubleshooter needs. Cheap to clone; the cancellation token
/// and progress channel are shared.
#[derive(Clone)]
pub struct DiagnosticContext {
    pub session_id: Uuid,
    pub cancel: CancellationToken,
    pub progress: ProgressSink,
    pub elevated: bool,
    pub config: DiagnosticConfig,
    pub data_dir: PathBuf,
    /// Optional focus for the run, e.g. a hostname to resolve or a device id.
    pub target: Option<String>,
    pub started_at: chrono::DateTime<Utc>,
}

impl DiagnosticContext {
    pub fn new() -> Self {
        Self {
            session_id: Uuid::new_v4(),
            cancel: CancellationToken::new(),
            progress: ProgressSink::default(),
            elevated: crate::util::is_process_elevated_hint(),
            config: DiagnosticConfig::default(),
            data_dir: crate::util::default_data_dir(),
            target: None,
            started_at: Utc::now(),
        }
    }

    pub fn builder() -> DiagnosticContextBuilder {
        DiagnosticContextBuilder::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn check_cancelled(&self) -> Result<(), DiagnosticError> {
        if self.is_cancelled() {
            Err(DiagnosticError::Cancelled)
        } else {
            Ok(())
        }
    }
}

impl Default for DiagnosticContext {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
pub struct DiagnosticContextBuilder {
    elevated: Option<bool>,
    progress: Option<ProgressSink>,
    config: Option<DiagnosticConfig>,
    data_dir: Option<PathBuf>,
    target: Option<String>,
    cancel: Option<CancellationToken>,
}

impl DiagnosticContextBuilder {
    pub fn elevated(mut self, value: bool) -> Self {
        self.elevated = Some(value);
        self
    }
    pub fn progress(mut self, sink: ProgressSink) -> Self {
        self.progress = Some(sink);
        self
    }
    pub fn config(mut self, config: DiagnosticConfig) -> Self {
        self.config = Some(config);
        self
    }
    pub fn data_dir(mut self, dir: PathBuf) -> Self {
        self.data_dir = Some(dir);
        self
    }
    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }
    pub fn cancellation(mut self, token: CancellationToken) -> Self {
        self.cancel = Some(token);
        self
    }
    pub fn build(self) -> DiagnosticContext {
        let mut ctx = DiagnosticContext::new();
        if let Some(v) = self.elevated {
            ctx.elevated = v;
        }
        if let Some(v) = self.progress {
            ctx.progress = v;
        }
        if let Some(v) = self.config {
            ctx.config = v;
        }
        if let Some(v) = self.data_dir {
            ctx.data_dir = v;
        }
        if let Some(v) = self.target {
            ctx.target = Some(v);
        }
        if let Some(v) = self.cancel {
            ctx.cancel = v;
        }
        ctx
    }
}

/// A collection scope used by a single troubleshooter run. Encapsulates the
/// bounded evidence buffer, check records and findings, and enforces the
/// evidence size limits and sensitive-value filtering.
pub struct DiagnosticScope {
    pub ctx: DiagnosticContext,
    checks: Vec<CheckResult>,
    findings: Vec<Finding>,
    evidence: Vec<Evidence>,
    notes: Vec<String>,
    errors: Vec<String>,
    started: Instant,
    started_at: chrono::DateTime<Utc>,
    module: String,
}

impl DiagnosticScope {
    pub fn new(ctx: &DiagnosticContext) -> Self {
        Self {
            ctx: ctx.clone(),
            checks: Vec::new(),
            findings: Vec::new(),
            evidence: Vec::new(),
            notes: Vec::new(),
            errors: Vec::new(),
            started: Instant::now(),
            started_at: ctx.started_at,
            module: "diagnostics".to_string(),
        }
    }

    pub fn with_module(ctx: &DiagnosticContext, module: impl Into<String>) -> Self {
        let mut scope = Self::new(ctx);
        scope.module = module.into();
        scope
    }

    pub fn step(&self, message: impl Into<String>) {
        self.ctx.progress.step(&self.module, message);
    }

    pub fn is_cancelled(&self) -> bool {
        self.ctx.is_cancelled()
    }

    pub fn check_cancelled(&self) -> Result<(), DiagnosticError> {
        self.ctx.check_cancelled()
    }

    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    pub fn error(&mut self, error: impl Into<String>) {
        let e = error.into();
        tracing::warn!(%e, "diagnostic collection error");
        self.errors.push(e);
    }

    pub fn record(&mut self, check: CheckResult) {
        self.ctx.progress.emit(ProgressEvent::Check {
            troubleshooter: self.module.clone(),
            check_id: check.id.clone(),
            title: check.title.clone(),
            status: check.status,
        });
        self.checks.push(check);
    }

    /// Associate the scope with the module id so progress events are tagged.
    pub fn set_module(&mut self, module: impl Into<String>) {
        self.module = module.into();
    }

    pub fn check(
        &mut self,
        check_id: impl Into<String>,
        title: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        let check = CheckResult {
            id: check_id.into(),
            title: title.into(),
            status,
            detail: detail.clone(),
            duration_ms: 0,
            evidence_ids: Vec::new(),
        };
        tracing::debug!(status = ?status, check = %check.id, detail = %detail, "check");
        self.record(check);
    }

    pub fn check_timed(
        &mut self,
        check_id: impl Into<String>,
        title: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
        elapsed: Duration,
        evidence_ids: Vec<Uuid>,
    ) {
        self.checks.push(CheckResult {
            id: check_id.into(),
            title: title.into(),
            status,
            detail: detail.into(),
            duration_ms: elapsed.as_millis() as u64,
            evidence_ids,
        });
    }

    pub fn pass(&mut self, id: &str, title: &str, detail: impl Into<String>) {
        self.check(id, title, CheckStatus::Passed, detail);
    }

    pub fn warn(&mut self, id: &str, title: &str, detail: impl Into<String>) {
        self.check(id, title, CheckStatus::Warning, detail);
    }

    pub fn fail(&mut self, id: &str, title: &str, detail: impl Into<String>) {
        self.check(id, title, CheckStatus::Failed, detail);
    }

    pub fn skip(&mut self, id: &str, title: &str, detail: impl Into<String>) {
        self.check(id, title, CheckStatus::Skipped, detail);
    }

    /// Store structured evidence, applying size limits and redaction.
    pub fn evidence<T: Serialize>(
        &mut self,
        source: impl Into<String>,
        category: impl Into<String>,
        description: impl Into<String>,
        value: &T,
    ) -> Uuid {
        let raw = serde_json::to_value(value)
            .unwrap_or_else(|e| serde_json::json!({ "serialization_error": e.to_string() }));
        self.evidence_value(source, category, description, raw)
    }

    pub fn evidence_value(
        &mut self,
        source: impl Into<String>,
        category: impl Into<String>,
        description: impl Into<String>,
        value: serde_json::Value,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let mut value = crate::util::redact_json(value);
        let text = serde_json::to_string_pretty(&value).unwrap_or_default();
        let truncated = text.chars().count() > self.ctx.config.max_evidence_chars;
        if truncated {
            let preview: String = text
                .chars()
                .take(self.ctx.config.max_evidence_chars)
                .collect();
            value = serde_json::json!({
                "truncated": true,
                "original_chars": text.chars().count(),
                "preview": preview,
            });
        }
        let ev = Evidence {
            id,
            source: source.into(),
            category: category.into(),
            collected_at: Utc::now(),
            description: description.into(),
            value,
            truncated,
        };
        if self.evidence.len() < 512 {
            self.evidence.push(ev);
        } else {
            tracing::warn!("evidence buffer full; dropping item");
        }
        id
    }

    pub fn add_finding(&mut self, draft: FindingDraft) -> Uuid {
        let id = Uuid::new_v4();
        let mut actions = draft.recommended_actions;
        for a in &mut actions {
            if draft.requires_admin {
                a.requires_admin = true;
            }
        }
        let finding = Finding {
            id,
            code: draft.code,
            troubleshooter: draft.troubleshooter,
            subsystem: draft.subsystem,
            severity: draft.severity,
            confidence: draft.confidence,
            title: draft.title,
            description: draft.description,
            detection_method: draft.detection_method,
            possible_cause: draft.possible_cause,
            recommended_actions: actions,
            requires_admin: draft.requires_admin,
            evidence_ids: draft.evidence_ids,
            dependencies: draft.dependencies,
            is_root_cause: false,
            symptom_of: None,
            correlated_symptom_ids: Vec::new(),
        };
        tracing::info!(code = %finding.code, severity = ?finding.severity, "finding");
        self.findings.push(finding);
        id
    }

    pub fn finish(self, troubleshooter_id: &str, troubleshooter_name: &str) -> DiagnosticReport {
        let duration_ms = self.started.elapsed().as_millis() as u64;
        DiagnosticReport {
            id: Uuid::new_v4(),
            troubleshooter_id: troubleshooter_id.to_string(),
            troubleshooter_name: troubleshooter_name.to_string(),
            started_at: self.started_at,
            finished_at: Utc::now(),
            duration_ms,
            checks: self.checks,
            findings: self.findings,
            evidence: self.evidence,
            root_causes: Vec::new(),
            cancelled: self.ctx.is_cancelled(),
            notes: self.notes,
            collection_errors: self.errors,
        }
    }
}

/// Builder used by modules to declare a finding and its correlation
/// dependencies without depending on the correlation internals.
#[derive(Debug, Clone)]
pub struct FindingDraft {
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
    pub evidence_ids: Vec<Uuid>,
    pub dependencies: Vec<String>,
}

impl FindingDraft {
    pub fn new(
        code: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        subsystem: Subsystem,
        severity: Severity,
        confidence: Confidence,
    ) -> Self {
        Self {
            code: code.into(),
            troubleshooter: String::new(),
            subsystem,
            severity,
            confidence,
            title: title.into(),
            description: description.into(),
            detection_method: String::new(),
            possible_cause: None,
            recommended_actions: Vec::new(),
            requires_admin: false,
            evidence_ids: Vec::new(),
            dependencies: Vec::new(),
        }
    }

    pub fn troubleshooter(mut self, id: impl Into<String>) -> Self {
        self.troubleshooter = id.into();
        self
    }
    pub fn detection(mut self, method: impl Into<String>) -> Self {
        self.detection_method = method.into();
        self
    }
    pub fn cause(mut self, cause: impl Into<String>) -> Self {
        self.possible_cause = Some(cause.into());
        self
    }
    pub fn admin(mut self, required: bool) -> Self {
        self.requires_admin = required;
        self
    }
    pub fn evidence(mut self, ids: &[Uuid]) -> Self {
        self.evidence_ids = ids.to_vec();
        self
    }
    pub fn dependency(mut self, code: impl Into<String>) -> Self {
        self.dependencies.push(code.into());
        self
    }
    pub fn dependencies(mut self, codes: &[&str]) -> Self {
        self.dependencies
            .extend(codes.iter().map(|c| c.to_string()));
        self
    }
    pub fn action(mut self, action: RecommendedAction) -> Self {
        self.recommended_actions.push(action);
        self
    }
    pub fn actions(mut self, actions: Vec<RecommendedAction>) -> Self {
        self.recommended_actions = actions;
        self
    }
}
