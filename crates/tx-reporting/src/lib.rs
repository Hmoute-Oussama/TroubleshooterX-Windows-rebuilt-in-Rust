//! Report rendering: plain text, JSON and offline HTML.
//!
//! A report is a pure function of the engine output. Nothing is re-derived and
//! nothing is embellished: findings, evidence and collection errors are printed
//! exactly as they were produced.

use serde::{Deserialize, Serialize};
use tx_core::{DiagnosticReport, PlatformSummary, RepairAuditRecord};

pub mod html;
pub mod text;

/// Output format for a report export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Text,
    Markdown,
    Json,
    Html,
}

impl ReportFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "Plain text",
            Self::Markdown => "Markdown",
            Self::Json => "JSON",
            Self::Html => "HTML",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Text => "txt",
            Self::Markdown => "md",
            Self::Json => "json",
            Self::Html => "html",
        }
    }
}

/// One or more diagnostic runs plus optional repairs, exported together.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportBundle {
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub platform: Option<PlatformSummary>,
    pub reports: Vec<DiagnosticReport>,
    pub repairs: Vec<RepairAuditRecord>,
}

impl ReportBundle {
    pub fn new(reports: Vec<DiagnosticReport>) -> Self {
        Self {
            generated_at: chrono::Utc::now(),
            platform: None,
            reports,
            repairs: Vec::new(),
        }
    }

    pub fn with_platform(mut self, platform: PlatformSummary) -> Self {
        self.platform = Some(platform);
        self
    }

    pub fn with_repairs(mut self, repairs: Vec<RepairAuditRecord>) -> Self {
        self.repairs = repairs;
        self
    }

    /// Total findings across every report.
    pub fn total_findings(&self) -> usize {
        self.reports
            .iter()
            .map(|report| report.findings.len())
            .sum()
    }

    /// Total root causes across every report.
    pub fn total_root_causes(&self) -> usize {
        self.reports
            .iter()
            .map(|report| report.root_causes.len())
            .sum()
    }

    /// Render the bundle in the requested format.
    pub fn render(&self, format: ReportFormat) -> String {
        match format {
            ReportFormat::Text => text::render_bundle(self, false),
            ReportFormat::Markdown => text::render_bundle(self, true),
            ReportFormat::Json => serde_json::to_string_pretty(self)
                .unwrap_or_else(|err| format!("{{\"error\":\"{err}\"}}")),
            ReportFormat::Html => html::render_bundle(self),
        }
    }
}

/// Render a single report.
pub fn render_report(report: &DiagnosticReport, format: ReportFormat) -> String {
    ReportBundle::new(vec![report.clone()]).render(format)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tx_core::{
        CheckResult, CheckStatus, Confidence, DiagnosticReport, Finding, RootCause, Severity,
        Subsystem,
    };
    use uuid::Uuid;

    fn report() -> DiagnosticReport {
        let now = chrono::Utc::now();
        DiagnosticReport {
            id: Uuid::new_v4(),
            troubleshooter_id: "dns".to_string(),
            troubleshooter_name: "DNS".to_string(),
            started_at: now,
            finished_at: now,
            duration_ms: 77,
            checks: vec![CheckResult {
                id: "dns-client-service".to_string(),
                title: "DNS Client service".to_string(),
                status: CheckStatus::Passed,
                detail: "Dnscache is Running".to_string(),
                duration_ms: 2,
                evidence_ids: Vec::new(),
            }],
            findings: vec![Finding {
                id: Uuid::new_v4(),
                code: "DNS-NO-SERVERS".to_string(),
                troubleshooter: "dns".to_string(),
                subsystem: Subsystem::Dns,
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                title: "No DNS servers configured".to_string(),
                description: "Names cannot be resolved.".to_string(),
                detection_method: "GetAdaptersAddresses".to_string(),
                possible_cause: Some("DHCP supplied no DNS server".to_string()),
                recommended_actions: vec![tx_core::RecommendedAction::manual(
                    "Set a DNS server",
                    "Configure a resolver on the adapter.",
                )],
                requires_admin: false,
                evidence_ids: Vec::new(),
                dependencies: Vec::new(),
                is_root_cause: true,
                symptom_of: None,
                correlated_symptom_ids: Vec::new(),
            }],
            evidence: Vec::new(),
            root_causes: vec![RootCause {
                finding_id: Uuid::new_v4(),
                code: "DNS-NO-SERVERS".to_string(),
                title: "No DNS servers configured".to_string(),
                explanation: "most fundamental problem".to_string(),
                confidence: Confidence::Confirmed,
                evidence_ids: Vec::new(),
                symptom_finding_ids: Vec::new(),
            }],
            cancelled: false,
            notes: vec!["a note".to_string()],
            collection_errors: Vec::new(),
        }
    }

    #[test]
    fn text_contains_finding_and_check() {
        let out = render_report(&report(), ReportFormat::Text);
        assert!(out.contains("DNS-NO-SERVERS"));
        assert!(out.contains("No DNS servers configured"));
        assert!(out.contains("Dnscache is Running"));
    }

    #[test]
    fn html_escapes_content() {
        let mut report = report();
        report.findings[0].title = "a <b> & c".to_string();
        let out = render_report(&report, ReportFormat::Html);
        assert!(out.contains("a &lt;b&gt; &amp; c"));
        assert!(out.contains("<!DOCTYPE html>"));
    }

    #[test]
    fn json_round_trips_bundle() {
        let bundle = ReportBundle::new(vec![report()]);
        let json = bundle.render(ReportFormat::Json);
        let parsed: ReportBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.reports.len(), 1);
        assert_eq!(parsed.total_findings(), 1);
    }

    #[test]
    fn markdown_uses_headings() {
        let out = render_report(&report(), ReportFormat::Markdown);
        assert!(out.contains("## "));
        assert!(out.contains("DNS-NO-SERVERS"));
    }
}
