//! Plain-text and Markdown rendering.

use std::fmt::Write as _;
use tx_core::{DiagnosticReport, Finding, Severity};

use crate::ReportBundle;

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "INFO",
        Severity::Low => "LOW",
        Severity::Medium => "MEDIUM",
        Severity::High => "HIGH",
        Severity::Critical => "CRITICAL",
    }
}

fn heading(out: &mut String, markdown: bool, level: usize, text: &str) {
    if markdown {
        let _ = writeln!(out, "\n{} {text}\n", "#".repeat(level));
    } else {
        let _ = writeln!(out, "\n{text}\n{}", "-".repeat(text.len()));
    }
}

fn one_line(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn render_finding(out: &mut String, markdown: bool, finding: &Finding) {
    let marker = if finding.is_root_cause {
        " [ROOT CAUSE]"
    } else {
        ""
    };
    let title = format!(
        "{}{} {} - {}",
        severity_label(finding.severity),
        marker,
        finding.code,
        finding.title
    );
    if markdown {
        let _ = writeln!(out, "### {title}\n");
    } else {
        let _ = writeln!(out, "{title}");
    }
    let _ = writeln!(out, "  {}", one_line(&finding.description));
    let _ = writeln!(
        out,
        "  Subsystem: {:?} | Confidence: {:?} | Needs admin: {}",
        finding.subsystem, finding.confidence, finding.requires_admin
    );
    let _ = writeln!(
        out,
        "  Detected by: {}",
        one_line(&finding.detection_method)
    );
    if let Some(cause) = &finding.possible_cause {
        let _ = writeln!(out, "  Possible cause: {}", one_line(cause));
    }
    for action in &finding.recommended_actions {
        match &action.repair_id {
            Some(id) => {
                let _ = writeln!(
                    out,
                    "  Action: {} [{id}{}{}] - {}",
                    action.label,
                    if action.requires_admin { ", admin" } else { "" },
                    if action.disruptive {
                        ", disruptive"
                    } else {
                        ""
                    },
                    one_line(&action.explanation)
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "  Action: {} - {}",
                    action.label,
                    one_line(&action.explanation)
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "  Evidence: {} item(s) recorded",
        finding.evidence_ids.len()
    );
    let _ = writeln!(out, "  Finding id: {}", finding.id);
}

pub fn render_report(out: &mut String, markdown: bool, report: &DiagnosticReport) {
    heading(
        out,
        markdown,
        2,
        &format!(
            "{} ({})",
            report.troubleshooter_name, report.troubleshooter_id
        ),
    );
    let _ = writeln!(
        out,
        "Started: {} | Finished: {} | Duration: {} ms | Cancelled: {}",
        report.started_at.to_rfc3339(),
        report.finished_at.to_rfc3339(),
        report.duration_ms,
        report.cancelled
    );
    let _ = writeln!(
        out,
        "Checks: {} | Findings: {} | Root causes: {} | Collection errors: {}",
        report.checks.len(),
        report.findings.len(),
        report.root_causes.len(),
        report.collection_errors.len()
    );

    if !report.root_causes.is_empty() {
        heading(out, markdown, 3, "Root causes");
        for root in &report.root_causes {
            let _ = writeln!(
                out,
                "- {} ({:?}): {} - {} symptom(s)",
                root.code,
                root.confidence,
                one_line(&root.title),
                root.symptom_finding_ids.len()
            );
            let _ = writeln!(out, "  {}", one_line(&root.explanation));
        }
    }

    if !report.findings.is_empty() {
        heading(out, markdown, 3, "Findings");
        for finding in &report.findings {
            render_finding(out, markdown, finding);
        }
    }

    if !report.checks.is_empty() {
        heading(out, markdown, 3, "Checks");
        for check in &report.checks {
            let _ = writeln!(
                out,
                "- [{}] {} ({} ms): {}",
                check.status.label(),
                check.id,
                check.duration_ms,
                one_line(&check.detail)
            );
        }
    }

    if !report.evidence.is_empty() {
        heading(out, markdown, 3, "Evidence");
        for item in &report.evidence {
            let value = one_line(&serde_json::to_string(&item.value).unwrap_or_default());
            let value = if value.chars().count() > 600 {
                format!("{}…", value.chars().take(600).collect::<String>())
            } else {
                value
            };
            let _ = writeln!(
                out,
                "- {} [{}] {}: {}{}",
                item.id,
                item.category,
                item.source,
                value,
                if item.truncated { " (truncated)" } else { "" }
            );
        }
    }

    if !report.notes.is_empty() {
        heading(out, markdown, 3, "Notes");
        for note in &report.notes {
            let _ = writeln!(out, "- {}", one_line(note));
        }
    }

    if !report.collection_errors.is_empty() {
        heading(out, markdown, 3, "Collection errors");
        for error in &report.collection_errors {
            let _ = writeln!(out, "- {}", one_line(error));
        }
    }
}

pub fn render_bundle(bundle: &ReportBundle, markdown: bool) -> String {
    let mut out = String::new();
    heading(&mut out, markdown, 1, "TroubleshooterX report");
    let _ = writeln!(out, "Generated: {}", bundle.generated_at.to_rfc3339());
    let _ = writeln!(
        out,
        "Runs: {} | Findings: {} | Root causes: {} | Repairs: {}",
        bundle.reports.len(),
        bundle.total_findings(),
        bundle.total_root_causes(),
        bundle.repairs.len()
    );

    if let Some(platform) = &bundle.platform {
        heading(&mut out, markdown, 2, "System");
        let _ = writeln!(
            out,
            "{} | {} {} (build {}) | {} | elevated: {}",
            platform.computer_name,
            platform.os_name,
            platform.os_version,
            platform.os_build,
            platform.architecture,
            platform.elevated
        );
        for (key, value) in &platform.extra {
            let _ = writeln!(out, "- {key}: {value}");
        }
    }

    for report in &bundle.reports {
        render_report(&mut out, markdown, report);
    }

    if !bundle.repairs.is_empty() {
        heading(&mut out, markdown, 2, "Repair audit");
        for repair in &bundle.repairs {
            let _ = writeln!(
                out,
                "- {} {} [{}] approved={} elevated={}",
                repair.requested_at.to_rfc3339(),
                repair.action_title,
                repair.action_id,
                repair.approved_by_user,
                repair.elevated
            );
            let _ = writeln!(out, "  State: {:?}", repair.state);
            if let Some(summary) = &repair.execution_summary {
                let _ = writeln!(out, "  Execution: {}", one_line(summary));
            }
            if let Some(verification) = &repair.verification {
                let _ = writeln!(
                    out,
                    "  Verification: resolved={} - {}",
                    verification.resolved,
                    one_line(&verification.summary)
                );
            }
            if let Some(error) = &repair.error {
                let _ = writeln!(out, "  Error: {}", one_line(error));
            }
        }
    }

    out
}
