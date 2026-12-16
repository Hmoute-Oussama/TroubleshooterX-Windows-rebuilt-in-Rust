//! Self-contained offline HTML export.
//!
//! No scripts, no external stylesheets or fonts: the document renders the same
//! with no network access and can be archived or printed to PDF.

use std::fmt::Write as _;
use tx_core::{DiagnosticReport, Finding, Severity};

use crate::ReportBundle;

fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

const STYLE: &str = r#"
:root { color-scheme: light dark; }
body { font-family: "Segoe UI", system-ui, sans-serif; margin: 0; padding: 24px; line-height: 1.5;
       background: #fafafa; color: #1d1d1f; }
main { max-width: 1080px; margin: 0 auto; }
h1 { font-size: 1.6rem; margin: 0 0 4px; }
h2 { font-size: 1.25rem; margin: 32px 0 8px; border-bottom: 1px solid #d9d9de; padding-bottom: 4px; }
h3 { font-size: 1.05rem; margin: 24px 0 8px; }
.meta { color: #5f5f66; font-size: .9rem; }
.card { background: #fff; border: 1px solid #e3e3e8; border-radius: 8px; padding: 16px; margin: 12px 0; }
.badge { display: inline-block; border-radius: 999px; padding: 1px 10px; font-size: .78rem;
         font-weight: 600; margin-right: 6px; }
.info { background: #e8eef7; color: #1b3a63; }
.low { background: #eef4e6; color: #3d5a1e; }
.medium { background: #fff4d6; color: #6b4c00; }
.high { background: #fde7d8; color: #7a2e00; }
.critical { background: #fbdcdc; color: #7a1010; }
.root { border-left: 4px solid #c23b22; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; }
th, td { text-align: left; padding: 4px 8px; border-bottom: 1px solid #ececf0; vertical-align: top; }
pre { background: #f2f2f5; padding: 8px; border-radius: 6px; overflow-x: auto; font-size: .82rem; white-space: pre-wrap; }
ul { margin: 4px 0 4px 20px; padding: 0; }
.small { font-size: .85rem; color: #5f5f66; }
details summary { cursor: pointer; font-weight: 600; }
@media (prefers-color-scheme: dark) {
  body { background: #161618; color: #ececf1; }
  .card { background: #1e1e21; border-color: #333338; }
  h2 { border-color: #333338; }
  th, td { border-color: #2c2c31; }
  pre { background: #26262b; }
  .meta, .small { color: #a0a0aa; }
}
"#;

fn render_finding(out: &mut String, finding: &Finding) {
    let _ = writeln!(
        out,
        "<div class=\"card {}\">",
        if finding.is_root_cause { "root" } else { "" }
    );
    let _ = writeln!(
        out,
        "<div><span class=\"badge {}\">{:?}</span><strong>{}</strong> <span class=\"small\">{}</span>{}</div>",
        severity_class(finding.severity),
        finding.severity,
        escape(&finding.title),
        escape(&finding.code),
        if finding.is_root_cause {
            "<span class=\"badge high\">Root cause</span>"
        } else {
            ""
        }
    );
    let _ = writeln!(out, "<p>{}</p>", escape(&finding.description));
    let _ = writeln!(
        out,
        "<div class=\"small\">Subsystem {:?} | confidence {:?} | admin required: {} | finding {}</div>",
        finding.subsystem, finding.confidence, finding.requires_admin, finding.id
    );
    let _ = writeln!(
        out,
        "<div class=\"small\">Detection: {}</div>",
        escape(&finding.detection_method)
    );
    if let Some(cause) = &finding.possible_cause {
        let _ = writeln!(
            out,
            "<div class=\"small\">Possible cause: {}</div>",
            escape(cause)
        );
    }
    if !finding.recommended_actions.is_empty() {
        let _ = writeln!(out, "<div class=\"small\">Recommended actions</div><ul>");
        for action in &finding.recommended_actions {
            let _ = writeln!(
                out,
                "<li><strong>{}</strong> - {}{}</li>",
                escape(&action.label),
                escape(&action.explanation),
                action
                    .repair_id
                    .as_ref()
                    .map(|id| format!(" <span class=\"small\">[repair {id}]</span>"))
                    .unwrap_or_default()
            );
        }
        let _ = writeln!(out, "</ul>");
    }
    let _ = writeln!(out, "</div>");
}

fn render_report(out: &mut String, report: &DiagnosticReport) {
    let _ = writeln!(
        out,
        "<h2>{} <span class=\"small\">{}</span></h2>",
        escape(&report.troubleshooter_name),
        escape(&report.troubleshooter_id)
    );
    let _ = writeln!(
        out,
        "<div class=\"meta\">Started {} | finished {} | {} ms | cancelled: {}</div>",
        report.started_at.to_rfc3339(),
        report.finished_at.to_rfc3339(),
        report.duration_ms,
        report.cancelled
    );

    if !report.root_causes.is_empty() {
        let _ = writeln!(out, "<h3>Root causes</h3><ul>");
        for root in &report.root_causes {
            let _ = writeln!(
                out,
                "<li><strong>{}</strong> ({:?}) - {} <span class=\"small\">({} symptom(s))</span></li>",
                escape(&root.code),
                root.confidence,
                escape(&root.title),
                root.symptom_finding_ids.len()
            );
        }
        let _ = writeln!(out, "</ul>");
    }

    if !report.findings.is_empty() {
        let _ = writeln!(out, "<h3>Findings</h3>");
        for finding in &report.findings {
            render_finding(out, finding);
        }
    }

    if !report.checks.is_empty() {
        let _ = writeln!(
            out,
            "<h3>Checks</h3><table><thead><tr><th>Status</th><th>Check</th><th>ms</th><th>Detail</th></tr></thead><tbody>"
        );
        for check in &report.checks {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(check.status.label()),
                escape(&check.id),
                check.duration_ms,
                escape(&check.detail)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    if !report.evidence.is_empty() {
        let _ = writeln!(out, "<h3>Evidence</h3>");
        for item in &report.evidence {
            let json = serde_json::to_string_pretty(&item.value).unwrap_or_default();
            let json = if json.chars().count() > 4000 {
                format!("{}…", json.chars().take(4000).collect::<String>())
            } else {
                json
            };
            let _ = writeln!(
                out,
                "<details class=\"card\"><summary>{} [{}] {}</summary><div class=\"small\">{}{}</div><pre>{}</pre></details>",
                escape(&item.source),
                escape(&item.category),
                escape(&item.description),
                item.id,
                if item.truncated { " (truncated)" } else { "" },
                escape(&json)
            );
        }
    }

    if !report.notes.is_empty() {
        let _ = writeln!(out, "<h3>Notes</h3><ul>");
        for note in &report.notes {
            let _ = writeln!(out, "<li>{}</li>", escape(note));
        }
        let _ = writeln!(out, "</ul>");
    }

    if !report.collection_errors.is_empty() {
        let _ = writeln!(out, "<h3>Collection errors</h3><ul>");
        for error in &report.collection_errors {
            let _ = writeln!(out, "<li>{}</li>", escape(error));
        }
        let _ = writeln!(out, "</ul>");
    }
}

pub fn render_bundle(bundle: &ReportBundle) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>TroubleshooterX report</title><style>{STYLE}</style></head><body><main>"
    );
    let _ = writeln!(out, "<h1>TroubleshooterX report</h1>");
    let _ = writeln!(
        out,
        "<div class=\"meta\">Generated {} | {} run(s) | {} finding(s) | {} root cause(s) | {} repair(s)</div>",
        bundle.generated_at.to_rfc3339(),
        bundle.reports.len(),
        bundle.total_findings(),
        bundle.total_root_causes(),
        bundle.repairs.len()
    );

    if let Some(platform) = &bundle.platform {
        let _ = writeln!(
            out,
            "<div class=\"card\"><strong>{}</strong><div class=\"small\">{} {} (build {}) | {} | elevated: {}</div>",
            escape(&platform.computer_name),
            escape(&platform.os_name),
            escape(&platform.os_version),
            escape(&platform.os_build),
            escape(&platform.architecture),
            platform.elevated
        );
        for (key, value) in &platform.extra {
            let _ = writeln!(
                out,
                "<div class=\"small\">{}: {}</div>",
                escape(key),
                escape(value)
            );
        }
        let _ = writeln!(out, "</div>");
    }

    for report in &bundle.reports {
        render_report(&mut out, report);
    }

    if !bundle.repairs.is_empty() {
        let _ = writeln!(out, "<h2>Repair audit</h2>");
        for repair in &bundle.repairs {
            let _ = writeln!(
                out,
                "<div class=\"card\"><strong>{}</strong> <span class=\"small\">{}</span><div class=\"small\">{} | state {:?} | approved: {} | elevated: {}</div>",
                escape(&repair.action_title),
                escape(&repair.action_id),
                repair.requested_at.to_rfc3339(),
                repair.state,
                repair.approved_by_user,
                repair.elevated
            );
            if let Some(summary) = &repair.execution_summary {
                let _ = writeln!(out, "<div>{}</div>", escape(summary));
            }
            if let Some(verification) = &repair.verification {
                let _ = writeln!(
                    out,
                    "<div class=\"small\">Verification: resolved={} - {}</div>",
                    verification.resolved,
                    escape(&verification.summary)
                );
            }
            if let Some(error) = &repair.error {
                let _ = writeln!(out, "<div class=\"small\">Error: {}</div>", escape(error));
            }
            let _ = writeln!(out, "</div>");
        }
    }

    let _ = writeln!(out, "</main></body></html>");
    out
}
