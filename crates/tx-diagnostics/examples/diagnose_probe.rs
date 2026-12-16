//! Developer probe: runs selected built-in troubleshooters and prints the
//! real report. Run with `cargo run -p tx-diagnostics --example diagnose_probe`.

use std::sync::Arc;
use tx_core::{DiagnosticConfig, DiagnosticContext, Engine};

#[tokio::main]
async fn main() {
    let registry = tx_diagnostics::builtin_registry();
    let engine = Engine::new(Arc::new(registry), DiagnosticConfig::default());
    let ctx = DiagnosticContext::new();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let ids = if args.is_empty() {
        vec!["network".to_string(), "dns".to_string()]
    } else {
        args
    };

    for id in ids {
        println!("\n===== {id} =====");
        match engine.run(&id, &ctx).await {
            Ok(report) => {
                println!(
                    "checks={} findings={} roots={} duration={} ms cancelled={}",
                    report.checks.len(),
                    report.findings.len(),
                    report.root_causes.len(),
                    report.duration_ms,
                    report.cancelled
                );
                for check in &report.checks {
                    println!(
                        "  [{}] {} - {}",
                        check.status.label(),
                        check.id,
                        check.detail
                    );
                }
                for finding in &report.findings {
                    println!(
                        "  FINDING {} {:?}/{:?} root={} symptom_of={:?} evidence={} deps={:?}",
                        finding.code,
                        finding.severity,
                        finding.confidence,
                        finding.is_root_cause,
                        finding.symptom_of,
                        finding.evidence_ids.len(),
                        finding.dependencies
                    );
                    println!("    {}", finding.title);
                    println!("    {}", finding.description);
                }
                for root in &report.root_causes {
                    println!(
                        "  ROOT {} ({}) symptoms={} :: {}",
                        root.code,
                        root.confidence.label(),
                        root.symptom_finding_ids.len(),
                        root.explanation
                    );
                }
                for note in &report.notes {
                    println!("  NOTE {note}");
                }
                for error in &report.collection_errors {
                    println!("  COLLECTION ERROR {error}");
                }
            }
            Err(err) => println!("  RUN FAILED: {err}"),
        }
    }
}
