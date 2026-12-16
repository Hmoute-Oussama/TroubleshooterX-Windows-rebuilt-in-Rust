//! Benchmarks for every report format.
//!
//! Run with `cargo bench -p tx-reporting`.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::hint::black_box;
use tx_core::{
    CheckResult, CheckStatus, Confidence, DiagnosticReport, Finding, RecommendedAction, RootCause,
    Severity, Subsystem,
};
use tx_reporting::{ReportBundle, ReportFormat};
use uuid::Uuid;

fn report(findings: usize) -> DiagnosticReport {
    let now = chrono::Utc::now();
    let finding_list: Vec<Finding> = (0..findings)
        .map(|index| Finding {
            id: Uuid::new_v4(),
            code: format!("BENCH-{index}"),
            troubleshooter: "bench".to_string(),
            subsystem: Subsystem::Network,
            severity: if index % 7 == 0 {
                Severity::High
            } else {
                Severity::Low
            },
            confidence: Confidence::Probable,
            title: format!("Synthetic finding {index}"),
            description: "A finding with enough text to exercise wrapping and escaping <&>."
                .to_string(),
            detection_method: "benchmark probe".to_string(),
            possible_cause: Some("synthetic cause".to_string()),
            recommended_actions: vec![RecommendedAction::manual(
                "Do the thing",
                "Explanation of the manual action.",
            )],
            requires_admin: index % 3 == 0,
            evidence_ids: vec![Uuid::new_v4()],
            dependencies: Vec::new(),
            is_root_cause: index % 9 == 0,
            symptom_of: None,
            correlated_symptom_ids: Vec::new(),
        })
        .collect();
    DiagnosticReport {
        id: Uuid::new_v4(),
        troubleshooter_id: "bench".to_string(),
        troubleshooter_name: "Benchmark".to_string(),
        started_at: now,
        finished_at: now,
        duration_ms: 42,
        checks: (0..findings)
            .map(|index| CheckResult {
                id: format!("check-{index}"),
                title: format!("Check {index}"),
                status: if index % 5 == 0 {
                    CheckStatus::Failed
                } else {
                    CheckStatus::Passed
                },
                detail: "detail text for the check".to_string(),
                duration_ms: 3,
                evidence_ids: Vec::new(),
            })
            .collect(),
        findings: finding_list.clone(),
        evidence: finding_list
            .iter()
            .map(|finding| tx_core::Evidence {
                id: finding.evidence_ids[0],
                source: "benchmark".to_string(),
                category: "synthetic".to_string(),
                collected_at: now,
                description: "Synthetic evidence value".to_string(),
                value: serde_json::json!({ "ok": true, "items": [1, 2, 3], "text": "value" }),
                truncated: false,
            })
            .collect(),
        root_causes: finding_list
            .iter()
            .filter(|finding| finding.is_root_cause)
            .map(|finding| RootCause {
                finding_id: finding.id,
                code: finding.code.clone(),
                title: finding.title.clone(),
                explanation: "most fundamental detected problem".to_string(),
                confidence: Confidence::Confirmed,
                evidence_ids: finding.evidence_ids.clone(),
                symptom_finding_ids: Vec::new(),
            })
            .collect(),
        cancelled: false,
        notes: vec!["A note for the report".to_string()],
        collection_errors: Vec::new(),
    }
}

fn bundle() -> ReportBundle {
    ReportBundle::new((0..5).map(|_| report(20)).collect())
}

fn bench_formats(c: &mut Criterion) {
    let bundle = bundle();
    let mut group = c.benchmark_group("report_render");
    for format in [
        ReportFormat::Text,
        ReportFormat::Markdown,
        ReportFormat::Json,
        ReportFormat::Html,
    ] {
        group.bench_with_input(
            BenchmarkId::from_parameter(format.label()),
            &format,
            |b, format| b.iter(|| black_box(bundle.render(*format))),
        );
    }
    group.finish();
}

criterion_group!(benches, bench_formats);
criterion_main!(benches);
