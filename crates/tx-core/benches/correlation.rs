//! Micro-benchmarks for root-cause correlation and evidence redaction.
//!
//! Run with `cargo bench -p tx-core`.

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use std::hint::black_box;
use tx_core::{correlate, Confidence, DiagnosticReport, Finding, Severity, Subsystem};
use uuid::Uuid;

fn finding(index: usize, dependency: Option<usize>) -> Finding {
    Finding {
        id: Uuid::new_v4(),
        code: format!("BENCH-{index}"),
        troubleshooter: "bench".to_string(),
        subsystem: Subsystem::System,
        severity: Severity::Medium,
        confidence: Confidence::Probable,
        title: format!("Synthetic finding {index}"),
        description: "Synthetic finding used by the correlation benchmark.".to_string(),
        detection_method: "benchmark".to_string(),
        possible_cause: None,
        recommended_actions: Vec::new(),
        requires_admin: false,
        evidence_ids: Vec::new(),
        dependencies: dependency
            .map(|d| vec![format!("BENCH-{d}")])
            .unwrap_or_default(),
        is_root_cause: false,
        symptom_of: None,
        correlated_symptom_ids: Vec::new(),
    }
}

fn report(count: usize) -> DiagnosticReport {
    let now = chrono::Utc::now();
    DiagnosticReport {
        id: Uuid::new_v4(),
        troubleshooter_id: "bench".to_string(),
        troubleshooter_name: "Benchmark".to_string(),
        started_at: now,
        finished_at: now,
        duration_ms: 0,
        checks: Vec::new(),
        findings: (0..count)
            .map(|index| {
                finding(
                    index,
                    if index % 5 == 0 {
                        None
                    } else {
                        Some(index - 1)
                    },
                )
            })
            .collect(),
        evidence: Vec::new(),
        root_causes: Vec::new(),
        cancelled: false,
        notes: Vec::new(),
        collection_errors: Vec::new(),
    }
}

fn bench_correlate(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlate");
    for count in [10usize, 100, 500] {
        let template = report(count);
        group.bench_with_input(BenchmarkId::from_parameter(count), &count, |b, _| {
            b.iter_batched(
                || template.clone(),
                |mut report| {
                    correlate(&mut report);
                    black_box(report.root_causes.len())
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn bench_redaction(c: &mut Criterion) {
    let mut map = serde_json::Map::new();
    for index in 0..200 {
        map.insert(
            format!("field_{index}"),
            serde_json::json!({
                "value": index,
                "nested": ["a", "b", { "token": "secret", "path": "C:\\data" }],
            }),
        );
    }
    let value = serde_json::Value::Object(map);
    c.bench_function("redact_json/200_fields", |b| {
        b.iter(|| tx_core::util::redact_json(black_box(value.clone())))
    });
}

criterion_group!(benches, bench_correlate, bench_redaction);
criterion_main!(benches);
