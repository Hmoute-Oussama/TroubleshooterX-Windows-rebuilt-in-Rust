//! SQLite history benchmarks.
//!
//! Run with `cargo bench -p tx-history`.

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use tx_core::{
    CheckResult, CheckStatus, Confidence, DiagnosticReport, Finding, Severity, Subsystem,
};
use tx_history::HistoryStore;
use uuid::Uuid;

fn report(index: usize) -> DiagnosticReport {
    let now = chrono::Utc::now();
    DiagnosticReport {
        id: Uuid::new_v4(),
        troubleshooter_id: format!("module-{index}"),
        troubleshooter_name: format!("Module {index}"),
        started_at: now,
        finished_at: now,
        duration_ms: 12,
        checks: vec![CheckResult {
            id: "check".to_string(),
            title: "Check".to_string(),
            status: CheckStatus::Passed,
            detail: "detail".to_string(),
            duration_ms: 1,
            evidence_ids: Vec::new(),
        }],
        findings: vec![Finding {
            id: Uuid::new_v4(),
            code: "BENCH-FINDING".to_string(),
            troubleshooter: "bench".to_string(),
            subsystem: Subsystem::Storage,
            severity: Severity::Medium,
            confidence: Confidence::Probable,
            title: "Synthetic finding".to_string(),
            description: "Synthetic description".to_string(),
            detection_method: "benchmark".to_string(),
            possible_cause: None,
            recommended_actions: Vec::new(),
            requires_admin: false,
            evidence_ids: Vec::new(),
            dependencies: Vec::new(),
            is_root_cause: true,
            symptom_of: None,
            correlated_symptom_ids: Vec::new(),
        }],
        evidence: Vec::new(),
        root_causes: Vec::new(),
        cancelled: false,
        notes: Vec::new(),
        collection_errors: Vec::new(),
    }
}

fn bench_history(c: &mut Criterion) {
    let store = HistoryStore::open_in_memory().expect("in-memory history");
    for index in 0..100 {
        store.save_report(&report(index)).expect("seed report");
    }
    let template = report(0);
    let id = template.id;

    c.bench_function("history/save_report", |b| {
        b.iter(|| {
            let mut copy = template.clone();
            // Replace the same row so the database does not grow during the run.
            copy.id = id;
            store.save_report(black_box(&copy)).expect("save");
        })
    });

    c.bench_function("history/get_report", |b| {
        b.iter(|| black_box(store.get_report(black_box(id)).expect("get")))
    });

    c.bench_function("history/list_50", |b| {
        b.iter(|| black_box(store.list_reports(50).expect("list")))
    });

    c.bench_function("history/counts", |b| {
        b.iter(|| black_box(store.counts().expect("counts")))
    });
}

criterion_group!(benches, bench_history);
criterion_main!(benches);
