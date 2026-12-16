//! Live timing of the built-in troubleshooters.
//!
//! Each troubleshooter gets one warm-up run, then `iterations` measured runs.
//! Wall time covers the whole engine call: availability check, probes,
//! finding construction and correlation. Results depend on the machine, the
//! network and current load, so the output is a Markdown table you can paste
//! into an issue or `docs/BENCHMARKS.md`.
//!
//! ```text
//! cargo run --release -p tx-diagnostics --example bench_probe -- 3
//! cargo run --release -p tx-diagnostics --example bench_probe -- 5 dns storage
//! ```

use std::sync::Arc;
use std::time::Instant;
use tx_core::{DiagnosticConfig, DiagnosticContext, Engine};

fn median(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let iterations: usize = args
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3)
        .clamp(1, 20);
    let filter: Vec<String> = args.collect();

    let registry = tx_diagnostics::builtin_registry();
    let engine = Engine::new(Arc::new(registry), DiagnosticConfig::default());
    let ctx = DiagnosticContext::new();
    let ids = if filter.is_empty() {
        engine.registry().ids()
    } else {
        filter
    };

    println!(
        "| Troubleshooter | Runs | Min (ms) | Median (ms) | Mean (ms) | Max (ms) | Checks | Findings |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");

    let mut grand_total = 0u64;
    for id in ids {
        // Warm-up: caches, COM initialization and first-touch costs are not part
        // of the measured runs.
        let _ = engine.run(&id, &ctx).await;

        let mut wall_ms = Vec::with_capacity(iterations);
        let mut checks = 0;
        let mut findings = 0;
        let mut failures = 0;
        for _ in 0..iterations {
            let started = Instant::now();
            match engine.run(&id, &ctx).await {
                Ok(report) => {
                    wall_ms.push(started.elapsed().as_millis() as u64);
                    checks = report.checks.len();
                    findings = report.findings.len();
                }
                Err(err) => {
                    failures += 1;
                    eprintln!("{id}: run failed: {err}");
                }
            }
        }

        if wall_ms.is_empty() {
            println!("| {id} | {iterations} | failed | failed | failed | failed | - | - |");
            continue;
        }
        let min = wall_ms.iter().copied().min().unwrap_or(0);
        let max = wall_ms.iter().copied().max().unwrap_or(0);
        let mean = wall_ms.iter().sum::<u64>() as f64 / wall_ms.len() as f64;
        grand_total += median(&wall_ms);
        println!(
            "| {id} | {}{} | {min} | {} | {mean:.1} | {max} | {checks} | {findings} |",
            wall_ms.len(),
            if failures > 0 {
                format!(" ({failures} failed)")
            } else {
                String::new()
            },
            median(&wall_ms)
        );
    }
    println!("\nMedian total across modules: {grand_total} ms");

    // Parallel full sweep: the same 19 modules with bounded concurrency. This
    // is a throughput number (wall time for the whole machine), not a
    // per-module latency.
    println!("\n### Parallel full sweep\n");
    println!("| Concurrency | Runs | Min (ms) | Median (ms) | Mean (ms) | Max (ms) | Errors |");
    println!("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    let all_ids = engine.registry().ids();
    let mut levels: Vec<usize> = vec![4, 8];
    let capped = all_ids.len().min(16);
    if !levels.contains(&capped) {
        levels.push(capped);
    }
    for concurrency in levels {
        if concurrency == 0 || concurrency > all_ids.len() {
            continue;
        }
        // Warm-up.
        let _ = engine
            .run_many_concurrent(&all_ids, &ctx, concurrency)
            .await;
        let mut wall_ms = Vec::with_capacity(iterations);
        let mut errors = 0;
        for _ in 0..iterations {
            let started = Instant::now();
            let runs = engine
                .run_many_concurrent(&all_ids, &ctx, concurrency)
                .await;
            wall_ms.push(started.elapsed().as_millis() as u64);
            errors += runs.iter().filter(|run| run.result.is_err()).count();
        }
        let min = wall_ms.iter().copied().min().unwrap_or(0);
        let max = wall_ms.iter().copied().max().unwrap_or(0);
        let mean = wall_ms.iter().sum::<u64>() as f64 / wall_ms.len().max(1) as f64;
        println!(
            "| {concurrency} | {} | {min} | {} | {mean:.1} | {max} | {errors} |",
            wall_ms.len(),
            median(&wall_ms)
        );
    }
}
