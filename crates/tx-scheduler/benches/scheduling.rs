//! Scheduler computation benchmarks.
//!
//! Run with `cargo bench -p tx-scheduler`.

use chrono::Utc;
use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use std::hint::black_box;
use tx_scheduler::{Schedule, ScheduledTask, Scheduler};

fn bench_schedule(c: &mut Criterion) {
    let now = Utc::now();
    let daily = Schedule::Daily {
        hour: 3,
        minute: 30,
        offset_minutes: 60,
    };
    c.bench_function("scheduler/next_daily", |b| {
        b.iter(|| black_box(daily.next_after(black_box(now))))
    });

    let interval = Schedule::Interval { seconds: 300 };
    c.bench_function("scheduler/next_interval", |b| {
        b.iter(|| black_box(interval.next_after(black_box(now))))
    });

    let mut scheduler = Scheduler::new();
    for index in 0..100 {
        scheduler.add(ScheduledTask::new(
            format!("task {index}"),
            vec!["dns".to_string()],
            Schedule::Interval { seconds: 60 },
        ));
    }
    let later = now + chrono::Duration::seconds(61);
    c.bench_function("scheduler/take_due_100_tasks", |b| {
        b.iter_batched(
            || scheduler.clone(),
            |mut copy| black_box(copy.take_due(later).len()),
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(benches, bench_schedule);
criterion_main!(benches);
