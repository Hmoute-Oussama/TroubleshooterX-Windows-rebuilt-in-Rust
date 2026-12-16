//! Performance troubleshooter: memory pressure, commit charge, CPU load and
//! the processes responsible.
//!
//! CPU load comes from two `GetSystemTimes` samples and memory from
//! `GlobalMemoryStatusEx` / `GetPerformanceInfo`. A counter that cannot be
//! read is reported as unavailable, never as zero.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::perf::{self, PerfSnapshot};

use crate::util;

pub const ID: &str = "performance";
pub const NAME: &str = "System Performance";

const CODE_MEMORY: &str = "PERF-MEMORY-PRESSURE";
const CODE_COMMIT: &str = "PERF-COMMIT-PRESSURE";
const CODE_CPU: &str = "PERF-HIGH-CPU";
const CODE_MEMORY_UNREADABLE: &str = "PERF-MEMORY-UNREADABLE";
const CODE_CPU_UNREADABLE: &str = "PERF-CPU-UNREADABLE";

pub struct PerformanceTroubleshooter;

#[async_trait]
impl Troubleshooter for PerformanceTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Samples CPU load, physical and commit memory pressure and the top consumers."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Performance
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn top_cpu_note(snapshot: &PerfSnapshot) -> String {
    snapshot
        .top_by_cpu
        .iter()
        .take(3)
        .map(|process| format!("{} ({:.1}%)", process.name, process.cpu_percent))
        .collect::<Vec<_>>()
        .join(", ")
}

fn top_memory_note(snapshot: &PerfSnapshot) -> String {
    snapshot
        .top_by_memory
        .iter()
        .take(3)
        .map(|process| {
            format!(
                "{} ({})",
                process.name,
                crate::util::bytes(process.working_set_bytes)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);

    // 1. Snapshot (CPU sampling blocks for a short window).
    scope.step("Sampling CPU, memory and process load");
    let started = Instant::now();
    let snapshot: PerfSnapshot =
        match util::call("performance snapshot", Duration::from_secs(25), {
            perf::snapshot
        })
        .await
        {
            Ok(snapshot) => snapshot,
            Err(err) => {
                scope.error(format!("performance sampling failed to run: {err}"));
                scope.add_finding(
                    FindingDraft::new(
                        CODE_CPU_UNREADABLE,
                        "Performance counters could not be sampled",
                        format!("The performance probe did not complete: {err}"),
                        Subsystem::Performance,
                        Severity::Low,
                        Confidence::Confirmed,
                    )
                    .troubleshooter(ID)
                    .detection("GetSystemTimes / GlobalMemoryStatusEx"),
                );
                return Ok(scope.finish(ID, NAME));
            }
        };
    let evidence = scope.evidence(
        "Windows performance counters",
        "performance_snapshot",
        "Memory, commit, CPU and top process snapshot",
        &snapshot,
    );

    let memory_used = snapshot
        .memory
        .as_ref()
        .map(perf::memory_used_percent)
        .unwrap_or(0.0);
    let commit_used = snapshot.memory.as_ref().and_then(perf::commit_used_percent);
    let cpu_used = snapshot.cpu.map(|cpu| cpu.total_percent);

    util::record(
        &mut scope,
        "perf-memory",
        "Memory",
        match &snapshot.memory {
            None => CheckStatus::Error,
            Some(_) if memory_used >= 90.0 => CheckStatus::Failed,
            Some(_) if memory_used >= 80.0 => CheckStatus::Warning,
            Some(_) => CheckStatus::Passed,
        },
        match &snapshot.memory {
            Some(status) => format!(
                "{:.1}% physical used ({} free of {}), commit {:.1}% of {}",
                memory_used,
                crate::util::bytes(status.available_physical_bytes),
                crate::util::bytes(status.total_physical_bytes),
                commit_used.unwrap_or(0.0),
                crate::util::bytes(status.commit_limit_bytes)
            ),
            None => format!(
                "Memory status unavailable: {}",
                snapshot.memory_error.clone().unwrap_or_default()
            ),
        },
        started,
        vec![evidence],
    );

    util::record(
        &mut scope,
        "perf-cpu",
        "CPU",
        match cpu_used {
            None => CheckStatus::Error,
            Some(percent) if percent >= 90.0 => CheckStatus::Warning,
            Some(_) => CheckStatus::Passed,
        },
        match (cpu_used, snapshot.cpu) {
            (Some(percent), Some(cpu)) => format!(
                "{percent:.1}% total over {} ms (kernel {:.1}%, user {:.1}%); top: {}",
                cpu.sampled_ms,
                cpu.kernel_percent,
                cpu.user_percent,
                top_cpu_note(&snapshot)
            ),
            _ => "CPU usage could not be sampled".to_string(),
        },
        started,
        vec![evidence],
    );

    // Findings.
    if snapshot.memory.is_none() {
        scope.add_finding(
            FindingDraft::new(
                CODE_MEMORY_UNREADABLE,
                "Memory counters are unavailable",
                format!(
                    "GlobalMemoryStatusEx / GetPerformanceInfo did not return data: {}",
                    snapshot
                        .memory_error
                        .clone()
                        .unwrap_or_else(|| "unknown error".to_string())
                ),
                Subsystem::Performance,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GlobalMemoryStatusEx / GetPerformanceInfo")
            .evidence(&[evidence]),
        );
    } else {
        if memory_used >= 80.0 {
            let severity = if memory_used >= 92.0 {
                Severity::High
            } else {
                Severity::Medium
            };
            scope.add_finding(
                FindingDraft::new(
                    CODE_MEMORY,
                    "Physical memory is under pressure",
                    format!(
                        "{:.1}% of physical memory is in use ({} free of {}). The largest working sets are {}.",
                        memory_used,
                        crate::util::bytes(
                            snapshot
                                .memory
                                .as_ref()
                                .map(|status| status.available_physical_bytes)
                                .unwrap_or(0)
                        ),
                        crate::util::bytes(
                            snapshot
                                .memory
                                .as_ref()
                                .map(|status| status.total_physical_bytes)
                                .unwrap_or(0)
                        ),
                        top_memory_note(&snapshot)
                    ),
                    Subsystem::Performance,
                    severity,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("GlobalMemoryStatusEx")
                .evidence(&[evidence])
                .cause("Many applications, a memory leak, or insufficient installed memory")
                .action(RecommendedAction::manual(
                    "Close or restart heavy applications",
                    "Identify the top consumers above, close what is not needed, and consider more RAM if this recurs.",
                )),
            );
        }

        if let Some(commit) = commit_used {
            if commit >= 90.0 {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_COMMIT,
                        "Commit charge is near its limit",
                        format!(
                            "{:.1}% of the commit limit is in use. New allocations can start failing.",
                            commit
                        ),
                        Subsystem::Performance,
                        if commit >= 97.0 {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        Confidence::Confirmed,
                    )
                    .troubleshooter(ID)
                    .detection("GetPerformanceInfo commit counters")
                    .evidence(&[evidence])
                    .cause("Paging file too small for the current workload, or a process leaking memory")
                    .dependencies(&[CODE_MEMORY])
                    .action(RecommendedAction::manual(
                        "Increase virtual memory or close applications",
                        "Close the top consumers; if the commit limit is genuinely too small, enlarge the system-managed paging file.",
                    )),
                );
            }
        }
    }

    if let Some(percent) = cpu_used {
        if percent >= 90.0 {
            scope.add_finding(
                FindingDraft::new(
                    CODE_CPU,
                    "CPU load is very high",
                    format!(
                        "{percent:.1}% total CPU was measured during the sampling window. Top processes: {}.",
                        top_cpu_note(&snapshot)
                    ),
                    Subsystem::Performance,
                    Severity::Medium,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("Two GetSystemTimes samples over the sampling window")
                .evidence(&[evidence])
                .cause("A busy or runaway process, indexing, updates, or thermal throttling")
                .action(RecommendedAction::manual(
                    "Investigate the top CPU consumers",
                    "Check the processes listed above, let maintenance finish, and verify cooling if load stays high.",
                )),
            );
        }
    } else {
        scope.add_finding(
            FindingDraft::new(
                CODE_CPU_UNREADABLE,
                "CPU usage could not be sampled",
                "GetSystemTimes did not return two usable samples.",
                Subsystem::Performance,
                Severity::Low,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetSystemTimes")
            .evidence(&[evidence]),
        );
    }

    if snapshot.uptime_seconds >= 30 * 24 * 3600 {
        scope.note(format!(
            "The system has been running for {:.1} days. A restart can clear accumulated leaks and pending servicing.",
            snapshot.uptime_seconds as f64 / 86400.0
        ));
    }

    Ok(scope.finish(ID, NAME))
}
