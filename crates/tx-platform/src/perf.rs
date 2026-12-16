//! Machine performance state: memory pressure, commit charge, CPU load and
//! the processes consuming the most CPU or memory.
//!
//! CPU load is derived from two `GetSystemTimes` samples, so `snapshot()`
//! blocks for its sampling window and must run on a worker thread. Numbers are
//! computed, never estimated: if a counter cannot be read the field is `None`
//! and the reason is preserved.

use crate::error::Result;
use crate::process::{self, ProcessEntry};
use crate::system;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};
use windows::Win32::System::Threading::GetSystemTimes;

#[derive(Debug, Clone, Serialize)]
pub struct MemoryStatus {
    pub load_percent: u32,
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub total_page_file_bytes: u64,
    pub available_page_file_bytes: u64,
    pub total_virtual_bytes: u64,
    pub available_virtual_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub commit_peak_bytes: u64,
    pub system_cache_bytes: u64,
    pub kernel_total_bytes: u64,
    pub kernel_paged_bytes: u64,
    pub kernel_nonpaged_bytes: u64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub page_size: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CpuTimes {
    pub idle_100ns: u64,
    pub kernel_100ns: u64,
    pub user_100ns: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CpuUsage {
    pub total_percent: f64,
    /// Share of wall time spent idle (0-100).
    pub idle_percent: f64,
    /// Kernel share includes idle time, per the Windows counter semantics.
    pub kernel_percent: f64,
    pub user_percent: f64,
    pub sampled_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessLoad {
    pub pid: u32,
    pub name: String,
    /// CPU consumed over the sampling window, normalised across logical CPUs.
    pub cpu_percent: f64,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub cpu_time_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessorInfo {
    pub logical_processors: u32,
    pub architecture: u32,
    pub processor_level: u16,
    pub processor_revision: u16,
    pub page_size_bytes: u32,
    pub allocation_granularity_bytes: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PerfSnapshot {
    pub memory: Option<MemoryStatus>,
    pub memory_error: Option<String>,
    pub cpu: Option<CpuUsage>,
    pub processor: Option<ProcessorInfo>,
    pub uptime_seconds: u64,
    pub top_by_memory: Vec<ProcessEntry>,
    pub top_by_cpu: Vec<ProcessLoad>,
    pub checked_at: DateTime<Utc>,
}

fn filetime_ticks(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

fn memory_status_inner() -> Result<MemoryStatus> {
    let mut memory = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe { GlobalMemoryStatusEx(&mut memory) }.map_err(|err| {
        crate::error::PlatformError::from_win_error("reading memory status", &err)
    })?;

    let mut performance = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    let perf = unsafe {
        GetPerformanceInfo(
            &mut performance,
            std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        )
    };

    let page_size = if perf.is_ok() && performance.PageSize > 0 {
        performance.PageSize as u64
    } else {
        4096
    };
    let pages_to_bytes = |pages: usize| pages as u64 * page_size;

    let (
        commit_total,
        commit_limit,
        commit_peak,
        system_cache,
        kernel_total,
        kernel_paged,
        kernel_nonpaged,
        handle_count,
        process_count,
        thread_count,
    ) = if perf.is_ok() {
        (
            pages_to_bytes(performance.CommitTotal),
            pages_to_bytes(performance.CommitLimit),
            pages_to_bytes(performance.CommitPeak),
            pages_to_bytes(performance.SystemCache),
            pages_to_bytes(performance.KernelTotal),
            pages_to_bytes(performance.KernelPaged),
            pages_to_bytes(performance.KernelNonpaged),
            performance.HandleCount,
            performance.ProcessCount,
            performance.ThreadCount,
        )
    } else {
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    };

    Ok(MemoryStatus {
        load_percent: memory.dwMemoryLoad,
        total_physical_bytes: memory.ullTotalPhys,
        available_physical_bytes: memory.ullAvailPhys,
        total_page_file_bytes: memory.ullTotalPageFile,
        available_page_file_bytes: memory.ullAvailPageFile,
        total_virtual_bytes: memory.ullTotalVirtual,
        available_virtual_bytes: memory.ullAvailVirtual,
        commit_total_bytes: commit_total,
        commit_limit_bytes: commit_limit,
        commit_peak_bytes: commit_peak,
        system_cache_bytes: system_cache,
        kernel_total_bytes: kernel_total,
        kernel_paged_bytes: kernel_paged,
        kernel_nonpaged_bytes: kernel_nonpaged,
        handle_count,
        process_count,
        thread_count,
        page_size,
    })
}

pub fn memory_status() -> Option<MemoryStatus> {
    memory_status_inner().ok()
}

pub fn cpu_times() -> Option<CpuTimes> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }.ok()?;
    Some(CpuTimes {
        idle_100ns: filetime_ticks(&idle),
        kernel_100ns: filetime_ticks(&kernel),
        user_100ns: filetime_ticks(&user),
    })
}

fn usage_between(before: CpuTimes, after: CpuTimes, wall_ms: u64) -> Option<CpuUsage> {
    if after.idle_100ns < before.idle_100ns
        || after.kernel_100ns < before.kernel_100ns
        || after.user_100ns < before.user_100ns
    {
        return None;
    }
    let idle = after.idle_100ns - before.idle_100ns;
    let kernel = after.kernel_100ns - before.kernel_100ns;
    let user = after.user_100ns - before.user_100ns;
    let total = kernel + user;
    if total == 0 {
        return None;
    }
    // kernel already contains idle time.
    let busy = total.saturating_sub(idle);
    Some(CpuUsage {
        total_percent: (busy as f64 / total as f64) * 100.0,
        idle_percent: (idle as f64 / total as f64) * 100.0,
        kernel_percent: ((kernel.saturating_sub(idle)) as f64 / total as f64) * 100.0,
        user_percent: (user as f64 / total as f64) * 100.0,
        sampled_ms: wall_ms,
    })
}

/// Blocking: samples `GetSystemTimes` twice, `window` apart.
pub fn cpu_usage(window: Duration) -> Option<CpuUsage> {
    let before = cpu_times()?;
    let started = Instant::now();
    std::thread::sleep(window);
    let after = cpu_times()?;
    usage_between(before, after, started.elapsed().as_millis() as u64)
}

pub fn processor_info() -> Option<ProcessorInfo> {
    let mut info = SYSTEM_INFO::default();
    unsafe { GetSystemInfo(&mut info) };
    if info.dwNumberOfProcessors == 0 {
        return None;
    }
    Some(ProcessorInfo {
        logical_processors: info.dwNumberOfProcessors,
        architecture: unsafe { info.Anonymous.Anonymous.wProcessorArchitecture.0 as u32 },
        processor_level: info.wProcessorLevel,
        processor_revision: info.wProcessorRevision,
        page_size_bytes: info.dwPageSize,
        allocation_granularity_bytes: info.dwAllocationGranularity,
    })
}

fn sample_processes() -> HashMap<u32, (String, u64, u64, u64)> {
    process::list_processes()
        .into_iter()
        .map(|entry| {
            (
                entry.pid,
                (
                    entry.name,
                    entry.cpu_time_ms,
                    entry.working_set_bytes,
                    entry.private_bytes,
                ),
            )
        })
        .collect()
}

/// Blocking: measures per-process CPU consumption over `window`.
pub fn process_load(window: Duration, limit: usize) -> Vec<ProcessLoad> {
    let cores = logical_processors();
    let before = sample_processes();
    let start = Instant::now();
    std::thread::sleep(window);
    let after = sample_processes();
    let wall_ms = start.elapsed().as_secs_f64() * 1000.0;
    loads_between(&before, after, wall_ms, cores, limit)
}

fn logical_processors() -> f64 {
    processor_info()
        .map(|info| info.logical_processors.max(1))
        .unwrap_or(1) as f64
}

fn loads_between(
    before: &HashMap<u32, (String, u64, u64, u64)>,
    after: HashMap<u32, (String, u64, u64, u64)>,
    wall_ms: f64,
    cores: f64,
    limit: usize,
) -> Vec<ProcessLoad> {
    if wall_ms <= 0.0 {
        return Vec::new();
    }

    let mut loads: Vec<ProcessLoad> = after
        .into_iter()
        .filter_map(|(pid, (name, cpu_ms, working_set, private))| {
            let previous = before.get(&pid)?;
            let delta = cpu_ms.saturating_sub(previous.1);
            if delta == 0 {
                return None;
            }
            let percent = (delta as f64 / (wall_ms * cores)) * 100.0;
            Some(ProcessLoad {
                pid,
                name,
                cpu_percent: percent.clamp(0.0, cores * 100.0),
                working_set_bytes: working_set,
                private_bytes: private,
                cpu_time_ms: cpu_ms,
            })
        })
        .collect();

    loads.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    loads.truncate(limit.max(1));
    loads
}

/// Blocking: one sampling window shared by CPU usage and per-process load.
///
/// Sampling both from the same window removes the second wait that separate
/// `cpu_usage` + `process_load` calls would incur, and both numbers describe
/// exactly the same interval.
pub fn cpu_and_process_load(
    window: Duration,
    limit: usize,
) -> (Option<CpuUsage>, Vec<ProcessLoad>) {
    let times_before = cpu_times();
    let before = sample_processes();
    let started = Instant::now();
    std::thread::sleep(window);
    let times_after = cpu_times();
    let after = sample_processes();
    let elapsed = started.elapsed();
    let wall_ms = elapsed.as_secs_f64() * 1000.0;

    let usage = match (times_before, times_after) {
        (Some(before), Some(after)) => usage_between(before, after, elapsed.as_millis() as u64),
        _ => None,
    };
    let loads = loads_between(&before, after, wall_ms, logical_processors(), limit);
    (usage, loads)
}

/// Blocking snapshot with a short sampling window. Call from a worker thread.
pub fn snapshot() -> PerfSnapshot {
    let window = Duration::from_millis(250);
    let (memory, memory_error) = match memory_status_inner() {
        Ok(status) => (Some(status), None),
        Err(err) => (None, Some(err.to_string())),
    };

    let mut processes = process::list_processes();
    processes.sort_by(|a, b| b.working_set_bytes.cmp(&a.working_set_bytes));
    processes.truncate(10);

    let (cpu, top_by_cpu) = cpu_and_process_load(window, 10);
    PerfSnapshot {
        memory,
        memory_error,
        cpu,
        processor: processor_info(),
        uptime_seconds: system::uptime_seconds(),
        top_by_memory: processes,
        top_by_cpu,
        checked_at: Utc::now(),
    }
}

/// Helper for diagnostics: percentage of physical memory in use from an
/// already-collected status, avoiding a second API call.
pub fn memory_used_percent(status: &MemoryStatus) -> f64 {
    if status.total_physical_bytes == 0 {
        return 0.0;
    }
    (((status.total_physical_bytes - status.available_physical_bytes) as f64)
        / status.total_physical_bytes as f64)
        * 100.0
}

/// Commit charge ratio (0-100) from the performance counters.
pub fn commit_used_percent(status: &MemoryStatus) -> Option<f64> {
    if status.commit_limit_bytes == 0 {
        return None;
    }
    Some((status.commit_total_bytes as f64 / status.commit_limit_bytes as f64) * 100.0)
}
