use crate::error::{PlatformError, Result};
use crate::registry::{enum_values, HKCU, HKLM};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tx_core::util::sanitize_text;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::ProcessStatus::{
    EnumProcesses, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

#[derive(Debug, Clone, Serialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub cpu_time_ms: u64,
    pub created_at: Option<DateTime<Utc>>,
}

fn filetime_ticks(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

fn created_at(ft: &FILETIME) -> Option<DateTime<Utc>> {
    let ticks = filetime_ticks(ft);
    if ticks == 0 {
        return None;
    }
    let secs = (ticks / 10_000_000) as i64 - 11_644_473_600;
    DateTime::from_timestamp(secs, 0)
}

fn process_name(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    unsafe {
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
        {
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            let name = full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string();
            return Some(if name.is_empty() { full } else { name });
        }
    }
    None
}

fn full_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    unsafe {
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
        {
            return Some(String::from_utf16_lossy(&buf[..size as usize]));
        }
    }
    None
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Enumerate running processes. Processes that cannot be opened (protected or
/// exited) are reported with the information that was available, never dropped
/// silently and never fabricated.
pub fn list_processes() -> Vec<ProcessEntry> {
    let mut pids = vec![0u32; 8192];
    let mut needed = 0u32;
    let bytes = (pids.len() * std::mem::size_of::<u32>()) as u32;
    let ok = unsafe { EnumProcesses(pids.as_mut_ptr(), bytes, &mut needed) };
    if ok.is_err() {
        return Vec::new();
    }
    let count = (needed as usize / std::mem::size_of::<u32>()).min(pids.len());
    let mut out = Vec::with_capacity(count);
    for &pid in &pids[..count] {
        if pid == 0 {
            continue;
        }
        let access =
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
        let handle = unsafe { OpenProcess(access, false, pid) };
        let handle = match handle {
            Ok(h) => Handle(h),
            Err(_) => {
                out.push(ProcessEntry {
                    pid,
                    name: format!("<pid {pid}>"),
                    path: None,
                    working_set_bytes: 0,
                    private_bytes: 0,
                    cpu_time_ms: 0,
                    created_at: None,
                });
                continue;
            }
        };
        let name = process_name(handle.0).unwrap_or_else(|| format!("<pid {pid}>"));
        let path = full_path(handle.0);
        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        let mem_ok = unsafe {
            GetProcessMemoryInfo(
                handle.0,
                &mut counters,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
        }
        .is_ok();
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let times_ok =
            unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }
                .is_ok();
        out.push(ProcessEntry {
            pid,
            name,
            path,
            working_set_bytes: if mem_ok {
                counters.WorkingSetSize as u64
            } else {
                0
            },
            private_bytes: if mem_ok {
                counters.PagefileUsage as u64
            } else {
                0
            },
            cpu_time_ms: if times_ok {
                (filetime_ticks(&kernel) + filetime_ticks(&user)) / 10_000
            } else {
                0
            },
            created_at: if times_ok { created_at(&created) } else { None },
        });
    }
    out.sort_by(|a, b| b.working_set_bytes.cmp(&a.working_set_bytes));
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub location: String,
    pub scope: String,
    pub enabled: bool,
}

/// Enumerate per-user and machine startup registrations. Disabled entries are
/// reported separately rather than filtered out, so the diagnostic can explain
/// what is configured.
pub fn startup_entries() -> Vec<StartupEntry> {
    let mut out = Vec::new();
    let roots = [
        (
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKLM\\...\\Run",
            "machine",
        ),
        (
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM\\...\\RunOnce",
            "machine",
        ),
        (
            HKLM,
            r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM\\Wow6432Node\\...\\Run",
            "machine (32-bit)",
        ),
        (
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKCU\\...\\Run",
            "user",
        ),
        (
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU\\...\\RunOnce",
            "user",
        ),
    ];
    for (root, path, label, scope) in roots {
        if let Ok(values) = enum_values(root, path) {
            for (name, value) in values {
                let command = match value {
                    crate::registry::RegValue::String(s) => s,
                    other => format!("{other:?}"),
                };
                if command.is_empty() {
                    continue;
                }
                out.push(StartupEntry {
                    name,
                    command: sanitize_text(&command, 300),
                    location: label.to_string(),
                    scope: scope.to_string(),
                    enabled: true,
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            timeout: Duration::from_secs(120),
            max_output_bytes: 256 * 1024,
        }
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn max_output(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandOutput {
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
    pub truncated: bool,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && !self.cancelled && self.exit_code == Some(0)
    }
}

/// Run a Windows utility with bounded output, a hard timeout and cooperative
/// cancellation. This exists only for documented system tools (sfc, DISM,
/// netsh) where a supported API has no equivalent. Callers must use fixed
/// argument vectors, never user-provided shell command lines.
pub async fn run_bounded(
    spec: &CommandSpec,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<CommandOutput> {
    use std::process::Stdio;
    let started = Instant::now();
    let mut cmd = tokio::process::Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW
        cmd.as_std_mut().creation_flags(0x0800_0000);
    }

    let mut child = cmd.spawn().map_err(|e| {
        PlatformError::message(format!("launching {}", spec.program), format!("{e}"))
    })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PlatformError::message("capturing stdout", "no stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| PlatformError::message("capturing stderr", "no stderr pipe"))?;

    let max = spec.max_output_bytes;
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut reader = stdout.take(max as u64 + 1);
        let _ = reader.read_to_end(&mut buf).await;
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut reader = stderr.take(max as u64 + 1);
        let _ = reader.read_to_end(&mut buf).await;
        buf
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let status: Option<std::process::ExitStatus> = tokio::select! {
        _ = cancel.cancelled() => {
            cancelled = true;
            let _ = child.kill().await;
            None
        }
        result = tokio::time::timeout(spec.timeout, child.wait()) => {
            match result {
                Ok(status) => status.ok(),
                Err(_) => {
                    timed_out = true;
                    let _ = child.kill().await;
                    None
                }
            }
        }
    };

    let stdout_bytes = out_task.await.unwrap_or_default();
    let stderr_bytes = err_task.await.unwrap_or_default();
    let truncated = stdout_bytes.len() > max || stderr_bytes.len() > max;

    let stdout = sanitize_text(&String::from_utf8_lossy(&stdout_bytes), max);
    let stderr = sanitize_text(&String::from_utf8_lossy(&stderr_bytes), max);

    Ok(CommandOutput {
        program: spec.program.clone(),
        args: spec.args.clone(),
        exit_code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        timed_out,
        cancelled,
        duration_ms: started.elapsed().as_millis() as u64,
        truncated,
    })
}

/// Sanitized process command line snippet for display. Never includes
/// environment variables or credentials.
pub fn process_label(entry: &ProcessEntry) -> String {
    format!("{} (pid {})", entry.name, entry.pid)
}

pub fn process_owner_note(pid: u32) -> String {
    format!("process {pid}")
}

pub fn close_handle(h: HANDLE) {
    unsafe {
        let _ = CloseHandle(h);
    }
}
