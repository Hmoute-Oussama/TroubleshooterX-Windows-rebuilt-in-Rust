use crate::error::{PlatformError, Result};
use crate::util::{from_pwstr, from_wide_buffer, to_wide};
use serde::Serialize;
use std::mem::size_of;
use windows::core::PCWSTR;
use windows::Win32::System::Services::*;

#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub state_code: u32,
    pub start_type: String,
    pub start_type_code: u32,
    pub process_id: u32,
    pub win32_exit_code: u32,
    pub service_exit_code: u32,
    pub binary_path: Option<String>,
    pub account: Option<String>,
    pub dependencies: Vec<String>,
    pub can_be_stopped: bool,
    pub can_be_paused: bool,
    pub is_driver: bool,
}

impl ServiceInfo {
    pub fn is_running(&self) -> bool {
        self.state_code == SERVICE_RUNNING.0
    }
    pub fn is_stopped(&self) -> bool {
        self.state_code == SERVICE_STOPPED.0
    }
    pub fn is_demand_start(&self) -> bool {
        self.start_type_code == SERVICE_DEMAND_START.0
    }
    pub fn is_disabled(&self) -> bool {
        self.start_type_code == SERVICE_DISABLED.0
    }
    pub fn is_auto_start(&self) -> bool {
        self.start_type_code == SERVICE_AUTO_START.0
    }
    pub fn is_start_pending(&self) -> bool {
        self.state_code == SERVICE_START_PENDING.0
    }
    pub fn is_stop_pending(&self) -> bool {
        self.state_code == SERVICE_STOP_PENDING.0
    }
}

struct ScHandle(SC_HANDLE);
impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn scm() -> Result<ScHandle> {
    scm_with_access(SC_MANAGER_CONNECT)
}

fn scm_with_access(access: u32) -> Result<ScHandle> {
    unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access)
            .map(ScHandle)
            .map_err(|e| PlatformError::from_win_error("opening service control manager", &e))
    }
}

fn open_service(scm: &ScHandle, name: &str, access: u32) -> Result<ScHandle> {
    let wname = to_wide(name);
    unsafe {
        OpenServiceW(scm.0, PCWSTR(wname.as_ptr()), access)
            .map(ScHandle)
            .map_err(|e| {
                let err = PlatformError::from_win_error(format!("opening service '{name}'"), &e);
                if err.is_access_denied() {
                    PlatformError::AccessDenied(format!("opening service '{name}'"))
                } else {
                    err
                }
            })
    }
}

pub fn state_name(code: u32) -> &'static str {
    let code = SERVICE_STATUS_CURRENT_STATE(code);
    if code == SERVICE_RUNNING {
        "Running"
    } else if code == SERVICE_STOPPED {
        "Stopped"
    } else if code == SERVICE_START_PENDING {
        "Start pending"
    } else if code == SERVICE_STOP_PENDING {
        "Stop pending"
    } else if code == SERVICE_PAUSED {
        "Paused"
    } else if code == SERVICE_PAUSE_PENDING {
        "Pause pending"
    } else if code == SERVICE_CONTINUE_PENDING {
        "Continue pending"
    } else {
        "Unknown"
    }
}

pub fn start_type_name(code: u32) -> &'static str {
    let code = SERVICE_START_TYPE(code);
    if code == SERVICE_BOOT_START {
        "Boot"
    } else if code == SERVICE_SYSTEM_START {
        "System"
    } else if code == SERVICE_AUTO_START {
        "Automatic"
    } else if code == SERVICE_DEMAND_START {
        "Manual"
    } else if code == SERVICE_DISABLED {
        "Disabled"
    } else {
        "Unknown"
    }
}

fn parse_multi_sz(ptr: windows::core::PWSTR) -> Vec<String> {
    if ptr.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = ptr.0;
    unsafe {
        loop {
            let s = from_pwstr(windows::core::PWSTR(cursor));
            if s.is_empty() {
                break;
            }
            out.push(s.trim_start_matches(['+', '-']).to_string());
            cursor = cursor.add(s.encode_utf16().count() + 1);
            if out.len() > 256 {
                break;
            }
        }
    }
    out
}

fn status_of(svc: &ScHandle, name: &str) -> Result<SERVICE_STATUS_PROCESS> {
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            &mut status as *mut _ as *mut u8,
            size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    let mut needed = 0u32;
    unsafe {
        QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed).map_err(
            |e| PlatformError::from_win_error(format!("querying status of '{name}'"), &e),
        )?;
    }
    Ok(status)
}

fn query_config(svc: SC_HANDLE) -> Result<QUERY_SERVICE_CONFIGW> {
    let mut needed = 0u32;
    unsafe {
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
    }
    if needed == 0 {
        return Err(PlatformError::message(
            "querying service configuration",
            "Windows did not report a configuration buffer size",
        ));
    }
    // Vec<u64> guarantees 8-byte alignment for the embedded pointers.
    let mut buffer = vec![0u64; (needed as usize + 64) / 8 + 1];
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            buffer.as_mut_ptr() as *mut u8,
            buffer.len() * size_of::<u64>(),
        )
    };
    unsafe {
        QueryServiceConfigW(
            svc,
            Some(bytes.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            bytes.len() as u32,
            &mut needed,
        )
        .map_err(|e| PlatformError::from_win_error("querying service configuration", &e))?;
        Ok(*(bytes.as_ptr() as *const QUERY_SERVICE_CONFIGW))
    }
}

pub fn query(name: &str) -> Result<ServiceInfo> {
    let scm = scm()?;
    build_info(&scm, name)
}

fn build_info(scm: &ScHandle, name: &str) -> Result<ServiceInfo> {
    let svc = open_service(scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?;
    let status = status_of(&svc, name)?;

    let mut display_name = name.to_string();
    let mut binary_path = None;
    let mut account = None;
    let mut dependencies = Vec::new();
    let mut start_type_code = 0u32;
    let mut service_type = status.dwServiceType.0;

    if let Ok(config) = query_config(svc.0) {
        if !config.lpDisplayName.is_null() {
            let dn = from_pwstr(config.lpDisplayName);
            if !dn.is_empty() {
                display_name = dn;
            }
        }
        if !config.lpBinaryPathName.is_null() {
            binary_path = Some(from_pwstr(config.lpBinaryPathName));
        }
        if !config.lpServiceStartName.is_null() {
            account = Some(from_pwstr(config.lpServiceStartName));
        }
        dependencies = parse_multi_sz(config.lpDependencies);
        start_type_code = config.dwStartType.0;
        service_type = config.dwServiceType.0;
    } else {
        let wname = to_wide(name);
        let mut buf = vec![0u16; 512];
        let mut len = buf.len() as u32;
        unsafe {
            if GetServiceDisplayNameW(
                scm.0,
                PCWSTR(wname.as_ptr()),
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
            {
                let dn = from_wide_buffer(&buf);
                if !dn.is_empty() {
                    display_name = dn;
                }
            }
        }
    }

    let is_driver =
        service_type & SERVICE_DRIVER.0 != 0 || service_type & SERVICE_KERNEL_DRIVER.0 != 0;

    Ok(ServiceInfo {
        name: name.to_string(),
        display_name,
        state: state_name(status.dwCurrentState.0).to_string(),
        state_code: status.dwCurrentState.0,
        start_type: start_type_name(start_type_code).to_string(),
        start_type_code,
        process_id: status.dwProcessId,
        win32_exit_code: status.dwWin32ExitCode,
        service_exit_code: status.dwServiceSpecificExitCode,
        binary_path,
        account,
        dependencies,
        can_be_stopped: status.dwControlsAccepted & SERVICE_ACCEPT_STOP != 0,
        can_be_paused: status.dwControlsAccepted & SERVICE_ACCEPT_PAUSE_CONTINUE != 0,
        is_driver,
    })
}

/// Enumerate all Win32 services and drivers. Uses a resumable enumeration with
/// a bounded buffer; if Windows needs more room the buffer is grown once and the
/// enumeration restarts, preventing unbounded memory use.
pub fn query_all() -> Result<Vec<ServiceInfo>> {
    let scm = scm_with_access(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut services = Vec::new();
    let mut buffer = vec![0u64; 128 * 1024 / 8];
    let mut resume = 0u32;
    let mut restarts = 0u32;

    loop {
        let needed;
        let returned;
        {
            let bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    buffer.as_mut_ptr() as *mut u8,
                    buffer.len() * size_of::<u64>(),
                )
            };
            let mut need = 0u32;
            let mut ret = 0u32;
            let result = unsafe {
                EnumServicesStatusExW(
                    scm.0,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    Some(bytes),
                    &mut need,
                    &mut ret,
                    Some(&mut resume),
                    PCWSTR::null(),
                )
            };
            match result {
                Ok(()) => {}
                Err(e) => {
                    let code = crate::error::win32_code(&e);
                    if code == 234 && restarts < 2 && need > 0 {
                        restarts += 1;
                        buffer = vec![0u64; (need as usize + 4096) / 8 + 1];
                        resume = 0;
                        services.clear();
                        continue;
                    }
                    if code == 234 {
                        // Give up on the remainder rather than spinning.
                        break;
                    }
                    return Err(PlatformError::from_win_error("enumerating services", &e));
                }
            }
            needed = need;
            returned = ret;
            let _ = needed;
        }

        let arr = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
        for i in 0..returned as usize {
            let item = unsafe { &*arr.add(i) };
            let name = from_pwstr(item.lpServiceName);
            if name.is_empty() {
                continue;
            }
            let status = &item.ServiceStatusProcess;
            let display = from_pwstr(item.lpDisplayName);
            // Only stopped/pending services need their configuration read:
            // running services already have authoritative state here, and
            // opening every service doubles the cost of the sweep.
            let needs_config = status.dwCurrentState != SERVICE_RUNNING;
            let info = if needs_config {
                build_info(&scm, &name).ok()
            } else {
                None
            };
            match info {
                Some(mut info) => {
                    if !display.is_empty() {
                        info.display_name = display;
                    }
                    services.push(info);
                }
                None => {
                    services.push(ServiceInfo {
                        name: name.clone(),
                        display_name: if display.is_empty() {
                            name.clone()
                        } else {
                            display
                        },
                        state: state_name(status.dwCurrentState.0).to_string(),
                        state_code: status.dwCurrentState.0,
                        start_type: "Unknown".to_string(),
                        start_type_code: 0,
                        process_id: status.dwProcessId,
                        win32_exit_code: status.dwWin32ExitCode,
                        service_exit_code: status.dwServiceSpecificExitCode,
                        binary_path: None,
                        account: None,
                        dependencies: Vec::new(),
                        can_be_stopped: false,
                        can_be_paused: false,
                        is_driver: false,
                    });
                }
            }
        }

        if returned == 0 || resume == 0 {
            break;
        }
        if services.len() > 4096 {
            break;
        }
    }

    services.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(services)
}

fn wait_for_state(
    svc: &ScHandle,
    name: &str,
    target: SERVICE_STATUS_CURRENT_STATE,
    timeout: std::time::Duration,
) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let status = status_of(svc, name)?;
        if status.dwCurrentState == target {
            return Ok(());
        }
        if status.dwCurrentState == SERVICE_STOPPED && target == SERVICE_RUNNING {
            return Err(PlatformError::message(
                format!("starting service '{name}'"),
                format!(
                    "service stopped with error {} (service exit code {})",
                    status.dwWin32ExitCode, status.dwServiceSpecificExitCode
                ),
            ));
        }
        if std::time::Instant::now() >= deadline {
            return Err(PlatformError::Timeout(format!(
                "service '{name}' did not reach {} in time (current: {})",
                state_name(target.0),
                state_name(status.dwCurrentState.0)
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
}

pub fn start(name: &str) -> Result<()> {
    let scm = scm()?;
    let svc = open_service(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    let status = status_of(&svc, name)?;
    if status.dwCurrentState != SERVICE_RUNNING {
        unsafe {
            StartServiceW(svc.0, None).map_err(|e| {
                PlatformError::from_win_error(format!("starting service '{name}'"), &e)
            })?;
        }
    }
    wait_for_state(
        &svc,
        name,
        SERVICE_RUNNING,
        std::time::Duration::from_secs(45),
    )
}

pub fn stop(name: &str) -> Result<()> {
    let scm = scm()?;
    let svc = open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    let status = status_of(&svc, name)?;
    if status.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    unsafe {
        ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status)
            .map_err(|e| PlatformError::from_win_error(format!("stopping service '{name}'"), &e))?;
    }
    wait_for_state(
        &svc,
        name,
        SERVICE_STOPPED,
        std::time::Duration::from_secs(45),
    )
}

pub fn restart(name: &str) -> Result<()> {
    let info = query(name)?;
    if !info.is_stopped() {
        stop(name)?;
    }
    start(name)
}

/// Services that depend on `name` and are currently running.
pub fn dependents(name: &str) -> Result<Vec<String>> {
    let scm = scm()?;
    let svc = open_service(&scm, name, SERVICE_ENUMERATE_DEPENDENTS)?;
    let mut needed = 0u32;
    let mut returned = 0u32;
    unsafe {
        let _ = EnumDependentServicesW(svc.0, SERVICE_ACTIVE, None, 0, &mut needed, &mut returned);
    }
    if needed == 0 {
        return Ok(Vec::new());
    }
    let mut buffer = vec![0u64; (needed as usize + 1024) / 8 + 1];
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            buffer.as_mut_ptr() as *mut u8,
            buffer.len() * size_of::<u64>(),
        )
    };
    unsafe {
        EnumDependentServicesW(
            svc.0,
            SERVICE_ACTIVE,
            Some(bytes.as_mut_ptr() as *mut ENUM_SERVICE_STATUSW),
            bytes.len() as u32,
            &mut needed,
            &mut returned,
        )
        .map_err(|e| {
            PlatformError::from_win_error(format!("enumerating dependents of '{name}'"), &e)
        })?;
    }
    let arr = bytes.as_ptr() as *const ENUM_SERVICE_STATUSW;
    let mut out = Vec::new();
    for i in 0..returned as usize {
        let item = unsafe { &*arr.add(i) };
        let n = from_pwstr(item.lpServiceName);
        if !n.is_empty() {
            out.push(n);
        }
    }
    Ok(out)
}

/// Is the service configured for automatic start yet currently stopped?
pub fn is_failed_auto_service(info: &ServiceInfo) -> bool {
    info.is_auto_start() && info.is_stopped() && info.start_type_code != 0
}

pub fn service_pid(name: &str) -> Option<u32> {
    query(name).ok().and_then(|s| {
        if s.is_running() && s.process_id != 0 {
            Some(s.process_id)
        } else {
            None
        }
    })
}
