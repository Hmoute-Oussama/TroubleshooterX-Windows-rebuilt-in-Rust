use crate::error::{PlatformError, Result};
use crate::registry::{read_string, read_u32, HKLM};
use crate::util::{from_wide_buffer, to_wide};
use chrono::{DateTime, Utc};
use serde::Serialize;
use windows::core::PCWSTR;
use windows::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetNativeSystemInfo, SYSTEM_INFO,
};

#[derive(Debug, Clone, Serialize)]
pub struct OsInfo {
    pub computer_name: String,
    pub os_name: String,
    pub display_version: String,
    pub build: String,
    pub ubr: Option<u32>,
    pub edition: String,
    pub installation_type: String,
    pub architecture: String,
    pub uptime_seconds: u64,
    pub last_boot: Option<DateTime<Utc>>,
    pub elevated: bool,
    pub integrity: Option<String>,
    pub secure_boot: Option<bool>,
    pub notes: Vec<String>,
}

pub fn computer_name() -> String {
    let mut buf = vec![0u16; 256];
    let mut size = buf.len() as u32;
    unsafe {
        if GetComputerNameExW(
            ComputerNameDnsHostname,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
        {
            return from_wide_buffer(&buf);
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string())
}

pub fn architecture() -> &'static str {
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetNativeSystemInfo(&mut info) };
    let arch = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    if arch == windows::Win32::System::SystemInformation::PROCESSOR_ARCHITECTURE_AMD64 {
        "x64"
    } else if arch == windows::Win32::System::SystemInformation::PROCESSOR_ARCHITECTURE_ARM64 {
        "ARM64"
    } else if arch == windows::Win32::System::SystemInformation::PROCESSOR_ARCHITECTURE_ARM {
        "ARM"
    } else if arch == windows::Win32::System::SystemInformation::PROCESSOR_ARCHITECTURE_INTEL {
        "x86"
    } else {
        "unknown"
    }
}

pub fn windows_directory() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())
}

pub fn system32() -> std::path::PathBuf {
    std::path::PathBuf::from(windows_directory()).join("System32")
}

pub fn os_info() -> OsInfo {
    let mut notes = Vec::new();
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let os_name = read_string(HKLM, base, "ProductName")
        .ok()
        .flatten()
        .unwrap_or_else(|| "Windows".to_string());
    let display_version = read_string(HKLM, base, "DisplayVersion")
        .ok()
        .flatten()
        .unwrap_or_default();
    let build = read_string(HKLM, base, "CurrentBuildNumber")
        .ok()
        .flatten()
        .unwrap_or_default();
    let ubr = read_u32(HKLM, base, "UBR").ok().flatten();
    let edition = read_string(HKLM, base, "EditionID")
        .ok()
        .flatten()
        .unwrap_or_default();
    let installation_type = read_string(HKLM, base, "InstallationType")
        .ok()
        .flatten()
        .unwrap_or_default();

    let uptime_seconds =
        (unsafe { windows::Win32::System::SystemInformation::GetTickCount64() }) / 1000;
    let last_boot = Utc::now() - chrono::Duration::seconds(uptime_seconds as i64);

    let elevated = crate::elevation::is_elevated().unwrap_or(false);
    let integrity = crate::elevation::integrity_level();

    let secure_boot = read_u32(
        HKLM,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    .ok()
    .flatten()
    .map(|v| v == 1);

    if build.is_empty() {
        notes.push("Windows build number could not be read from the registry".to_string());
    }

    OsInfo {
        computer_name: computer_name(),
        os_name,
        display_version,
        build,
        ubr,
        edition,
        installation_type,
        architecture: architecture().to_string(),
        uptime_seconds,
        last_boot: Some(last_boot),
        elevated,
        integrity,
        secure_boot,
        notes,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RebootMarker {
    pub source: String,
    pub description: String,
    pub present: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RebootStatus {
    pub pending: bool,
    pub markers: Vec<RebootMarker>,
}

/// Checks documented locations that indicate a pending reboot. These are
/// markers, not proof: the application reports each one separately.
pub fn reboot_status() -> RebootStatus {
    let mut markers = Vec::new();

    let cbs = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
    markers.push(RebootMarker {
        source: "CBS".to_string(),
        description: "Component Based Servicing has a pending reboot".to_string(),
        present: crate::registry::key_exists(HKLM, cbs),
        detail: cbs.to_string(),
    });

    let wu = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
    let wu2 =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\PostRebootReporting";
    markers.push(RebootMarker {
        source: "WindowsUpdate".to_string(),
        description: "Windows Update has requested a restart".to_string(),
        present: crate::registry::key_exists(HKLM, wu) || crate::registry::key_exists(HKLM, wu2),
        detail: format!("{wu}; {wu2}"),
    });

    let pending_renames =
        r"SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations";
    let renames_present = read_string(HKLM, pending_renames, "")
        .ok()
        .flatten()
        .map(|s| !s.is_empty())
        .unwrap_or(false)
        || crate::registry::key_exists(
            HKLM,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\FileRenameOperations",
        );
    markers.push(RebootMarker {
        source: "SessionManager".to_string(),
        description: "Queued file rename operations require a restart".to_string(),
        present: renames_present,
        detail: pending_renames.to_string(),
    });

    let pending_xml = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Services\Pending";
    markers.push(RebootMarker {
        source: "WU-Services".to_string(),
        description: "A Windows Update servicing operation is pending".to_string(),
        present: crate::registry::key_exists(HKLM, pending_xml),
        detail: pending_xml.to_string(),
    });

    let pending = markers.iter().any(|m| m.present);
    RebootStatus { pending, markers }
}

pub fn uptime_seconds() -> u64 {
    (unsafe { windows::Win32::System::SystemInformation::GetTickCount64() }) / 1000
}

/// Read the machine's BIOS date/version strings. Useful for device firmware
/// diagnostics. Values are informational only.
pub fn bios_info() -> serde_json::Value {
    let base = r"HARDWARE\DESCRIPTION\System\BIOS";
    serde_json::json!({
        "vendor": read_string(HKLM, base, "SystemManufacturer").ok().flatten(),
        "product": read_string(HKLM, base, "SystemProductName").ok().flatten(),
        "version": read_string(HKLM, base, "SystemVersion").ok().flatten(),
        "bios_vendor": read_string(HKLM, base, "BIOSVendor").ok().flatten(),
        "bios_version": read_string(HKLM, base, "BIOSVersion").ok().flatten(),
        "bios_date": read_string(HKLM, base, "BIOSReleaseDate").ok().flatten(),
    })
}

/// Read a registry string, returning None on any error. Convenience for
/// non-critical informational probes.
pub fn reg_string_opt(path: &str, value: &str) -> Option<String> {
    read_string(HKLM, path, value).ok().flatten()
}

pub fn ensure_system32_tool(name: &str) -> Result<std::path::PathBuf> {
    let path = system32().join(name);
    if path.exists() {
        Ok(path)
    } else {
        Err(PlatformError::NotFound(format!(
            "expected Windows tool at {}",
            path.display()
        )))
    }
}

/// Wide-string helper for APIs that take a mutable buffer.
pub fn wide_buffer(capacity: usize) -> Vec<u16> {
    vec![0u16; capacity]
}

/// Convert a Windows path to a PCWSTR-backed buffer.
pub fn wide_path(path: &std::path::Path) -> Vec<u16> {
    to_wide(&path.to_string_lossy())
}

pub fn pcwstr(buf: &[u16]) -> PCWSTR {
    PCWSTR(buf.as_ptr())
}

/// File version from the PE version resource (`version.dll`). Returns `None`
/// when the file has no version resource or cannot be opened.
pub fn file_version(path: &std::path::Path) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
    };
    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None);
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        GetFileVersionInfoW(
            PCWSTR(wide.as_ptr()),
            0,
            size,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
        )
        .ok()?;
        let mut ptr = std::ptr::null_mut();
        let mut len = 0u32;
        let root = to_wide("\\");
        if !VerQueryValueW(
            buffer.as_ptr() as *const core::ffi::c_void,
            PCWSTR(root.as_ptr()),
            &mut ptr,
            &mut len,
        )
        .as_bool()
        {
            return None;
        }
        if ptr.is_null() || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let info = &*(ptr as *const VS_FIXEDFILEINFO);
        if info.dwSignature != 0xFEEF04BD {
            return None;
        }
        let ms = info.dwFileVersionMS;
        let ls = info.dwFileVersionLS;
        Some(format!(
            "{}.{}.{}.{}",
            ms >> 16,
            ms & 0xFFFF,
            ls >> 16,
            ls & 0xFFFF
        ))
    }
}
