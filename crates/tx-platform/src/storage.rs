//! Volumes, physical disks and paging configuration.
//!
//! Free space comes from `GetDiskFreeSpaceExW`; disk identity and SMART
//! predict-failure status come from `IOCTL_STORAGE_QUERY_PROPERTY` and
//! `IOCTL_STORAGE_PREDICT_FAILURE` on `\\.\PhysicalDriveN`. Some of those
//! queries are refused without elevation or unsupported by the controller;
//! in that case the reason is recorded instead of a health verdict.

use crate::error::{format_win32_code, PlatformError, Result};
use crate::registry::{read_multi_sz, HKLM};
use crate::util::{from_wide_buffer, to_wide};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::mem::size_of;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW,
    GetVolumeInformationW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, DISK_GEOMETRY_EX,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_PREDICT_FAILURE, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PREDICT_FAILURE, STORAGE_PROPERTY_QUERY,
};
use windows::Win32::System::IO::DeviceIoControl;

#[derive(Debug, Clone, Serialize)]
pub struct VolumeInfo {
    pub drive: String,
    pub label: Option<String>,
    pub file_system: Option<String>,
    pub drive_type: String,
    pub drive_type_code: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    /// Bytes available to the calling user (respects quotas).
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub serial_number: Option<u32>,
    pub read_only: Option<bool>,
    pub accessible: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhysicalDiskInfo {
    pub device_path: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub bus_type: String,
    pub bus_type_code: i32,
    pub size_bytes: Option<u64>,
    pub removable: bool,
    /// `Some(true)` means the device itself reported an imminent failure.
    /// `None` means the query failed or is unsupported; `smart_note` says why.
    pub predicting_failure: Option<bool>,
    pub smart_note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PagingFileInfo {
    pub raw: String,
    pub path: Option<String>,
    pub initial_mb: Option<u32>,
    pub maximum_mb: Option<u32>,
    /// `None` for system-managed `?:\pagefile.sys` entries, which name no
    /// concrete path and therefore cannot be existence-checked.
    pub exists: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskEnumeration {
    pub disks: Vec<PhysicalDiskInfo>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageSnapshot {
    pub volumes: Vec<VolumeInfo>,
    pub disks: Vec<PhysicalDiskInfo>,
    pub disk_notes: Vec<String>,
    pub paging_files: Vec<PagingFileInfo>,
    pub checked_at: DateTime<Utc>,
}

pub fn drive_type_label(code: u32) -> &'static str {
    match code {
        0 => "Unknown",
        1 => "No root directory",
        2 => "Removable",
        3 => "Fixed",
        4 => "Network",
        5 => "CD-ROM",
        6 => "RAM disk",
        _ => "Unrecognised",
    }
}

pub fn bus_type_label(code: i32) -> &'static str {
    match code {
        0 => "Unknown",
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "IEEE 1394",
        5 => "SSA",
        6 => "Fibre Channel",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "File-backed virtual",
        16 => "Storage Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Unrecognised",
    }
}

/// Enumerate logical volumes and their capacity.
pub fn volumes() -> Vec<VolumeInfo> {
    let needed = unsafe { GetLogicalDriveStringsW(None) };
    if needed == 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u16; needed as usize + 1];
    let written = unsafe { GetLogicalDriveStringsW(Some(&mut buffer[..])) };
    if written == 0 {
        return Vec::new();
    }
    let text = String::from_utf16_lossy(&buffer[..written as usize]);
    text.split('\0')
        .filter(|drive| !drive.is_empty())
        .map(volume_info)
        .collect()
}

fn volume_info(drive: &str) -> VolumeInfo {
    let wide = to_wide(drive);
    let drive_type_code = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };

    let mut label = vec![0u16; 261];
    let mut fs = vec![0u16; 261];
    let mut serial = 0u32;
    let mut max_component = 0u32;
    let mut fs_flags = 0u32;
    let volume_ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(wide.as_ptr()),
            Some(&mut label[..]),
            Some(&mut serial),
            Some(&mut max_component),
            Some(&mut fs_flags),
            Some(&mut fs[..]),
        )
    }
    .is_ok();

    let mut available = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    let space_ok = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut available as *mut u64),
            Some(&mut total as *mut u64),
            Some(&mut total_free as *mut u64),
        )
    }
    .is_ok();

    let mut error = None;
    if !volume_ok {
        error = Some("volume information unavailable".to_string());
    }
    if !space_ok {
        error = Some(match error {
            Some(existing) => format!("{existing}; capacity unavailable"),
            None => "capacity unavailable".to_string(),
        });
    }

    let label = if volume_ok {
        let value = from_wide_buffer(&label);
        if value.trim().is_empty() {
            None
        } else {
            Some(value)
        }
    } else {
        None
    };
    let file_system = if volume_ok {
        let value = from_wide_buffer(&fs);
        if value.trim().is_empty() {
            None
        } else {
            Some(value)
        }
    } else {
        None
    };

    let used_bytes = total.saturating_sub(total_free);
    let used_percent = if total > 0 {
        (used_bytes as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    VolumeInfo {
        drive: drive.to_string(),
        label,
        file_system,
        drive_type: drive_type_label(drive_type_code).to_string(),
        drive_type_code,
        total_bytes: total,
        free_bytes: total_free,
        available_bytes: available,
        used_bytes,
        used_percent,
        serial_number: if volume_ok { Some(serial) } else { None },
        read_only: if volume_ok {
            Some(fs_flags & 0x0008_0000 != 0)
        } else {
            None
        },
        accessible: space_ok,
        error,
    }
}

struct DeviceHandle(HANDLE);
impl Drop for DeviceHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_disk(index: u32) -> windows::core::Result<DeviceHandle> {
    let path = to_wide(&format!(r"\\.\PhysicalDrive{index}"));
    unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            HANDLE::default(),
        )
    }
    .map(DeviceHandle)
}

fn descriptor_string(buffer: &[u8], offset: u32) -> Option<String> {
    if offset == 0 || offset as usize >= buffer.len() {
        return None;
    }
    let tail = &buffer[offset as usize..];
    let end = tail.iter().position(|&byte| byte == 0)?;
    let value = String::from_utf8_lossy(&tail[..end]).trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

type DescriptorInfo = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    i32,
    bool,
);

fn query_descriptor(handle: HANDLE) -> Result<DescriptorInfo> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut output = vec![0u8; 2048];
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const core::ffi::c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(output.as_mut_ptr() as *mut core::ffi::c_void),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|err| PlatformError::from_win_error("querying storage descriptor", &err))?;

    let length = (returned as usize).min(output.len());
    if length < size_of::<STORAGE_DEVICE_DESCRIPTOR>() - size_of::<[u8; 1]>() {
        return Err(PlatformError::InvalidData(
            "storage descriptor shorter than STORAGE_DEVICE_DESCRIPTOR".into(),
        ));
    }
    let bytes = &output[..length];
    let descriptor = unsafe { &*(bytes.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    let vendor = descriptor_string(bytes, descriptor.VendorIdOffset);
    let model = descriptor_string(bytes, descriptor.ProductIdOffset);
    let serial = descriptor_string(bytes, descriptor.SerialNumberOffset);
    let firmware = descriptor_string(bytes, descriptor.ProductRevisionOffset);
    Ok((
        vendor,
        model,
        serial,
        firmware,
        descriptor.BusType.0,
        descriptor.RemovableMedia.as_bool(),
    ))
}

fn query_size(handle: HANDLE) -> Option<u64> {
    let mut output = vec![0u8; 512];
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            None,
            0,
            Some(output.as_mut_ptr() as *mut core::ffi::c_void),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
        .ok()?;
    }
    if (returned as usize) < size_of::<DISK_GEOMETRY_EX>() {
        return None;
    }
    let geometry = unsafe { &*(output.as_ptr() as *const DISK_GEOMETRY_EX) };
    if geometry.DiskSize <= 0 {
        None
    } else {
        Some(geometry.DiskSize as u64)
    }
}

fn query_predict_failure(handle: HANDLE) -> (Option<bool>, Option<String>) {
    let mut output = vec![0u8; size_of::<STORAGE_PREDICT_FAILURE>()];
    let mut returned = 0u32;
    let result = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_PREDICT_FAILURE,
            None,
            0,
            Some(output.as_mut_ptr() as *mut core::ffi::c_void),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    match result {
        Ok(()) if (returned as usize) >= size_of::<u32>() => {
            let failure = unsafe { &*(output.as_ptr() as *const STORAGE_PREDICT_FAILURE) };
            (Some(failure.PredictFailure != 0), None)
        }
        Ok(()) => (
            None,
            Some("predict-failure query returned no data".to_string()),
        ),
        Err(err) => {
            let code = crate::error::win32_code(&err);
            let note = match code {
                1 => "SMART predict-failure is not supported by this device".to_string(),
                5 => "SMART predict-failure needs administrator rights".to_string(),
                _ => format!(
                    "SMART predict-failure query failed: {} (code {code})",
                    format_win32_code(code)
                ),
            };
            (None, Some(note))
        }
    }
}

/// Probe `\\.\PhysicalDrive0..31`. Devices that are not present are skipped
/// silently; other failures are collected as notes.
pub fn physical_disks() -> DiskEnumeration {
    let mut disks = Vec::new();
    let mut notes = Vec::new();
    for index in 0..32u32 {
        let handle = match open_disk(index) {
            Ok(handle) => handle,
            Err(err) => {
                let code = crate::error::win32_code(&err);
                // ERROR_FILE_NOT_FOUND / PATH_NOT_FOUND mean the slot is empty.
                if code != 2 && code != 3 && code != 5 {
                    notes.push(format!(
                        r"\\.\PhysicalDrive{index}: {} (code {code})",
                        format_win32_code(code)
                    ));
                } else if code == 5 && notes.is_empty() {
                    notes.push(format!(
                        r"\\.\PhysicalDrive{index}: access denied; disk detail requires elevation"
                    ));
                }
                continue;
            }
        };

        let descriptor = query_descriptor(handle.0);
        let size = query_size(handle.0);
        let (predicting_failure, smart_note) = query_predict_failure(handle.0);

        match descriptor {
            Ok((vendor, model, serial, firmware, bus_type, removable)) => {
                disks.push(PhysicalDiskInfo {
                    device_path: format!(r"\\.\PhysicalDrive{index}"),
                    vendor,
                    model,
                    serial,
                    firmware,
                    bus_type: bus_type_label(bus_type).to_string(),
                    bus_type_code: bus_type,
                    size_bytes: size,
                    removable,
                    predicting_failure,
                    smart_note,
                });
            }
            Err(err) => {
                // The disk exists (handle opened) but cannot describe itself.
                disks.push(PhysicalDiskInfo {
                    device_path: format!(r"\\.\PhysicalDrive{index}"),
                    vendor: None,
                    model: None,
                    serial: None,
                    firmware: None,
                    bus_type: "Unknown".to_string(),
                    bus_type_code: 0,
                    size_bytes: size,
                    removable: false,
                    predicting_failure,
                    smart_note: Some(match smart_note {
                        Some(note) => format!("{err}; {note}"),
                        None => err.to_string(),
                    }),
                });
            }
        }
    }
    DiskEnumeration { disks, notes }
}

const MEMORY_MANAGEMENT_KEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";

/// Paging files configured in the registry, with existence checks.
pub fn paging_files() -> Vec<PagingFileInfo> {
    let entries = read_multi_sz(HKLM, MEMORY_MANAGEMENT_KEY, "PagingFiles").unwrap_or_default();
    entries
        .into_iter()
        .filter(|entry| !entry.trim().is_empty())
        .map(|raw| {
            let mut parts = raw.split_whitespace();
            let path = parts.next().map(|value| value.to_string());
            let initial_mb = parts.next().and_then(|value| value.parse::<u32>().ok());
            let maximum_mb = parts.next().and_then(|value| value.parse::<u32>().ok());
            let exists = path
                .as_ref()
                .map(|value| {
                    if value.starts_with("?:") {
                        None
                    } else {
                        Some(std::path::Path::new(value).exists())
                    }
                })
                .unwrap_or(None);
            PagingFileInfo {
                raw,
                path,
                initial_mb,
                maximum_mb,
                exists,
            }
        })
        .collect()
}

pub fn snapshot() -> StorageSnapshot {
    let enumeration = physical_disks();
    StorageSnapshot {
        volumes: volumes(),
        disks: enumeration.disks,
        disk_notes: enumeration.notes,
        paging_files: paging_files(),
        checked_at: Utc::now(),
    }
}

/// True when the drive is fixed storage and free space is below `percent`.
pub fn is_below_free_space(volume: &VolumeInfo, percent: f64) -> bool {
    volume.drive_type_code == 3
        && volume.total_bytes > 0
        && (volume.free_bytes as f64 / volume.total_bytes as f64) * 100.0 < percent
}

/// Format a capacity for reports without losing the exact byte count.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Wide-string helper kept local to avoid leaking platform types.
pub fn wide(text: &str) -> Vec<u16> {
    to_wide(text)
}

/// Convert a byte count reported by Win32 into a stable label. Exposed for
/// diagnostics that need volume capacity in findings.
pub fn volume_summary(volume: &VolumeInfo) -> String {
    format!(
        "{} ({}) {} free of {} ({} used, {:.1}%)",
        volume.drive,
        volume.drive_type,
        format_bytes(volume.free_bytes),
        format_bytes(volume.total_bytes),
        format_bytes(volume.used_bytes),
        volume.used_percent
    )
}
