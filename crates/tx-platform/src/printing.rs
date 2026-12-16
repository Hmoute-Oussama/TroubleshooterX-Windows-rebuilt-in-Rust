//! Printers, queues and the print spooler through the documented Winspool API.
//!
//! Enumeration is read-only. A printer that cannot be opened is reported with
//! the Win32 error rather than omitted, so diagnostics can tell "no printers"
//! apart from "the spooler refused the request".

use crate::error::{PlatformError, Result};
use crate::services::{self, ServiceInfo};
use crate::util::from_pwstr;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::mem::size_of;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, SYSTEMTIME};
use windows::Win32::Graphics::Printing::*;

#[derive(Debug, Clone, Serialize)]
pub struct PrinterInfo {
    pub name: String,
    pub server: Option<String>,
    pub share_name: Option<String>,
    pub port: Option<String>,
    pub driver: Option<String>,
    pub print_processor: Option<String>,
    pub datatype: Option<String>,
    pub location: Option<String>,
    pub comment: Option<String>,
    pub status: u32,
    pub status_label: String,
    pub queued_jobs: u32,
    pub attributes: u32,
    pub is_default: bool,
    pub is_shared: bool,
    pub is_network: bool,
    pub is_local: bool,
    pub work_offline: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrintJob {
    pub id: u32,
    pub printer: String,
    pub document: Option<String>,
    pub user: Option<String>,
    pub datatype: Option<String>,
    pub status: u32,
    pub status_label: String,
    pub priority: u32,
    pub position: u32,
    pub total_pages: u32,
    pub pages_printed: u32,
    pub submitted: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrintSnapshot {
    pub printers: Vec<PrinterInfo>,
    pub default_printer: Option<String>,
    pub spooler: Option<ServiceInfo>,
    pub spooler_error: Option<String>,
}

struct SpoolerPrinter(HANDLE);
impl Drop for SpoolerPrinter {
    fn drop(&mut self) {
        unsafe {
            let _ = ClosePrinter(self.0);
        }
    }
}

/// An over-aligned byte buffer, so Winspool structs can be viewed in place.
fn aligned_buffer(bytes: usize) -> Vec<usize> {
    let words = bytes.div_ceil(size_of::<usize>());
    vec![0usize; words.max(1)]
}

fn buffer_bytes(buffer: &mut [usize]) -> &mut [u8] {
    unsafe {
        std::slice::from_raw_parts_mut(
            buffer.as_mut_ptr() as *mut u8,
            std::mem::size_of_val(buffer),
        )
    }
}

fn optional_string(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let value = from_pwstr(ptr);
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

pub fn printer_status_label(status: u32) -> String {
    if status == 0 {
        return "Ready".to_string();
    }
    let flags: &[(u32, &str)] = &[
        (PRINTER_STATUS_PAUSED, "Paused"),
        (PRINTER_STATUS_ERROR, "Error"),
        (PRINTER_STATUS_PENDING_DELETION, "Pending deletion"),
        (PRINTER_STATUS_PAPER_JAM, "Paper jam"),
        (PRINTER_STATUS_PAPER_OUT, "Paper out"),
        (PRINTER_STATUS_MANUAL_FEED, "Manual feed required"),
        (PRINTER_STATUS_PAPER_PROBLEM, "Paper problem"),
        (PRINTER_STATUS_OFFLINE, "Offline"),
        (PRINTER_STATUS_IO_ACTIVE, "I/O active"),
        (PRINTER_STATUS_BUSY, "Busy"),
        (PRINTER_STATUS_PRINTING, "Printing"),
        (PRINTER_STATUS_OUTPUT_BIN_FULL, "Output bin full"),
        (PRINTER_STATUS_NOT_AVAILABLE, "Not available"),
        (PRINTER_STATUS_WAITING, "Waiting"),
        (PRINTER_STATUS_PROCESSING, "Processing"),
        (PRINTER_STATUS_INITIALIZING, "Initialising"),
        (PRINTER_STATUS_WARMING_UP, "Warming up"),
        (PRINTER_STATUS_TONER_LOW, "Toner low"),
        (PRINTER_STATUS_NO_TONER, "No toner"),
        (PRINTER_STATUS_PAGE_PUNT, "Cannot print page"),
        (
            PRINTER_STATUS_USER_INTERVENTION,
            "User intervention required",
        ),
        (PRINTER_STATUS_OUT_OF_MEMORY, "Out of memory"),
        (PRINTER_STATUS_DOOR_OPEN, "Door open"),
        (PRINTER_STATUS_SERVER_UNKNOWN, "Server unknown"),
        (PRINTER_STATUS_POWER_SAVE, "Power save"),
        (PRINTER_STATUS_SERVER_OFFLINE, "Server offline"),
        (PRINTER_STATUS_DRIVER_UPDATE_NEEDED, "Driver update needed"),
    ];
    let mut parts = Vec::new();
    for (bit, label) in flags {
        if status & bit != 0 {
            parts.push(*label);
        }
    }
    if parts.is_empty() {
        format!("Unknown status 0x{status:X}")
    } else {
        parts.join(", ")
    }
}

pub fn job_status_label(status: u32) -> String {
    if status == 0 {
        return "Queued".to_string();
    }
    let flags: &[(u32, &str)] = &[
        (JOB_STATUS_PAUSED, "Paused"),
        (JOB_STATUS_ERROR, "Error"),
        (JOB_STATUS_DELETING, "Deleting"),
        (JOB_STATUS_SPOOLING, "Spooling"),
        (JOB_STATUS_PRINTING, "Printing"),
        (JOB_STATUS_OFFLINE, "Offline"),
        (JOB_STATUS_PAPEROUT, "Paper out"),
        (JOB_STATUS_PRINTED, "Printed"),
        (JOB_STATUS_DELETED, "Deleted"),
        (JOB_STATUS_BLOCKED_DEVQ, "Blocked in device queue"),
        (JOB_STATUS_USER_INTERVENTION, "User intervention required"),
        (JOB_STATUS_RESTART, "Restart required"),
        (JOB_STATUS_COMPLETE, "Complete"),
        (JOB_STATUS_RETAINED, "Retained"),
        (JOB_STATUS_RENDERING_LOCALLY, "Rendering locally"),
    ];
    let mut parts = Vec::new();
    for (bit, label) in flags {
        if status & bit != 0 {
            parts.push(*label);
        }
    }
    if parts.is_empty() {
        format!("Unknown job status 0x{status:X}")
    } else {
        parts.join(", ")
    }
}

fn info_from_struct(info: &PRINTER_INFO_2W, default_name: Option<&str>) -> PrinterInfo {
    let name = optional_string(info.pPrinterName).unwrap_or_default();
    let attributes = info.Attributes;
    PrinterInfo {
        is_default: attributes & PRINTER_ATTRIBUTE_DEFAULT != 0
            || default_name
                .map(|default| default.eq_ignore_ascii_case(&name))
                .unwrap_or(false),
        is_shared: attributes & PRINTER_ATTRIBUTE_SHARED != 0,
        is_network: attributes & PRINTER_ATTRIBUTE_NETWORK != 0,
        is_local: attributes & PRINTER_ATTRIBUTE_LOCAL != 0,
        work_offline: attributes & PRINTER_ATTRIBUTE_WORK_OFFLINE != 0,
        name,
        server: optional_string(info.pServerName),
        share_name: optional_string(info.pShareName),
        port: optional_string(info.pPortName),
        driver: optional_string(info.pDriverName),
        print_processor: optional_string(info.pPrintProcessor),
        datatype: optional_string(info.pDatatype),
        location: optional_string(info.pLocation),
        comment: optional_string(info.pComment),
        status: info.Status,
        status_label: printer_status_label(info.Status),
        queued_jobs: info.cJobs,
        attributes,
    }
}

/// Name of the per-user default printer, if one is configured.
pub fn default_printer() -> Option<String> {
    let mut size = 0u32;
    unsafe {
        let _ = GetDefaultPrinterW(PWSTR::null(), &mut size);
    }
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; size as usize];
    let ok = unsafe { GetDefaultPrinterW(PWSTR(buffer.as_mut_ptr()), &mut size) };
    if !ok.as_bool() {
        return None;
    }
    let name = String::from_utf16_lossy(
        &buffer[..buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len())],
    );
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Enumerate local and per-user connected printers.
pub fn printers() -> Result<Vec<PrinterInfo>> {
    let flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
    let mut needed = 0u32;
    let mut returned = 0u32;
    // First call sizes the buffer; it always reports ERROR_INSUFFICIENT_BUFFER.
    let _ = unsafe { EnumPrintersW(flags, PCWSTR::null(), 2, None, &mut needed, &mut returned) };
    if needed == 0 {
        return Ok(Vec::new());
    }

    let mut buffer = aligned_buffer(needed as usize);
    unsafe {
        EnumPrintersW(
            flags,
            PCWSTR::null(),
            2,
            Some(buffer_bytes(&mut buffer)),
            &mut needed,
            &mut returned,
        )
    }
    .map_err(|err| PlatformError::from_win_error("enumerating printers", &err))?;

    let count = returned as usize;
    let default = default_printer();
    let infos =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const PRINTER_INFO_2W, count) };
    Ok(infos
        .iter()
        .map(|info| info_from_struct(info, default.as_deref()))
        .collect())
}

/// Query one printer by name, including printers that enumeration would skip.
pub fn printer(name: &str) -> Result<PrinterInfo> {
    let wide = crate::util::to_wide(name);
    let mut handle = HANDLE::default();
    unsafe { OpenPrinterW(PCWSTR(wide.as_ptr()), &mut handle, None) }
        .map_err(|err| PlatformError::from_win_error(format!("opening printer '{name}'"), &err))?;
    let printer = SpoolerPrinter(handle);

    let mut needed = 0u32;
    let _ = unsafe { GetPrinterW(printer.0, 2, None, &mut needed) };
    if needed == 0 {
        return Err(PlatformError::InvalidData(format!(
            "GetPrinter returned no data for '{name}'"
        )));
    }
    let mut buffer = aligned_buffer(needed as usize);
    unsafe { GetPrinterW(printer.0, 2, Some(buffer_bytes(&mut buffer)), &mut needed) }
        .map_err(|err| PlatformError::from_win_error(format!("reading printer '{name}'"), &err))?;

    let info = unsafe { &*(buffer.as_ptr() as *const PRINTER_INFO_2W) };
    Ok(info_from_struct(info, None))
}

/// Queued jobs for a single printer. Offline or removed printers return an
/// error rather than an empty list, so callers can distinguish the cases.
pub fn jobs(printer_name: &str) -> Result<Vec<PrintJob>> {
    let wide = crate::util::to_wide(printer_name);
    let mut handle = HANDLE::default();
    unsafe { OpenPrinterW(PCWSTR(wide.as_ptr()), &mut handle, None) }.map_err(|err| {
        PlatformError::from_win_error(format!("opening printer '{printer_name}'"), &err)
    })?;
    let printer = SpoolerPrinter(handle);

    let mut needed = 0u32;
    let mut returned = 0u32;
    let first = unsafe { EnumJobsW(printer.0, 0, u32::MAX, 1, None, &mut needed, &mut returned) };
    if first.is_err() && needed == 0 {
        // No jobs queued: EnumJobsW reports success with zero returned.
        return Ok(Vec::new());
    }
    if needed == 0 {
        return Ok(Vec::new());
    }

    let mut buffer = aligned_buffer(needed as usize);
    unsafe {
        EnumJobsW(
            printer.0,
            0,
            returned.max(1),
            1,
            Some(buffer_bytes(&mut buffer)),
            &mut needed,
            &mut returned,
        )
    }
    .map_err(|err| {
        PlatformError::from_win_error(format!("reading jobs for '{printer_name}'"), &err)
    })?;

    let infos = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr() as *const JOB_INFO_1W, returned as usize)
    };
    Ok(infos
        .iter()
        .map(|job| PrintJob {
            id: job.JobId,
            printer: optional_string(job.pPrinterName).unwrap_or_else(|| printer_name.to_string()),
            document: optional_string(job.pDocument),
            user: optional_string(job.pUserName),
            datatype: optional_string(job.pDatatype),
            status: job.Status,
            status_label: job_status_label(job.Status),
            priority: job.Priority,
            position: job.Position,
            total_pages: job.TotalPages,
            pages_printed: job.PagesPrinted,
            submitted: systemtime_to_utc(&job.Submitted),
        })
        .collect())
}

fn systemtime_to_utc(st: &SYSTEMTIME) -> Option<DateTime<Utc>> {
    if st.wYear < 1601 || st.wMonth == 0 || st.wDay == 0 {
        return None;
    }
    let date = chrono::NaiveDate::from_ymd_opt(st.wYear as i32, st.wMonth as u32, st.wDay as u32)?;
    let time = date.and_hms_opt(st.wHour as u32, st.wMinute as u32, st.wSecond as u32)?;
    Some(DateTime::from_naive_utc_and_offset(time, Utc))
}

/// Snapshot for diagnostics: printers, default choice and spooler state.
pub fn snapshot() -> PrintSnapshot {
    match printers() {
        Ok(printers) => PrintSnapshot {
            printers,
            default_printer: default_printer(),
            spooler: services::query("Spooler").ok(),
            spooler_error: None,
        },
        Err(err) => {
            let spooler = services::query("Spooler");
            PrintSnapshot {
                printers: Vec::new(),
                default_printer: default_printer(),
                spooler_error: Some(format!("{err}{}", spooler_note(&spooler))),
                spooler: spooler.ok(),
            }
        }
    }
}

fn spooler_note(spooler: &Result<ServiceInfo>) -> String {
    match spooler {
        Ok(info) => format!(
            " (Spooler service state: {}, {})",
            info.state, info.start_type
        ),
        Err(err) => format!(" (Spooler service could not be queried: {err})"),
    }
}

/// Spooler service state, used by diagnostics even when no printer is installed.
pub fn spooler() -> Result<ServiceInfo> {
    services::query("Spooler")
}
