//! Display adapters, monitors and current display modes via the documented
//! GDI display APIs. Hybrid laptops expose inactive adapters (for example an
//! iGPU with no monitor attached); those are reported with their attach state
//! instead of being treated as failures.

use crate::error::{PlatformError, Result};
use crate::util::from_wide_buffer;
use serde::Serialize;
use std::mem::size_of;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::*;

#[derive(Debug, Clone, Serialize)]
pub struct DisplayMonitor {
    pub device_name: String,
    pub description: String,
    pub device_id: Option<String>,
    pub attached_to_desktop: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisplayAdapter {
    pub device_name: String,
    pub description: String,
    pub device_id: Option<String>,
    pub device_key: Option<String>,
    pub primary: bool,
    pub attached_to_desktop: bool,
    pub mirroring_driver: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub bits_per_pixel: Option<u32>,
    pub refresh_hz: Option<u32>,
    pub monitors: Vec<DisplayMonitor>,
}

fn optional(value: &[u16]) -> Option<String> {
    let text = from_wide_buffer(value);
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

fn current_mode(device_name: &[u16]) -> Option<(u32, u32, u32, u32)> {
    let mut mode = DEVMODEW {
        dmSize: size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let ok = unsafe {
        EnumDisplaySettingsW(
            PCWSTR(device_name.as_ptr()),
            ENUM_CURRENT_SETTINGS,
            &mut mode,
        )
    };
    if !ok.as_bool() {
        return None;
    }
    Some((
        mode.dmPelsWidth,
        mode.dmPelsHeight,
        mode.dmBitsPerPel,
        mode.dmDisplayFrequency,
    ))
}

fn monitors_for(device_name: &[u16]) -> Vec<DisplayMonitor> {
    let mut out = Vec::new();
    for index in 0..16u32 {
        let mut monitor = DISPLAY_DEVICEW {
            cb: size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let ok =
            unsafe { EnumDisplayDevicesW(PCWSTR(device_name.as_ptr()), index, &mut monitor, 0) };
        if !ok.as_bool() {
            break;
        }
        out.push(DisplayMonitor {
            device_name: from_wide_buffer(&monitor.DeviceName),
            description: from_wide_buffer(&monitor.DeviceString),
            device_id: optional(&monitor.DeviceID),
            attached_to_desktop: monitor.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP != 0,
        });
    }
    out
}

/// Enumerate display adapters (including inactive hybrid adapters).
pub fn adapters() -> Result<Vec<DisplayAdapter>> {
    let mut out = Vec::new();
    for index in 0..16u32 {
        let mut device = DISPLAY_DEVICEW {
            cb: size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplayDevicesW(PCWSTR::null(), index, &mut device, 0) };
        if !ok.as_bool() {
            if index == 0 {
                return Err(PlatformError::win32(
                    "enumerating display adapters",
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32,
                ));
            }
            break;
        }
        let attached = device.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP != 0;
        let mirroring = device.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER != 0;
        let (width, height, bits, refresh) = if attached && !mirroring {
            current_mode(&device.DeviceName)
                .map(|(w, h, b, r)| (Some(w), Some(h), Some(b), Some(r)))
                .unwrap_or((None, None, None, None))
        } else {
            (None, None, None, None)
        };

        out.push(DisplayAdapter {
            device_name: from_wide_buffer(&device.DeviceName),
            description: from_wide_buffer(&device.DeviceString),
            device_id: optional(&device.DeviceID),
            device_key: optional(&device.DeviceKey),
            primary: device.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE != 0,
            attached_to_desktop: attached,
            mirroring_driver: mirroring,
            width,
            height,
            bits_per_pixel: bits,
            refresh_hz: refresh,
            monitors: monitors_for(&device.DeviceName),
        });
    }
    Ok(out)
}

/// The primary adapter with a desktop attachment, if one exists.
pub fn primary_adapter(adapters: &[DisplayAdapter]) -> Option<&DisplayAdapter> {
    adapters
        .iter()
        .find(|adapter| adapter.primary && adapter.attached_to_desktop)
        .or_else(|| {
            adapters
                .iter()
                .find(|adapter| adapter.attached_to_desktop && !adapter.mirroring_driver)
        })
}

/// Recommended display strings for reports.
pub fn adapter_summary(adapter: &DisplayAdapter) -> String {
    match (adapter.width, adapter.height, adapter.refresh_hz) {
        (Some(width), Some(height), Some(refresh)) => format!(
            "{} - {}x{} @ {} Hz{}",
            adapter.description,
            width,
            height,
            refresh,
            if adapter.primary { " (primary)" } else { "" }
        ),
        _ => format!(
            "{}{}",
            adapter.description,
            if adapter.attached_to_desktop {
                ""
            } else {
                " (not attached to desktop)"
            }
        ),
    }
}
