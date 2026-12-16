//! Power state: AC/battery status and the active power scheme.
//!
//! `GetSystemPowerStatus` reports the battery and AC line; the active scheme
//! is read with the PowrProf API. Desktops without a battery report
//! `battery_present = false` instead of a fabricated charge level.

use crate::error::{PlatformError, Result};
use serde::Serialize;
use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
use windows::Win32::System::Power::{
    GetSystemPowerStatus, PowerGetActiveScheme, PowerReadFriendlyName, SYSTEM_POWER_STATUS,
};

#[derive(Debug, Clone, Serialize)]
pub struct PowerStatus {
    pub ac_line: String,
    pub ac_line_code: u8,
    pub battery_present: bool,
    /// Charge percentage, `None` when Windows reports it as unknown.
    pub battery_percent: Option<u8>,
    pub battery_state: String,
    pub battery_flag: u8,
    pub battery_life_seconds: Option<u32>,
    pub battery_full_life_seconds: Option<u32>,
    pub battery_saver_on: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PowerScheme {
    pub guid: String,
    pub friendly_name: Option<String>,
}

fn battery_state(flag: u8) -> String {
    if flag == 255 {
        return "Unknown".to_string();
    }
    if flag & 128 != 0 {
        return "No battery".to_string();
    }
    let mut parts = Vec::new();
    if flag & 8 != 0 {
        parts.push("Charging");
    }
    if flag & 4 != 0 {
        parts.push("Critical");
    }
    if flag & 2 != 0 {
        parts.push("Low");
    }
    if flag & 1 != 0 {
        parts.push("High");
    }
    if parts.is_empty() {
        "Discharging or idle".to_string()
    } else {
        parts.join(", ")
    }
}

pub fn status() -> Result<PowerStatus> {
    let mut raw = SYSTEM_POWER_STATUS::default();
    unsafe { GetSystemPowerStatus(&mut raw) }
        .map_err(|err| PlatformError::from_win_error("reading system power status", &err))?;
    let battery_present = raw.BatteryFlag != 255 && raw.BatteryFlag & 128 == 0;
    Ok(PowerStatus {
        ac_line: match raw.ACLineStatus {
            0 => "Offline (battery)".to_string(),
            1 => "Online (AC)".to_string(),
            _ => "Unknown".to_string(),
        },
        ac_line_code: raw.ACLineStatus,
        battery_present,
        battery_percent: (battery_present && raw.BatteryLifePercent != 255)
            .then_some(raw.BatteryLifePercent),
        battery_state: battery_state(raw.BatteryFlag),
        battery_flag: raw.BatteryFlag,
        battery_life_seconds: (raw.BatteryLifeTime != u32::MAX).then_some(raw.BatteryLifeTime),
        battery_full_life_seconds: (raw.BatteryFullLifeTime != u32::MAX)
            .then_some(raw.BatteryFullLifeTime),
        battery_saver_on: raw.SystemStatusFlag == 1,
    })
}

/// Active power plan, resolved to its friendly name when available.
pub fn active_scheme() -> Option<PowerScheme> {
    unsafe {
        let mut guid_ptr: *mut windows::core::GUID = std::ptr::null_mut();
        if PowerGetActiveScheme(None, &mut guid_ptr) != ERROR_SUCCESS || guid_ptr.is_null() {
            return None;
        }
        let guid = *guid_ptr;
        let guid_string = crate::util::guid_to_string(&guid);

        let mut size = 0u32;
        let _ = PowerReadFriendlyName(None, Some(&guid), None, None, None, &mut size);
        let friendly_name = if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let rc = PowerReadFriendlyName(
                None,
                Some(&guid),
                None,
                None,
                Some(buffer.as_mut_ptr()),
                &mut size,
            );
            if rc == ERROR_SUCCESS {
                let utf16: Vec<u16> = buffer
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                let end = utf16
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(utf16.len());
                let name = String::from_utf16_lossy(&utf16[..end]);
                (!name.trim().is_empty()).then_some(name)
            } else {
                None
            }
        } else {
            None
        };

        let _ = LocalFree(HLOCAL(guid_ptr as *mut core::ffi::c_void));
        Some(PowerScheme {
            guid: guid_string,
            friendly_name,
        })
    }
}
