//! Bluetooth radios and known devices via the documented Windows Bluetooth
//! API (`bluetoothapis.dll`).
//!
//! The read-only path never performs an inquiry: only radios, remembered,
//! authenticated and currently connected devices are enumerated. That keeps
//! diagnostics fast and avoids making the machine discoverable or waking
//! devices. When a radio cannot describe itself the error is returned
//! alongside the radio instead of being hidden.

use crate::error::{format_win32_code, PlatformError, Result};
use crate::util::from_wide_buffer;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use std::mem::size_of;
use windows::Win32::Devices::Bluetooth::*;
use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE, SYSTEMTIME};

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothRadio {
    /// Radio friendly name reported by the stack, empty when unavailable.
    pub name: String,
    /// Bluetooth address in `XX:XX:XX:XX:XX:XX` form.
    pub address: String,
    pub manufacturer_id: u16,
    pub manufacturer: String,
    pub lmp_subversion: u16,
    pub class_of_device: u32,
    pub discoverable: bool,
    pub connectable: bool,
    /// Present when `BluetoothGetRadioInfo` failed but the radio exists.
    pub detail_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothDevice {
    pub name: String,
    pub address: String,
    pub connected: bool,
    pub remembered: bool,
    pub authenticated: bool,
    pub class_of_device: u32,
    pub last_seen: Option<DateTime<Utc>>,
    pub last_used: Option<DateTime<Utc>>,
}

/// Well-known Bluetooth SIG company identifiers. Unrecognised identifiers are
/// reported numerically rather than guessed.
pub fn manufacturer_name(id: u16) -> String {
    let name = match id {
        0 => "Ericsson Technology Licensing",
        1 => "Nokia Mobile Phones",
        2 => "Intel",
        3 => "IBM",
        4 => "Toshiba",
        5 => "3Com",
        6 => "Microsoft",
        7 => "Lucent",
        8 => "Motorola",
        9 => "Infineon Technologies",
        10 => "Qualcomm (Cambridge Silicon Radio)",
        11 => "Silicon Wave",
        12 => "Digianswer",
        13 => "Texas Instruments",
        14 => "Parthus Technologies",
        15 => "Broadcom",
        16 => "Mitel Semiconductor",
        17 => "Widcomm",
        18 => "Zeevo",
        19 => "Atmel",
        20 => "Mitsubishi",
        21 => "RTX Telecom",
        22 => "KC Technology",
        23 => "Newlogic",
        24 => "Transilica",
        25 => "Rohde & Schwarz",
        26 => "TTPCom",
        27 => "Signia Technologies",
        28 => "Conexant Systems",
        29 => "Qualcomm",
        30 => "Inventel",
        _ => return format!("Unrecognised vendor ID {id}"),
    };
    name.to_string()
}

fn address_string(address: &BLUETOOTH_ADDRESS) -> String {
    let raw = unsafe { address.Anonymous.ullLong };
    let hex = format!("{raw:012X}");
    hex.as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).to_string())
        .collect::<Vec<_>>()
        .join(":")
}

fn systemtime_to_utc(st: &SYSTEMTIME) -> Option<DateTime<Utc>> {
    if st.wYear < 1601 || st.wMonth == 0 || st.wDay == 0 {
        return None;
    }
    let date = NaiveDate::from_ymd_opt(st.wYear as i32, st.wMonth as u32, st.wDay as u32)?;
    let time = date.and_hms_opt(st.wHour as u32, st.wMinute as u32, st.wSecond as u32)?;
    Some(DateTime::from_naive_utc_and_offset(time, Utc))
}

fn read_radio(handle: HANDLE) -> BluetoothRadio {
    let mut info = BLUETOOTH_RADIO_INFO {
        dwSize: size_of::<BLUETOOTH_RADIO_INFO>() as u32,
        ..Default::default()
    };
    let rc = unsafe { BluetoothGetRadioInfo(handle, &mut info) };
    let address = address_string(&info.address);
    let name = from_wide_buffer(&info.szName);
    let discoverable = unsafe { BluetoothIsDiscoverable(handle) }.as_bool();
    let connectable = unsafe { BluetoothIsConnectable(handle) }.as_bool();

    if rc != 0 {
        return BluetoothRadio {
            name,
            address,
            manufacturer_id: info.manufacturer,
            manufacturer: manufacturer_name(info.manufacturer),
            lmp_subversion: info.lmpSubversion,
            class_of_device: info.ulClassofDevice,
            discoverable,
            connectable,
            detail_error: Some(format!(
                "BluetoothGetRadioInfo failed: {} (code {rc})",
                format_win32_code(rc)
            )),
        };
    }

    BluetoothRadio {
        name,
        address,
        manufacturer_id: info.manufacturer,
        manufacturer: manufacturer_name(info.manufacturer),
        lmp_subversion: info.lmpSubversion,
        class_of_device: info.ulClassofDevice,
        discoverable,
        connectable,
        detail_error: None,
    }
}

/// Enumerate local Bluetooth radios.
///
/// `Ok(empty)` means the API ran and no radio is present. An error means the
/// Bluetooth stack could not be queried at all (for example the service is
/// stopped), which callers must distinguish from "no hardware".
pub fn radios() -> Result<Vec<BluetoothRadio>> {
    let params = BLUETOOTH_FIND_RADIO_PARAMS {
        dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32,
    };
    let mut radio = HANDLE::default();
    let find = match unsafe { BluetoothFindFirstRadio(&params, &mut radio) } {
        Ok(find) => find,
        Err(err) => {
            let code = crate::error::win32_code(&err);
            // ERROR_NO_MORE_ITEMS (259) / ERROR_DEVICE_NOT_CONNECTED (1167)
            // simply mean no usable radio is attached.
            if code == 259 || code == 1167 || code == 1168 {
                return Ok(Vec::new());
            }
            if !support_service_running() {
                return Err(PlatformError::message(
                    "enumerating Bluetooth radios",
                    "the Bluetooth support service (bthserv) is not running",
                ));
            }
            return Err(PlatformError::from_win_error(
                "enumerating Bluetooth radios",
                &err,
            ));
        }
    };

    let mut out = Vec::new();
    loop {
        out.push(read_radio(radio));
        unsafe {
            let _ = CloseHandle(radio);
        }
        let mut next = HANDLE::default();
        if unsafe { BluetoothFindNextRadio(find, &mut next) }.is_err() {
            break;
        }
        radio = next;
    }
    unsafe {
        let _ = BluetoothFindRadioClose(find);
    }
    Ok(out)
}

/// Enumerate devices that the stack already knows about: connected,
/// remembered (paired) and authenticated. No inquiry is issued.
pub fn known_devices() -> Result<Vec<BluetoothDevice>> {
    // The device search uses `hRadio = NULL`, which requires a working radio;
    // surface the radio's error instead of a generic invalid-handle failure.
    match radios() {
        Ok(found) if found.is_empty() => return Ok(Vec::new()),
        Err(err) => return Err(err),
        _ => {}
    }

    // `hRadio: NULL` means "all radios".
    let params = BLUETOOTH_DEVICE_SEARCH_PARAMS {
        dwSize: size_of::<BLUETOOTH_DEVICE_SEARCH_PARAMS>() as u32,
        fReturnAuthenticated: BOOL(1),
        fReturnRemembered: BOOL(1),
        fReturnConnected: BOOL(1),
        fReturnUnknown: BOOL(0),
        fIssueInquiry: BOOL(0),
        cTimeoutMultiplier: 0,
        hRadio: HANDLE::default(),
    };

    let mut info = BLUETOOTH_DEVICE_INFO {
        dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32,
        ..Default::default()
    };
    let find = match unsafe { BluetoothFindFirstDevice(&params, &mut info) } {
        Ok(find) => find,
        Err(err) => {
            let code = crate::error::win32_code(&err);
            if code == 259 {
                return Ok(Vec::new());
            }
            return Err(PlatformError::from_win_error(
                "enumerating known Bluetooth devices",
                &err,
            ));
        }
    };

    let mut out = Vec::new();
    loop {
        out.push(BluetoothDevice {
            name: from_wide_buffer(&info.szName),
            address: address_string(&info.Address),
            connected: info.fConnected.as_bool(),
            remembered: info.fRemembered.as_bool(),
            authenticated: info.fAuthenticated.as_bool(),
            class_of_device: info.ulClassofDevice,
            last_seen: systemtime_to_utc(&info.stLastSeen),
            last_used: systemtime_to_utc(&info.stLastUsed),
        });
        info = BLUETOOTH_DEVICE_INFO {
            dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32,
            ..Default::default()
        };
        if unsafe { BluetoothFindNextDevice(find, &mut info) }.is_err() {
            break;
        }
    }
    unsafe {
        let _ = BluetoothFindDeviceClose(find);
    }
    Ok(out)
}

/// Whether the Bluetooth support service (`bthserv`) is running. This is the
/// Windows service that the Bluetooth API depends on.
pub fn support_service_running() -> bool {
    crate::services::query("bthserv")
        .map(|info| info.is_running())
        .unwrap_or(false)
}

/// Devices that are currently connected, used by diagnostics that care about
/// link state rather than the pairing list.
pub fn connected_devices() -> Result<Vec<BluetoothDevice>> {
    Ok(known_devices()?
        .into_iter()
        .filter(|device| device.connected)
        .collect())
}
