use crate::error::{PlatformError, Result};
use crate::registry::{read_string, HKLM};
use crate::util::{from_pwstr, from_wide_buffer, guid_to_string};
use serde::Serialize;
use std::mem::size_of;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Devices::DeviceAndDriverInstallation::*;

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub instance_id: String,
    pub description: String,
    pub friendly_name: Option<String>,
    pub class: String,
    pub class_guid: Option<String>,
    pub manufacturer: Option<String>,
    pub enumerator: Option<String>,
    pub location: Option<String>,
    pub driver_key: Option<String>,
    pub driver_version: Option<String>,
    pub driver_provider: Option<String>,
    pub driver_date: Option<String>,
    pub problem_code: u32,
    pub problem_label: String,
    pub has_problem: bool,
    pub status_flags: u32,
    pub parent_instance_id: Option<String>,
}

fn read_prop(
    set: HDEVINFO,
    info: &SP_DEVINFO_DATA,
    property: SETUP_DI_REGISTRY_PROPERTY,
) -> Option<String> {
    let mut buffer = vec![0u8; 4096];
    let mut needed = 0u32;
    let mut ty = 0u32;
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            set,
            info,
            property,
            Some(&mut ty),
            Some(&mut buffer),
            Some(&mut needed),
        )
    };
    if ok.is_err() {
        return None;
    }
    if ty == 0x0000_0007 {
        // REG_MULTI_SZ
        let u16s: Vec<u16> = buffer
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
        let first = String::from_utf16_lossy(&u16s[..end]);
        if first.is_empty() {
            None
        } else {
            Some(first)
        }
    } else {
        let s = from_wide_buffer(
            &buffer
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<u16>>(),
        );
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

pub fn problem_label(code: u32) -> &'static str {
    match code {
        0 => "No problem",
        1 => "Device is not configured correctly",
        2 => "Device loader failed to load the driver",
        3 => "Device driver is out of memory",
        4 => "Device is the wrong type",
        5 => "Device lacks an arbitrator",
        6 => "Device has a boot configuration conflict",
        7 => "Device failed to start a filter driver",
        8 => "Device loader could not find the driver",
        9 => "Device has invalid data",
        10 => "Device cannot start",
        11 => "Device failed a driver check",
        12 => "Device has a resource conflict",
        13 => "Device could not be verified",
        14 => "Device requires a restart",
        15 => "Device is re-enumerating",
        16 => "Device has a partial log configuration",
        17 => "Device has an unknown resource",
        18 => "Device needs to be reinstalled",
        19 => "Device registry is corrupt",
        20 => "Device failed to load its class installer",
        21 => "Device will be removed",
        22 => "Device is disabled",
        23 => "Device driver is not ready",
        24 => "Device is not present",
        25 => "Device has moved",
        26 => "Device is a phantom",
        27 => "Device has no valid log configuration",
        28 => "Device failed installation",
        29 => "Device is disabled in firmware",
        30 => "Device cannot share an IRQ",
        31 => "Device failed to add",
        32 => "Device has a disabled service",
        33 => "Device has an unknown problem",
        34 => "Device has no soft configuration",
        35 => "Device has a BIOS table problem",
        36 => "Device IRQ translation failed",
        37 => "Device failed a driver entry",
        38 => "Device driver failed prior unload",
        39 => "Device driver failed to load",
        40 => "Device driver service key is invalid",
        41 => "Legacy service has no devices",
        42 => "Duplicate device instance",
        43 => "Device failed post-start",
        44 => "Device is halted",
        45 => "Device is a phantom (not physically present)",
        46 => "Device has a reset problem",
        47 => "Device is held for eject",
        48 => "Device driver is blocked from loading",
        49 => "Device is waiting for another device",
        50 => "Device is waiting for a dependency",
        51 => "Device is waiting for a resource",
        52 => "Device driver signature could not be verified",
        53 => "Device needs a firmware update",
        54 => "Device was reset",
        55 => "Device installation is blocked by policy",
        _ => "Unrecognised device problem code",
    }
}

fn cm_parent(devinst: u32) -> Option<u32> {
    let mut parent = 0u32;
    let rc = unsafe { CM_Get_Parent(&mut parent, devinst, 0) };
    if rc.0 == 0 {
        Some(parent)
    } else {
        None
    }
}

fn cm_device_id(devinst: u32) -> Option<String> {
    let mut buf = vec![0u16; 512];
    let rc = unsafe { CM_Get_Device_IDW(devinst, &mut buf, 0) };
    if rc.0 == 0 {
        Some(from_wide_buffer(&buf))
    } else {
        None
    }
}

/// Enumerate all present devices via SetupAPI and the Configuration Manager.
pub fn enumerate_present() -> Result<Vec<DeviceInfo>> {
    let flags = SETUP_DI_GET_CLASS_DEVS_FLAGS(DIGCF_ALLCLASSES.0 | DIGCF_PRESENT.0);
    let set = unsafe { SetupDiGetClassDevsW(None, PCWSTR::null(), None, flags) }
        .map_err(|e| PlatformError::from_win_error("enumerating device information set", &e))?;
    let _guard = DeviceSetGuard(set);

    let mut out = Vec::new();
    for index in 0..4096u32 {
        let mut info: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
        info.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
        let ok = unsafe { SetupDiEnumDeviceInfo(set, index, &mut info) };
        if let Err(e) = ok {
            let code = crate::error::win32_code(&e);
            if code == 259 {
                break;
            }
            continue;
        }

        let mut id_buf = vec![0u16; 1024];
        let mut required = 0u32;
        let instance_id = unsafe {
            SetupDiGetDeviceInstanceIdW(set, &info, Some(&mut id_buf), Some(&mut required))
        }
        .ok()
        .map(|_| from_wide_buffer(&id_buf))
        .unwrap_or_default();
        if instance_id.is_empty() {
            continue;
        }

        let description = read_prop(set, &info, SPDRP_DEVICEDESC)
            .or_else(|| read_prop(set, &info, SPDRP_FRIENDLYNAME))
            .unwrap_or_else(|| instance_id.clone());
        let friendly = read_prop(set, &info, SPDRP_FRIENDLYNAME);
        let class = read_prop(set, &info, SPDRP_CLASS).unwrap_or_default();
        let class_guid = read_prop(set, &info, SPDRP_CLASSGUID);
        let manufacturer = read_prop(set, &info, SPDRP_MFG);
        let enumerator = read_prop(set, &info, SPDRP_ENUMERATOR_NAME);
        let location = read_prop(set, &info, SPDRP_LOCATION_INFORMATION);
        let driver_key = read_prop(set, &info, SPDRP_DRIVER);

        let mut flags_out: CM_DEVNODE_STATUS_FLAGS = CM_DEVNODE_STATUS_FLAGS(0);
        let mut problem_out: CM_PROB = CM_PROB(0);
        let status_rc =
            unsafe { CM_Get_DevNode_Status(&mut flags_out, &mut problem_out, info.DevInst, 0) };
        let (status_flags, problem_code) = if status_rc.0 == 0 {
            (flags_out.0, problem_out.0)
        } else {
            (0, 0)
        };

        let (driver_version, driver_provider, driver_date) =
            if let (Some(guid), Some(key)) = (class_guid.as_deref(), driver_key.as_deref()) {
                let path = format!(
                    "SYSTEM\\CurrentControlSet\\Control\\Class\\{}\\{}",
                    guid.trim_matches(['{', '}']),
                    key
                );
                (
                    read_string(HKLM, &path, "DriverVersion").ok().flatten(),
                    read_string(HKLM, &path, "ProviderName").ok().flatten(),
                    read_string(HKLM, &path, "DriverDate").ok().flatten(),
                )
            } else {
                (None, None, None)
            };

        let parent_instance_id = cm_parent(info.DevInst).and_then(cm_device_id);

        out.push(DeviceInfo {
            instance_id,
            description,
            friendly_name: friendly,
            class,
            class_guid,
            manufacturer,
            enumerator,
            location,
            driver_key,
            driver_version,
            driver_provider,
            driver_date,
            problem_code,
            problem_label: problem_label(problem_code).to_string(),
            has_problem: problem_code != 0,
            status_flags,
            parent_instance_id,
        });
    }

    out.sort_by(|a, b| {
        a.class
            .cmp(&b.class)
            .then_with(|| a.description.cmp(&b.description))
    });
    Ok(out)
}

/// Devices that report a Configuration Manager problem code.
pub fn problem_devices() -> Result<Vec<DeviceInfo>> {
    Ok(enumerate_present()?
        .into_iter()
        .filter(|d| d.has_problem)
        .collect())
}

pub fn devices_of_class(class_name: &str) -> Result<Vec<DeviceInfo>> {
    Ok(enumerate_present()?
        .into_iter()
        .filter(|d| d.class.eq_ignore_ascii_case(class_name))
        .collect())
}

pub fn device_by_instance(instance_id: &str) -> Result<DeviceInfo> {
    enumerate_present()?
        .into_iter()
        .find(|d| d.instance_id.eq_ignore_ascii_case(instance_id))
        .ok_or_else(|| PlatformError::NotFound(format!("device instance '{instance_id}'")))
}

struct DeviceSetGuard(HDEVINFO);
impl Drop for DeviceSetGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

pub fn device_summary(device: &DeviceInfo) -> String {
    format!(
        "{} [class {}] instance {} problem {} ({})",
        device.description,
        device.class,
        device.instance_id,
        device.problem_code,
        device.problem_label
    )
}

pub fn is_present(device: &DeviceInfo) -> bool {
    !device.instance_id.is_empty()
}

pub fn device_instance_id(device: &DeviceInfo) -> &str {
    &device.instance_id
}

pub fn friendly_or_desc(device: &DeviceInfo) -> String {
    device
        .friendly_name
        .clone()
        .unwrap_or_else(|| device.description.clone())
}

pub fn guid_string(guid: &windows::core::GUID) -> String {
    guid_to_string(guid)
}

pub fn pwstr_to_string(ptr: PWSTR) -> String {
    from_pwstr(ptr)
}
