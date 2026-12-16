use crate::error::{PlatformError, Result};
use crate::util::from_pwstr;
use serde::Serialize;
use windows::core::{GUID, PROPVARIANT, PWSTR};
use windows::Win32::Media::Audio::{
    eCapture, eConsole, eRender, IMMDevice, IMMDeviceEnumerator, MMDeviceEnumerator,
    DEVICE_STATE_ACTIVE, DEVICE_STATE_DISABLED, DEVICE_STATE_NOTPRESENT, DEVICE_STATE_UNPLUGGED,
};
use windows::Win32::System::Com::StructuredStorage::PropVariantToStringAlloc;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    COINIT_MULTITHREADED, STGM_READ,
};
use windows::Win32::UI::Shell::PropertiesSystem::{IPropertyStore, PROPERTYKEY};

const PKEY_DEVICE_FRIENDLY_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xa45c254e_df1c_4efd_8020_67d146a850e0),
    pid: 14,
};
const PKEY_DEVICE_DEVICE_DESC: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xa45c254e_df1c_4efd_8020_67d146a850e0),
    pid: 2,
};

#[derive(Debug, Clone, Serialize)]
pub struct AudioEndpoint {
    pub id: String,
    pub name: String,
    pub flow: String,
    pub state: String,
    pub state_code: u32,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioSnapshot {
    pub default_render: Option<String>,
    pub default_capture: Option<String>,
    pub endpoints: Vec<AudioEndpoint>,
    pub active_render_count: usize,
    pub active_capture_count: usize,
    pub source: String,
    pub error: Option<String>,
}

fn state_label(code: u32) -> &'static str {
    if code == DEVICE_STATE_ACTIVE.0 {
        "Active"
    } else if code == DEVICE_STATE_DISABLED.0 {
        "Disabled"
    } else if code == DEVICE_STATE_NOTPRESENT.0 {
        "Not present"
    } else if code == DEVICE_STATE_UNPLUGGED.0 {
        "Unplugged"
    } else {
        "Unknown"
    }
}

fn friendly_name(device: &IMMDevice) -> Option<String> {
    unsafe {
        let store: IPropertyStore = device.OpenPropertyStore(STGM_READ).ok()?;
        for key in [&PKEY_DEVICE_FRIENDLY_NAME, &PKEY_DEVICE_DEVICE_DESC] {
            if let Ok(value) = store.GetValue(key) {
                if let Ok(pw) = PropVariantToStringAlloc(&value) {
                    let s = from_pwstr(pw);
                    CoTaskMemFree(Some(pw.0 as *const _));
                    if !s.trim().is_empty() {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn device_id(device: &IMMDevice) -> Option<String> {
    unsafe {
        device.GetId().ok().map(|pw| {
            let s = from_pwstr(pw);
            CoTaskMemFree(Some(pw.0 as *const _));
            s
        })
    }
}

fn collect_flow(
    enumerator: &IMMDeviceEnumerator,
    flow: windows::Win32::Media::Audio::EDataFlow,
    flow_label: &str,
    default_id: Option<&str>,
    out: &mut Vec<AudioEndpoint>,
) -> Result<()> {
    let state_mask = windows::Win32::Media::Audio::DEVICE_STATE(
        DEVICE_STATE_ACTIVE.0
            | DEVICE_STATE_DISABLED.0
            | DEVICE_STATE_NOTPRESENT.0
            | DEVICE_STATE_UNPLUGGED.0,
    );
    let collection = unsafe { enumerator.EnumAudioEndpoints(flow, state_mask) }
        .map_err(|e| PlatformError::from_win_error("enumerating audio endpoints", &e))?;
    let count = unsafe { collection.GetCount() }
        .map_err(|e| PlatformError::from_win_error("counting audio endpoints", &e))?;
    for i in 0..count.min(64) {
        let device = match unsafe { collection.Item(i) } {
            Ok(d) => d,
            Err(_) => continue,
        };
        let id = device_id(&device).unwrap_or_else(|| format!("<unknown-{i}>"));
        let state = unsafe { device.GetState() }.map(|s| s.0).unwrap_or(0);
        let name = friendly_name(&device).unwrap_or_else(|| id.clone());
        out.push(AudioEndpoint {
            is_default: default_id
                .map(|d| d.eq_ignore_ascii_case(&id))
                .unwrap_or(false),
            id,
            name,
            flow: flow_label.to_string(),
            state: state_label(state).to_string(),
            state_code: state,
        });
    }
    Ok(())
}

fn run_snapshot() -> Result<AudioSnapshot> {
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if hr.is_err() {
        return Err(PlatformError::message(
            "initializing COM for Core Audio",
            format!("CoInitializeEx failed: {}", hr.message()),
        ));
    }
    let _guard = ComGuard;

    let enumerator: IMMDeviceEnumerator =
        unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }.map_err(|e| {
            PlatformError::from_win_error(
                "creating MMDeviceEnumerator (audio service may be stopped)",
                &e,
            )
        })?;

    let default_render_id = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
        .ok()
        .and_then(|d| device_id(&d));
    let default_capture_id = unsafe { enumerator.GetDefaultAudioEndpoint(eCapture, eConsole) }
        .ok()
        .and_then(|d| device_id(&d));

    let default_render_name = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
        .ok()
        .and_then(|d| friendly_name(&d));
    let default_capture_name = unsafe { enumerator.GetDefaultAudioEndpoint(eCapture, eConsole) }
        .ok()
        .and_then(|d| friendly_name(&d));

    let mut endpoints = Vec::new();
    collect_flow(
        &enumerator,
        eRender,
        "render",
        default_render_id.as_deref(),
        &mut endpoints,
    )?;
    collect_flow(
        &enumerator,
        eCapture,
        "capture",
        default_capture_id.as_deref(),
        &mut endpoints,
    )?;

    let active_render_count = endpoints
        .iter()
        .filter(|e| e.flow == "render" && e.state_code == DEVICE_STATE_ACTIVE.0)
        .count();
    let active_capture_count = endpoints
        .iter()
        .filter(|e| e.flow == "capture" && e.state_code == DEVICE_STATE_ACTIVE.0)
        .count();

    Ok(AudioSnapshot {
        default_render: default_render_name,
        default_capture: default_capture_name,
        endpoints,
        active_render_count,
        active_capture_count,
        source: "Windows Core Audio (IMMDeviceEnumerator)".to_string(),
        error: None,
    })
}

/// Enumerate audio endpoints on a dedicated COM-initialized thread so the
/// apartment model is consistent regardless of which worker calls us.
pub fn snapshot() -> AudioSnapshot {
    match std::thread::spawn(run_snapshot).join() {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => AudioSnapshot {
            default_render: None,
            default_capture: None,
            endpoints: Vec::new(),
            active_render_count: 0,
            active_capture_count: 0,
            source: "Windows Core Audio (unavailable)".to_string(),
            error: Some(e.to_string()),
        },
        Err(_) => AudioSnapshot {
            default_render: None,
            default_capture: None,
            endpoints: Vec::new(),
            active_render_count: 0,
            active_capture_count: 0,
            source: "Windows Core Audio (worker failure)".to_string(),
            error: Some("audio enumeration worker panicked".to_string()),
        },
    }
}

struct ComGuard;
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

pub fn endpoint_summary(endpoint: &AudioEndpoint) -> String {
    format!(
        "{} [{}] — {}{}",
        endpoint.name,
        endpoint.flow,
        endpoint.state,
        if endpoint.is_default {
            " (default)"
        } else {
            ""
        }
    )
}

pub fn available() -> bool {
    snapshot().error.is_none()
}

pub fn active_endpoint_count() -> usize {
    snapshot()
        .endpoints
        .iter()
        .filter(|e| e.state_code == DEVICE_STATE_ACTIVE.0)
        .count()
}

pub fn propvariant_to_string(value: &PROPVARIANT) -> Option<String> {
    unsafe {
        PropVariantToStringAlloc(value)
            .ok()
            .map(|pw: PWSTR| from_pwstr(pw))
    }
}
