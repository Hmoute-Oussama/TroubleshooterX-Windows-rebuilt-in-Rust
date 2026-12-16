use crate::error::{PlatformError, Result};
use crate::util::{from_wide_buffer, guid_to_string};
use serde::Serialize;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::*;

#[derive(Debug, Clone, Serialize)]
pub struct WlanInterface {
    pub guid: String,
    pub description: String,
    pub state: String,
    pub state_code: u32,
    pub connected_ssid: Option<String>,
    pub signal_quality: Option<u32>,
    pub rx_rate_kbps: Option<u32>,
    pub tx_rate_kbps: Option<u32>,
    pub security_enabled: Option<bool>,
    pub profile_name: Option<String>,
    pub bssid: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvailableNetwork {
    pub ssid: String,
    pub signal_quality: u32,
    pub secure: bool,
    pub connected: bool,
    pub has_profile: bool,
    pub connectable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RadioState {
    pub phy_index: u32,
    pub software_radio_on: bool,
    pub hardware_radio_on: bool,
}

struct WlanClient(HANDLE);
impl Drop for WlanClient {
    fn drop(&mut self) {
        unsafe {
            let _ = WlanCloseHandle(self.0, None);
        }
    }
}

fn open() -> Result<WlanClient> {
    let mut negotiated = 0u32;
    let mut handle = HANDLE::default();
    let rc = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut handle) };
    if rc != 0 {
        let msg = if rc == 1062 {
            "WLAN AutoConfig service (WlanSvc) is not running".to_string()
        } else {
            crate::error::format_win32_code(rc)
        };
        return Err(PlatformError::win32(
            format!("opening WLAN client ({msg})"),
            rc,
        ));
    }
    Ok(WlanClient(handle))
}

fn state_label(code: u32) -> &'static str {
    match code {
        0 => "Not ready",
        1 => "Connected",
        2 => "Ad-hoc network formed",
        3 => "Disconnecting",
        4 => "Disconnected",
        5 => "Associating",
        6 => "Discovering",
        7 => "Authenticating",
        _ => "Unknown",
    }
}

fn ssid_string(ssid: &DOT11_SSID) -> Option<String> {
    let len = (ssid.uSSIDLength as usize).min(32);
    if len == 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&ssid.ucSSID[..len]).to_string();
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

fn mac_string(bytes: &[u8; 6]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Enumerate wireless interfaces and their current connection state.
pub fn interfaces() -> Result<Vec<WlanInterface>> {
    let client = open()?;
    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    let rc = unsafe { WlanEnumInterfaces(client.0, None, &mut list_ptr) };
    if rc != 0 {
        return Err(PlatformError::win32("enumerating WLAN interfaces", rc));
    }
    if list_ptr.is_null() {
        return Ok(Vec::new());
    }
    let _free = WlanMemGuard(list_ptr as *const core::ffi::c_void);
    let count = unsafe { (*list_ptr).dwNumberOfItems as usize };
    let base =
        unsafe { std::ptr::addr_of!((*list_ptr).InterfaceInfo) as *const WLAN_INTERFACE_INFO };
    let mut out = Vec::new();
    for i in 0..count.min(32) {
        let info = unsafe { &*base.add(i) };
        let guid = info.InterfaceGuid;
        let description = from_wide_buffer(&info.strInterfaceDescription);
        let state_code = info.isState.0 as u32;
        let connection = current_connection_raw(client.0, &guid).ok().flatten();
        out.push(WlanInterface {
            guid: guid_to_string(&guid),
            description,
            state: state_label(state_code).to_string(),
            state_code,
            connected_ssid: connection.as_ref().and_then(|c| c.0.clone()),
            signal_quality: connection.as_ref().map(|c| c.1),
            rx_rate_kbps: connection.as_ref().map(|c| c.2),
            tx_rate_kbps: connection.as_ref().map(|c| c.3),
            security_enabled: connection.as_ref().map(|c| c.4),
            profile_name: connection.as_ref().and_then(|c| c.5.clone()),
            bssid: connection.as_ref().and_then(|c| c.6.clone()),
        });
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn current_connection_raw(
    handle: HANDLE,
    guid: &windows::core::GUID,
) -> Result<
    Option<(
        Option<String>,
        u32,
        u32,
        u32,
        bool,
        Option<String>,
        Option<String>,
    )>,
> {
    let mut size = 0u32;
    let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe {
        WlanQueryInterface(
            handle,
            guid,
            wlan_intf_opcode_current_connection,
            None,
            &mut size,
            &mut data,
            None,
        )
    };
    if rc != 0 {
        return Err(PlatformError::win32("querying WLAN connection", rc));
    }
    if data.is_null() {
        return Ok(None);
    }
    let _free = WlanMemGuard(data as *const core::ffi::c_void);
    let attrs = unsafe { &*(data as *const WLAN_CONNECTION_ATTRIBUTES) };
    if attrs.isState.0 == 0 {
        return Ok(None);
    }
    let assoc = &attrs.wlanAssociationAttributes;
    let ssid = ssid_string(&assoc.dot11Ssid);
    let profile = {
        let p = from_wide_buffer(&attrs.strProfileName);
        if p.is_empty() {
            None
        } else {
            Some(p)
        }
    };
    Ok(Some((
        ssid,
        assoc.wlanSignalQuality,
        assoc.ulRxRate,
        assoc.ulTxRate,
        attrs.wlanSecurityAttributes.bSecurityEnabled.as_bool(),
        profile,
        Some(mac_string(&assoc.dot11Bssid)),
    )))
}

struct WlanMemGuard(*const core::ffi::c_void);
impl Drop for WlanMemGuard {
    fn drop(&mut self) {
        unsafe { WlanFreeMemory(self.0) };
    }
}

/// Currently visible networks for an interface.
pub fn available_networks(guid: &str) -> Result<Vec<AvailableNetwork>> {
    let client = open()?;
    let parsed = parse_guid(guid).ok_or_else(|| {
        PlatformError::InvalidData(format!("invalid WLAN interface GUID '{guid}'"))
    })?;
    let mut list_ptr: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
    let rc = unsafe { WlanGetAvailableNetworkList(client.0, &parsed, 0, None, &mut list_ptr) };
    if rc != 0 {
        return Err(PlatformError::win32(
            "enumerating available wireless networks",
            rc,
        ));
    }
    if list_ptr.is_null() {
        return Ok(Vec::new());
    }
    let _free = WlanMemGuard(list_ptr as *const core::ffi::c_void);
    let count = unsafe { (*list_ptr).dwNumberOfItems as usize };
    let base = unsafe { std::ptr::addr_of!((*list_ptr).Network) as *const WLAN_AVAILABLE_NETWORK };
    let mut out = Vec::new();
    for i in 0..count.min(64) {
        let network = unsafe { &*base.add(i) };
        let ssid = ssid_string(&network.dot11Ssid).unwrap_or_else(|| "<hidden>".to_string());
        out.push(AvailableNetwork {
            ssid,
            signal_quality: network.wlanSignalQuality,
            secure: network.bSecurityEnabled.as_bool(),
            connected: network.dwFlags & 0x1 != 0,
            has_profile: network.dwFlags & 0x2 != 0,
            connectable: network.bNetworkConnectable.as_bool(),
        });
    }
    out.sort_by(|a, b| b.signal_quality.cmp(&a.signal_quality));
    Ok(out)
}

/// Read software and hardware radio state.
pub fn radio_state(guid: &str) -> Result<Vec<RadioState>> {
    let client = open()?;
    let parsed = parse_guid(guid).ok_or_else(|| {
        PlatformError::InvalidData(format!("invalid WLAN interface GUID '{guid}'"))
    })?;
    let mut size = 0u32;
    let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe {
        WlanQueryInterface(
            client.0,
            &parsed,
            wlan_intf_opcode_radio_state,
            None,
            &mut size,
            &mut data,
            None,
        )
    };
    if rc != 0 {
        return Err(PlatformError::win32("querying WLAN radio state", rc));
    }
    if data.is_null() {
        return Ok(Vec::new());
    }
    let _free = WlanMemGuard(data as *const core::ffi::c_void);
    let state = unsafe { &*(data as *const WLAN_RADIO_STATE) };
    let count = state.dwNumberOfPhys.min(64) as usize;
    let mut out = Vec::new();
    for i in 0..count {
        let phy = &state.PhyRadioState[i];
        out.push(RadioState {
            phy_index: phy.dwPhyIndex,
            software_radio_on: phy.dot11SoftwareRadioState.0 == 1,
            hardware_radio_on: phy.dot11HardwareRadioState.0 == 1,
        });
    }
    Ok(out)
}

pub fn parse_guid(value: &str) -> Option<windows::core::GUID> {
    let cleaned = value.trim().trim_matches(['{', '}']);
    let parts: Vec<&str> = cleaned.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let b = |s: &str| u8::from_str_radix(s, 16).ok();
    let data4 = [
        b(&parts[3][0..2])?,
        b(&parts[3][2..4])?,
        b(&parts[4][0..2])?,
        b(&parts[4][2..4])?,
        b(&parts[4][4..6])?,
        b(&parts[4][6..8])?,
        b(&parts[4][8..10])?,
        b(&parts[4][10..12])?,
    ];
    Some(windows::core::GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

/// Maps the WLAN reason code to a readable label for the most common cases.
pub fn reason_label(code: u32) -> &'static str {
    match code {
        0 => "No reason code",
        0x0003_0001 => "Unknown failure",
        0x0003_0002 => "Network not available",
        0x0004_0001 => "Connection failed",
        0x0004_0002 => "Network is hidden",
        0x0004_0006 => "Authentication failed",
        0x0004_0007 => "Association failed",
        0x0004_0008 => "Security key mismatch",
        0x0004_0009 => "802.1X authentication failed",
        0x0004_000A => "Profile is invalid",
        0x0004_000B => "Network is not compatible",
        _ => "See WLAN reason code documentation",
    }
}

pub fn interface_summary(iface: &WlanInterface) -> String {
    match &iface.connected_ssid {
        Some(ssid) => format!(
            "{} — {} ({}% signal, profile {})",
            iface.description,
            ssid,
            iface.signal_quality.unwrap_or(0),
            iface.profile_name.as_deref().unwrap_or("<none>")
        ),
        None => format!("{} — {}", iface.description, iface.state),
    }
}

pub struct WlanCapabilities;
impl WlanCapabilities {
    pub fn opens(&self) -> bool {
        open().is_ok()
    }
}
