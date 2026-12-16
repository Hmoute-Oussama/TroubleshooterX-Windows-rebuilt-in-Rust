use crate::error::{PlatformError, Result};
use crate::registry::{read_string, read_u32, HKCU, HKLM};
use crate::util::{from_pwstr, to_wide};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GET_ADAPTERS_ADDRESSES_FLAGS,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DNS_SERVER_ADDRESS_XP, IP_ADAPTER_GATEWAY_ADDRESS_LH,
    IP_ADAPTER_UNICAST_ADDRESS_LH,
};
use windows::Win32::NetworkManagement::Ndis::IF_OPER_STATUS;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::System::Com::CoUninitialize;

#[derive(Debug, Clone, Serialize)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub if_index: u32,
    pub ipv6_if_index: u32,
    pub if_type: String,
    pub if_type_code: u32,
    pub oper_status: String,
    pub oper_status_code: u32,
    pub mac_address: String,
    pub mtu: u32,
    pub link_speed_mbps: Option<u64>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub dhcp_v4_server: Option<String>,
    pub dns_suffix: Option<String>,
    pub is_wireless: bool,
    pub is_loopback: bool,
}

impl AdapterInfo {
    pub fn is_up(&self) -> bool {
        self.oper_status_code == 1
    }
    pub fn has_ipv4(&self) -> bool {
        !self.ipv4.is_empty()
    }
    pub fn primary_ipv4(&self) -> Option<&String> {
        self.ipv4.first()
    }
}

fn sockaddr_to_ip(addr: &SOCKADDR) -> Option<IpAddr> {
    if addr.sa_family == AF_INET {
        let v4 = unsafe { &*(addr as *const SOCKADDR as *const SOCKADDR_IN) };
        Some(IpAddr::V4(Ipv4Addr::from(
            unsafe { v4.sin_addr.S_un.S_addr }.to_ne_bytes(),
        )))
    } else if addr.sa_family == AF_INET6 {
        let v6 = unsafe { &*(addr as *const SOCKADDR as *const SOCKADDR_IN6) };
        Some(IpAddr::V6(Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte })))
    } else {
        None
    }
}

unsafe fn socket_address_ip(
    address: &windows::Win32::Networking::WinSock::SOCKET_ADDRESS,
) -> Option<IpAddr> {
    if address.lpSockaddr.is_null() {
        return None;
    }
    sockaddr_to_ip(&*address.lpSockaddr)
}

fn mac_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn if_type_label(code: u32) -> &'static str {
    match code {
        6 => "Ethernet",
        23 => "PPP",
        24 => "Loopback",
        71 => "Wi-Fi (IEEE 802.11)",
        131 => "Tunnel",
        243 => "Mobile broadband",
        244 => "Wi-Fi Direct",
        _ => "Other",
    }
}

fn oper_status_label(status: IF_OPER_STATUS) -> (&'static str, u32) {
    let code = status.0 as u32;
    let label = match code {
        1 => "Up",
        2 => "Down",
        3 => "Testing",
        4 => "Unknown",
        5 => "Dormant",
        6 => "Not present",
        7 => "Lower layer down",
        _ => "Unknown",
    };
    (label, code)
}

/// Enumerate network adapters using GetAdaptersAddresses.
pub fn adapters() -> Result<Vec<AdapterInfo>> {
    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(
        GAA_FLAG_INCLUDE_GATEWAYS.0
            | GAA_FLAG_SKIP_ANYCAST.0
            | GAA_FLAG_SKIP_MULTICAST.0
            | GAA_FLAG_INCLUDE_PREFIX.0,
    );
    let mut size = 16_384u32;
    let mut buffer: Vec<u64>;
    let mut attempts = 0;
    loop {
        buffer = vec![0u64; (size as usize) / 8 + 1];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if rc == 0 {
            break;
        }
        attempts += 1;
        if rc == 111 && attempts < 4 {
            // ERROR_BUFFER_OVERFLOW with updated size.
            continue;
        }
        return Err(PlatformError::win32("enumerating network adapters", rc));
    }

    let mut out = Vec::new();
    let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    let mut guard = 0;
    while !current.is_null() && guard < 256 {
        guard += 1;
        let adapter = unsafe { &*current };
        let name = from_pwstr(adapter.FriendlyName);
        let description = from_pwstr(adapter.Description);
        let (status, status_code) = oper_status_label(adapter.OperStatus);
        let mac_len = (adapter.PhysicalAddressLength as usize).min(8);
        let mac = mac_string(&adapter.PhysicalAddress[..mac_len]);
        let speed_mbps = if adapter.TransmitLinkSpeed > 0 {
            Some(adapter.TransmitLinkSpeed / 1_000_000)
        } else {
            None
        };

        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        let mut ptr = adapter.FirstUnicastAddress as *const IP_ADAPTER_UNICAST_ADDRESS_LH;
        let mut count = 0;
        while !ptr.is_null() && count < 64 {
            count += 1;
            let item = unsafe { &*ptr };
            if let Some(ip) = unsafe { socket_address_ip(&item.Address) } {
                // Link-local IPv6 addresses are noisy; keep them but mark the
                // family only. The diagnostics filter as needed.
                match ip {
                    IpAddr::V4(v4) => ipv4.push(v4.to_string()),
                    IpAddr::V6(v6) => ipv6.push(v6.to_string()),
                }
            }
            ptr = item.Next;
        }

        let mut gateways = Vec::new();
        let mut gw_ptr = adapter.FirstGatewayAddress as *const IP_ADAPTER_GATEWAY_ADDRESS_LH;
        let mut gw_count = 0;
        while !gw_ptr.is_null() && gw_count < 32 {
            gw_count += 1;
            let item = unsafe { &*gw_ptr };
            if let Some(ip) = unsafe { socket_address_ip(&item.Address) } {
                gateways.push(ip.to_string());
            }
            gw_ptr = item.Next;
        }

        let mut dns_servers = Vec::new();
        let mut dns_ptr = adapter.FirstDnsServerAddress as *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP;
        let mut dns_count = 0;
        while !dns_ptr.is_null() && dns_count < 32 {
            dns_count += 1;
            let item = unsafe { &*dns_ptr };
            if let Some(ip) = unsafe { socket_address_ip(&item.Address) } {
                dns_servers.push(ip.to_string());
            }
            dns_ptr = item.Next;
        }

        let dhcp = unsafe { socket_address_ip(&adapter.Dhcpv4Server) }
            .map(|ip| ip.to_string())
            .filter(|s| s != "0.0.0.0");

        let if_type_code = adapter.IfType;
        let is_loopback = if_type_code == 24;
        out.push(AdapterInfo {
            name,
            description,
            if_index: unsafe { adapter.Anonymous1.Anonymous.IfIndex },
            ipv6_if_index: adapter.Ipv6IfIndex,
            if_type: if_type_label(if_type_code).to_string(),
            if_type_code,
            oper_status: status.to_string(),
            oper_status_code: status_code,
            mac_address: mac,
            mtu: adapter.Mtu,
            link_speed_mbps: speed_mbps,
            ipv4,
            ipv6,
            gateways,
            dns_servers,
            dhcp_v4_server: dhcp,
            dns_suffix: {
                let s = from_pwstr(adapter.DnsSuffix);
                if s.is_empty() {
                    None
                } else {
                    Some(s)
                }
            },
            is_wireless: if_type_code == 71,
            is_loopback,
        });

        current = adapter.Next;
    }

    out.sort_by(|a, b| a.if_index.cmp(&b.if_index));
    Ok(out)
}

/// Adapters that can carry user traffic (up, not loopback, not tunnel).
pub fn active_adapters() -> Result<Vec<AdapterInfo>> {
    Ok(adapters()?
        .into_iter()
        .filter(|a| a.is_up() && !a.is_loopback && a.if_type_code != 131)
        .collect())
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectivityInfo {
    pub internet: bool,
    pub ipv4_internet: bool,
    pub ipv6_internet: bool,
    pub local_network: bool,
    pub connectivity_flags: Vec<String>,
    pub source: String,
    pub error: Option<String>,
}

/// Windows Network List Manager assessment of connectivity. This is the OS's
/// own view and is explicitly labelled as such, because it can lag behind
/// application traffic or be affected by captive portals.
pub fn nlm_connectivity() -> ConnectivityInfo {
    use windows::Win32::Networking::NetworkListManager::{
        INetworkListManager, NetworkListManager, NLM_CONNECTIVITY_IPV4_INTERNET,
        NLM_CONNECTIVITY_IPV4_LOCALNETWORK, NLM_CONNECTIVITY_IPV4_NOTRAFFIC,
        NLM_CONNECTIVITY_IPV4_SUBNET, NLM_CONNECTIVITY_IPV6_INTERNET,
        NLM_CONNECTIVITY_IPV6_LOCALNETWORK, NLM_CONNECTIVITY_IPV6_NOTRAFFIC,
        NLM_CONNECTIVITY_IPV6_SUBNET,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_ALL, COINIT_MULTITHREADED,
    };

    let result = std::thread::spawn(|| -> std::result::Result<ConnectivityInfo, String> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_err() {
            return Err(format!("CoInitializeEx failed: {}", hr.message()));
        }
        let _guard = ComGuard;
        let manager: INetworkListManager =
            unsafe { CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL) }
                .map_err(|e| format!("CoCreateInstance(NetworkListManager) failed: {e}"))?;
        let connectivity = unsafe { manager.GetConnectivity() }
            .map_err(|e| format!("INetworkListManager::GetConnectivity failed: {e}"))?;
        let value = connectivity.0;
        let mut flags = Vec::new();
        let mut push = |flag: i32, label: &str| {
            if value & flag != 0 {
                flags.push(label.to_string());
            }
        };
        push(NLM_CONNECTIVITY_IPV4_INTERNET.0, "IPv4 internet");
        push(NLM_CONNECTIVITY_IPV4_LOCALNETWORK.0, "IPv4 local network");
        push(NLM_CONNECTIVITY_IPV4_SUBNET.0, "IPv4 subnet");
        push(NLM_CONNECTIVITY_IPV4_NOTRAFFIC.0, "IPv4 no traffic");
        push(NLM_CONNECTIVITY_IPV6_INTERNET.0, "IPv6 internet");
        push(NLM_CONNECTIVITY_IPV6_LOCALNETWORK.0, "IPv6 local network");
        push(NLM_CONNECTIVITY_IPV6_SUBNET.0, "IPv6 subnet");
        push(NLM_CONNECTIVITY_IPV6_NOTRAFFIC.0, "IPv6 no traffic");
        Ok(ConnectivityInfo {
            internet: value & (NLM_CONNECTIVITY_IPV4_INTERNET.0 | NLM_CONNECTIVITY_IPV6_INTERNET.0)
                != 0,
            ipv4_internet: value & NLM_CONNECTIVITY_IPV4_INTERNET.0 != 0,
            ipv6_internet: value & NLM_CONNECTIVITY_IPV6_INTERNET.0 != 0,
            local_network: value
                & (NLM_CONNECTIVITY_IPV4_LOCALNETWORK.0 | NLM_CONNECTIVITY_IPV6_LOCALNETWORK.0)
                != 0,
            connectivity_flags: flags,
            source: "Windows Network List Manager (NLM_CONNECTIVITY)".to_string(),
            error: None,
        })
    })
    .join();

    match result {
        Ok(Ok(info)) => info,
        Ok(Err(e)) => ConnectivityInfo {
            internet: false,
            ipv4_internet: false,
            ipv6_internet: false,
            local_network: false,
            connectivity_flags: Vec::new(),
            source: "Windows Network List Manager (unavailable)".to_string(),
            error: Some(e),
        },
        Err(_) => ConnectivityInfo {
            internet: false,
            ipv4_internet: false,
            ipv6_internet: false,
            local_network: false,
            connectivity_flags: Vec::new(),
            source: "Windows Network List Manager (thread failure)".to_string(),
            error: Some("connectivity worker thread panicked".to_string()),
        },
    }
}

struct ComGuard;
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TcpProbeResult {
    pub host: String,
    pub port: u16,
    pub resolved_addresses: Vec<String>,
    pub connected: bool,
    pub error: Option<String>,
    pub latency_ms: Option<u64>,
}

/// TCP connect probe against a specific host and port. Performs real name
/// resolution and a real socket connection with a bounded timeout.
pub fn tcp_probe(host: &str, port: u16, timeout: Duration) -> TcpProbeResult {
    let started = Instant::now();
    let addresses: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(e) => {
            return TcpProbeResult {
                host: host.to_string(),
                port,
                resolved_addresses: Vec::new(),
                connected: false,
                error: Some(format!("name resolution failed: {e}")),
                latency_ms: None,
            }
        }
    };
    let resolved: Vec<String> = addresses.iter().map(|a| a.ip().to_string()).collect();
    if addresses.is_empty() {
        return TcpProbeResult {
            host: host.to_string(),
            port,
            resolved_addresses: resolved,
            connected: false,
            error: Some("name resolved to no addresses".to_string()),
            latency_ms: None,
        };
    }
    let mut last_error = None;
    for addr in addresses.iter().take(4) {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return TcpProbeResult {
                    host: host.to_string(),
                    port,
                    resolved_addresses: resolved,
                    connected: true,
                    error: None,
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                };
            }
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    TcpProbeResult {
        host: host.to_string(),
        port,
        resolved_addresses: resolved,
        connected: false,
        error: last_error,
        latency_ms: Some(started.elapsed().as_millis() as u64),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PingResult {
    pub target: String,
    pub success: bool,
    pub status_code: u32,
    pub status_label: String,
    pub rtt_ms: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyConfig {
    pub enabled: bool,
    pub server: Option<String>,
    pub bypass_list: Option<String>,
    pub auto_config_url: Option<String>,
    pub auto_detect: bool,
    pub source: String,
}

pub fn proxy_config() -> ProxyConfig {
    let base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enabled = read_u32(HKCU, base, "ProxyEnable")
        .ok()
        .flatten()
        .map(|v| v == 1)
        .unwrap_or(false);
    let server = read_string(HKCU, base, "ProxyServer").ok().flatten();
    let bypass = read_string(HKCU, base, "ProxyOverride").ok().flatten();
    let pac = read_string(HKCU, base, "AutoConfigURL").ok().flatten();
    let auto_detect = read_u32(HKCU, base, "AutoDetect")
        .ok()
        .flatten()
        .map(|v| v == 1)
        .unwrap_or(false);
    ProxyConfig {
        enabled,
        server,
        bypass_list: bypass,
        auto_config_url: pac,
        auto_detect,
        source: format!("HKCU\\{base}"),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallProfile {
    pub profile: String,
    pub enabled: Option<bool>,
    pub block_all_inbound: Option<bool>,
    pub notify_on_disabled: Option<bool>,
    pub registry_path: String,
}

pub fn firewall_profiles() -> Vec<FirewallProfile> {
    let profiles = [
        (
            "Domain",
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        ),
        (
            "Private",
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        ),
        (
            "Public",
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        ),
    ];
    profiles
        .iter()
        .map(|(name, path)| FirewallProfile {
            profile: name.to_string(),
            enabled: read_u32(HKLM, path, "EnableFirewall")
                .ok()
                .flatten()
                .map(|v| v == 1),
            block_all_inbound: read_u32(HKLM, path, "DisableUnicastResponsesToMulticastBroadcast")
                .ok()
                .flatten()
                .map(|v| v == 1),
            notify_on_disabled: read_u32(HKLM, path, "DisableNotifications")
                .ok()
                .flatten()
                .map(|v| v == 1),
            registry_path: format!("HKLM\\{path}"),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct HostsEntry {
    pub line_number: usize,
    pub address: String,
    pub hostnames: Vec<String>,
    pub raw: String,
}

/// Parse the hosts file. Comments and blank lines are skipped. The file itself
/// is capped to 2 MiB to avoid pathological input.
pub fn hosts_entries() -> Result<Vec<HostsEntry>> {
    let path = std::path::PathBuf::from(crate::system::windows_directory())
        .join("System32\\drivers\\etc\\hosts");
    let meta = std::fs::metadata(&path).map_err(|e| {
        PlatformError::message(format!("reading {}", path.display()), e.to_string())
    })?;
    if meta.len() > 2 * 1024 * 1024 {
        return Err(PlatformError::InvalidData(format!(
            "hosts file is unexpectedly large ({} bytes)",
            meta.len()
        )));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| {
        PlatformError::message(format!("reading {}", path.display()), e.to_string())
    })?;
    let mut out = Vec::new();
    for (i, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_comment = trimmed.split('#').next().unwrap_or("").trim();
        let mut parts = without_comment.split_whitespace();
        let address = match parts.next() {
            Some(a) => a.to_string(),
            None => continue,
        };
        let hostnames: Vec<String> = parts.map(|s| s.to_string()).collect();
        if hostnames.is_empty() {
            continue;
        }
        out.push(HostsEntry {
            line_number: i + 1,
            address,
            hostnames,
            raw: crate::util::sanitize_text(trimmed, 300),
        });
    }
    Ok(out)
}

/// Flush the Windows DNS resolver cache using the documented API.
pub fn flush_dns_cache() -> Result<()> {
    crate::dns::flush_resolver_cache()
}

/// Release and renew the DHCP lease for a specific interface. This is a
/// disruptive operation and is only invoked by the repair engine after approval.
pub fn renew_dhcp(interface_index: u32, adapter_name: &str) -> Result<Vec<String>> {
    let mut map = windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_INDEX_MAP {
        Index: interface_index,
        Name: [0u16; 128],
    };
    let name: Vec<u16> = adapter_name.encode_utf16().collect();
    for (i, u) in name.iter().take(127).enumerate() {
        map.Name[i] = *u;
    }
    let mut operations = Vec::new();
    let release =
        unsafe { windows_sys::Win32::NetworkManagement::IpHelper::IpReleaseAddress(&map) };
    if release == 0 {
        operations.push("DHCP lease released".to_string());
    } else {
        operations.push(format!(
            "DHCP release returned error {release} (a lease may not have been held)"
        ));
    }
    let renew = unsafe { windows_sys::Win32::NetworkManagement::IpHelper::IpRenewAddress(&map) };
    if renew == 0 {
        operations.push("DHCP lease renewed".to_string());
        Ok(operations)
    } else {
        operations.push(format!("DHCP renew returned error {renew}"));
        Err(PlatformError::win32(
            format!("renewing DHCP lease on '{adapter_name}'"),
            renew,
        ))
    }
}

/// Send a real ICMP echo request to an IPv4 address.
pub fn ping(ip: Ipv4Addr, timeout_ms: u32) -> PingResult {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
    };
    let target = ip.to_string();
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle as isize == -1 {
        return PingResult {
            target,
            success: false,
            status_code: 0,
            status_label: "IcmpCreateFile failed".to_string(),
            rtt_ms: None,
            error: Some(std::io::Error::last_os_error().to_string()),
        };
    }
    let reply_len = std::mem::size_of::<ICMP_ECHO_REPLY>() + 64;
    let mut reply = vec![0u64; reply_len / 8 + 2];
    let reply_bytes = (reply.len() * 8) as u32;
    let dest = u32::from_ne_bytes(ip.octets());
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            std::ptr::null(),
            0,
            std::ptr::null(),
            reply.as_mut_ptr() as *mut _,
            reply_bytes,
            timeout_ms,
        )
    };
    let result = if count == 0 {
        let err = std::io::Error::last_os_error();
        PingResult {
            target,
            success: false,
            status_code: 0,
            status_label: "No ICMP reply".to_string(),
            rtt_ms: None,
            error: Some(err.to_string()),
        }
    } else {
        let echo = unsafe { &*(reply.as_ptr() as *const ICMP_ECHO_REPLY) };
        let label = match echo.Status {
            0 => "Success",
            11002 => "Destination network unreachable",
            11003 => "Destination host unreachable",
            11004 => "Destination protocol unreachable",
            11005 => "Destination port unreachable",
            11010 => "Request timed out",
            11013 => "TTL expired",
            _ => "ICMP error",
        };
        PingResult {
            target,
            success: echo.Status == 0,
            status_code: echo.Status,
            status_label: label.to_string(),
            rtt_ms: if echo.Status == 0 {
                Some(echo.RoundTripTime)
            } else {
                None
            },
            error: None,
        }
    };
    unsafe { IcmpCloseHandle(handle) };
    result
}

/// Best route lookup for a destination. Returns the interface index and next
/// hop, which is real routing-table data from the Windows IP Helper API.
pub fn best_route(destination: Ipv4Addr) -> Result<RouteInfo> {
    use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};
    let dest = u32::from_ne_bytes(destination.octets());
    let mut row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
    let rc = unsafe { GetBestRoute(dest, 0, &mut row) };
    if rc != 0 {
        return Err(PlatformError::win32("looking up best route", rc));
    }
    Ok(RouteInfo {
        destination: destination.to_string(),
        interface_index: row.dwForwardIfIndex,
        next_hop: Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes()).to_string(),
        metric: row.dwForwardMetric1,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteInfo {
    pub destination: String,
    pub interface_index: u32,
    pub next_hop: String,
    pub metric: u32,
}

/// Resolve the local address that would be used to reach a destination.
pub fn local_address_for(destination: Ipv4Addr) -> Option<String> {
    let dest = SocketAddr::new(IpAddr::V4(destination), 53);
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect(dest).ok()?;
    socket.local_addr().ok().map(|a| a.ip().to_string())
}

/// Return adapters whose DHCP server address indicates DHCP is in use.
pub fn dhcp_adapters() -> Result<Vec<AdapterInfo>> {
    Ok(adapters()?
        .into_iter()
        .filter(|a| a.is_up() && !a.is_loopback && a.dhcp_v4_server.is_some() && a.has_ipv4())
        .collect())
}

pub fn adapter_by_index(index: u32) -> Result<AdapterInfo> {
    adapters()?
        .into_iter()
        .find(|a| a.if_index == index)
        .ok_or_else(|| PlatformError::NotFound(format!("network adapter index {index}")))
}

/// Environment proxy settings (WinHTTP / WinINet) are not read here on purpose:
/// they are per-process and can differ from the user's settings. The proxy
/// diagnostic reports the persisted user configuration instead.
pub fn proxy_environment_note() -> Option<String> {
    std::env::var("HTTP_PROXY").ok().map(|_| {
        "HTTP_PROXY is set in this process environment; it may not reflect system settings"
            .to_string()
    })
}

pub fn wide(s: &str) -> Vec<u16> {
    to_wide(s)
}

pub fn win32_ok(rc: u32) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(PlatformError::win32("Windows networking call", rc))
    }
}

pub fn error_code_is_not_found(code: u32) -> bool {
    code == 1168 || code == WIN32_ERROR(1168).0
}
