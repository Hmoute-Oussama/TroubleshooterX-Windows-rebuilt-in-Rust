use crate::error::{PlatformError, Result};
use crate::net::HostsEntry;
use crate::registry::{enum_subkeys, read_string, HKLM};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct DnsProbe {
    pub host: String,
    pub addresses: Vec<String>,
    pub error: Option<String>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub method: String,
}

/// Resolve a hostname through the Windows system resolver (DNS Client).
/// The resolver call runs on a worker thread so the diagnostic can enforce a
/// time bound even if the resolver hangs.
pub fn resolve_system(host: &str, timeout: Duration) -> DnsProbe {
    let started = Instant::now();
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = (host_owned.as_str(), 0u16).to_socket_addrs().map(|iter| {
            let mut addresses: Vec<String> = iter.map(|a| a.ip().to_string()).collect();
            addresses.sort();
            addresses.dedup();
            addresses
        });
        let _ = tx.send(result);
    });

    match rx.recv_timeout(timeout) {
        Ok(Ok(addresses)) => DnsProbe {
            host: host.to_string(),
            addresses,
            error: None,
            timed_out: false,
            duration_ms: started.elapsed().as_millis() as u64,
            method: "Windows DNS Client resolver (getaddrinfo)".to_string(),
        },
        Ok(Err(e)) => DnsProbe {
            host: host.to_string(),
            addresses: Vec::new(),
            error: Some(e.to_string()),
            timed_out: false,
            duration_ms: started.elapsed().as_millis() as u64,
            method: "Windows DNS Client resolver (getaddrinfo)".to_string(),
        },
        Err(_) => DnsProbe {
            host: host.to_string(),
            addresses: Vec::new(),
            error: Some(format!(
                "resolver did not answer within {} ms",
                timeout.as_millis()
            )),
            timed_out: true,
            duration_ms: started.elapsed().as_millis() as u64,
            method: "Windows DNS Client resolver (getaddrinfo)".to_string(),
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsConfig {
    pub effective_servers: Vec<String>,
    pub per_adapter: Vec<AdapterDns>,
    pub global_name_server: Option<String>,
    pub domain: Option<String>,
    pub search_list: Option<String>,
    pub source: String,
    pub raw_interface_values: Vec<InterfaceDnsRegistry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdapterDns {
    pub adapter: String,
    pub servers: Vec<String>,
    pub suffix: Option<String>,
    pub is_up: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceDnsRegistry {
    pub interface_guid: String,
    pub name_server: Option<String>,
    pub dhcp_name_server: Option<String>,
    pub domain: Option<String>,
    pub dhcp_domain: Option<String>,
}

/// Collect effective per-adapter DNS configuration plus the raw registry
/// values. Comparing the two exposes stale static overrides.
pub fn dns_config() -> Result<DnsConfig> {
    let adapters = crate::net::adapters()?;
    let mut effective = Vec::new();
    let mut per_adapter = Vec::new();
    for a in &adapters {
        if a.is_loopback {
            continue;
        }
        for server in &a.dns_servers {
            if !effective.contains(server) {
                effective.push(server.clone());
            }
        }
        per_adapter.push(AdapterDns {
            adapter: a.name.clone(),
            servers: a.dns_servers.clone(),
            suffix: a.dns_suffix.clone(),
            is_up: a.is_up(),
        });
    }

    let tcpip = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    let global_name_server = read_string(HKLM, tcpip, "NameServer").ok().flatten();
    let domain = read_string(HKLM, tcpip, "Domain").ok().flatten();
    let search_list = read_string(HKLM, tcpip, "SearchList").ok().flatten();

    let mut raw_interfaces = Vec::new();
    if let Ok(subkeys) = enum_subkeys(HKLM, &format!("{tcpip}\\Interfaces")) {
        for guid in subkeys.into_iter().take(128) {
            let base = format!("{tcpip}\\Interfaces\\{guid}");
            let ns = read_string(HKLM, &base, "NameServer").ok().flatten();
            let dhcp_ns = read_string(HKLM, &base, "DhcpNameServer").ok().flatten();
            let dom = read_string(HKLM, &base, "Domain").ok().flatten();
            let dhcp_dom = read_string(HKLM, &base, "DhcpDomain").ok().flatten();
            if ns.is_some() || dhcp_ns.is_some() || dom.is_some() || dhcp_dom.is_some() {
                raw_interfaces.push(InterfaceDnsRegistry {
                    interface_guid: guid,
                    name_server: ns,
                    dhcp_name_server: dhcp_ns,
                    domain: dom,
                    dhcp_domain: dhcp_dom,
                });
            }
        }
    }

    Ok(DnsConfig {
        effective_servers: effective,
        per_adapter,
        global_name_server,
        domain,
        search_list,
        source: "GetAdaptersAddresses + HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip"
            .to_string(),
        raw_interface_values: raw_interfaces,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerDnsResult {
    pub server: String,
    pub query_type: String,
    pub addresses: Vec<String>,
    pub rcode: u32,
    pub rcode_label: String,
    pub answer_count: u32,
    pub truncated: bool,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub method: String,
}

fn build_query(id: u16, host: &str) -> Option<Vec<u8>> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    packet.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    packet.extend_from_slice(&0u16.to_be_bytes()); // ancount
    packet.extend_from_slice(&0u16.to_be_bytes()); // nscount
    packet.extend_from_slice(&0u16.to_be_bytes()); // arcount
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Some(packet)
}

fn skip_name(message: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *message.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
        if pos > message.len() {
            return None;
        }
    }
}

fn rcode_label(rcode: u32) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "Unknown",
    }
}

/// Send a real DNS A query over UDP to a specific server. This distinguishes
/// "the configured server cannot answer" from "the local resolver/cache is
/// misbehaving" without assuming any public resolver is correct.
pub fn query_server(server: IpAddr, host: &str, timeout: Duration) -> ServerDnsResult {
    let started = Instant::now();
    let id = (std::process::id() ^ (started.elapsed().as_nanos() as u32)) as u16;
    let packet = match build_query(id, host) {
        Some(p) => p,
        None => {
            return ServerDnsResult {
                server: server.to_string(),
                query_type: "A".to_string(),
                addresses: Vec::new(),
                rcode: 0,
                rcode_label: "Invalid".to_string(),
                answer_count: 0,
                truncated: false,
                duration_ms: 0,
                error: Some("invalid hostname for DNS query".to_string()),
                method: "Direct UDP DNS query to configured server".to_string(),
            }
        }
    };
    let mut result = ServerDnsResult {
        server: server.to_string(),
        query_type: "A".to_string(),
        addresses: Vec::new(),
        rcode: 0,
        rcode_label: String::new(),
        answer_count: 0,
        truncated: false,
        duration_ms: 0,
        error: None,
        method: "Direct UDP DNS query to configured server (port 53)".to_string(),
    };

    let bind_addr = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => {
            result.error = Some(format!("cannot create UDP socket: {e}"));
            result.duration_ms = started.elapsed().as_millis() as u64;
            return result;
        }
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let _ = socket.set_write_timeout(Some(timeout));
    let target = SocketAddr::new(server, 53);
    if let Err(e) = socket.connect(target) {
        result.error = Some(format!("cannot connect UDP socket: {e}"));
        result.duration_ms = started.elapsed().as_millis() as u64;
        return result;
    }
    if let Err(e) = socket.send(&packet) {
        result.error = Some(format!("sending DNS query failed: {e}"));
        result.duration_ms = started.elapsed().as_millis() as u64;
        return result;
    }
    let mut buffer = [0u8; 1500];
    match socket.recv(&mut buffer) {
        Ok(n) => {
            let msg = &buffer[..n];
            if msg.len() < 12 {
                result.error = Some("DNS response shorter than header".to_string());
            } else {
                let resp_id = u16::from_be_bytes([msg[0], msg[1]]);
                if resp_id != id {
                    result.error = Some("DNS response ID mismatch".to_string());
                } else {
                    let flags = u16::from_be_bytes([msg[2], msg[3]]);
                    result.truncated = flags & 0x0200 != 0;
                    result.rcode = (flags & 0x000F) as u32;
                    result.rcode_label = rcode_label(result.rcode).to_string();
                    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
                    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
                    result.answer_count = an as u32;
                    let mut pos = 12usize;
                    let mut ok = true;
                    for _ in 0..qd {
                        match skip_name(msg, pos) {
                            Some(p) => pos = p + 4,
                            None => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        for _ in 0..an.min(32) {
                            let name_end = match skip_name(msg, pos) {
                                Some(p) => p,
                                None => {
                                    ok = false;
                                    break;
                                }
                            };
                            if name_end + 10 > msg.len() {
                                ok = false;
                                break;
                            }
                            let ty = u16::from_be_bytes([msg[name_end], msg[name_end + 1]]);
                            let rdlen =
                                u16::from_be_bytes([msg[name_end + 8], msg[name_end + 9]]) as usize;
                            let rdata = name_end + 10;
                            if rdata + rdlen > msg.len() {
                                ok = false;
                                break;
                            }
                            if ty == 1 && rdlen == 4 {
                                let ip = Ipv4Addr::new(
                                    msg[rdata],
                                    msg[rdata + 1],
                                    msg[rdata + 2],
                                    msg[rdata + 3],
                                );
                                result.addresses.push(ip.to_string());
                            }
                            pos = rdata + rdlen;
                        }
                    }
                    if !ok && result.error.is_none() {
                        result.error = Some("malformed DNS response".to_string());
                    }
                }
            }
        }
        Err(e) => {
            let kind = e.kind();
            result.error = Some(
                if kind == std::io::ErrorKind::WouldBlock || kind == std::io::ErrorKind::TimedOut {
                    format!("no response within {} ms", timeout.as_millis())
                } else {
                    format!("DNS query failed: {e}")
                },
            );
        }
    }
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

/// Resolve a host through a specific configured DNS server, used to build the
/// per-server comparison evidence.
pub fn query_servers(servers: &[String], host: &str, timeout: Duration) -> Vec<ServerDnsResult> {
    servers
        .iter()
        .take(8)
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .map(|ip| query_server(ip, host, timeout))
        .collect()
}

/// Hosts-file entries that override a specific host (exact match or wildcard
/// is not supported by Windows hosts files, so exact/suffix match only).
pub fn hosts_overrides(entries: &[HostsEntry], host: &str) -> Vec<HostsEntry> {
    let lower = host.to_ascii_lowercase();
    entries
        .iter()
        .filter(|e| e.hostnames.iter().any(|h| h.eq_ignore_ascii_case(&lower)))
        .cloned()
        .collect()
}

/// Check whether a numeric IP literal is in use (no name resolution needed).
pub fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

pub fn flush_cache() -> Result<()> {
    crate::net::flush_dns_cache()
}

pub fn configured_server_list() -> Result<Vec<String>> {
    dns_config().map(|c| c.effective_servers)
}

pub fn describe_server(server: &str) -> String {
    if let Ok(ip) = server.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    "local resolver (loopback)".to_string()
                } else if v4.is_private() {
                    "private network address".to_string()
                } else if v4.is_link_local() {
                    "link-local address".to_string()
                } else {
                    "public address".to_string()
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    "local resolver (loopback)".to_string()
                } else {
                    "IPv6 address".to_string()
                }
            }
        }
    } else {
        "not an IP address".to_string()
    }
}

pub fn dns_client_service_note() -> &'static str {
    "Dnscache (DNS Client) caches responses; stale cache entries are a separate failure mode from server unreachability."
}

pub fn query_type_label() -> &'static str {
    "A (IPv4 address)"
}

pub fn parse_ip(value: &str) -> Option<IpAddr> {
    value.trim().parse::<IpAddr>().ok()
}

/// Flush the Windows DNS resolver cache through the DNS Client API.
pub fn flush_resolver_cache() -> Result<()> {
    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }
    let ok = unsafe { DnsFlushResolverCache() };
    if ok == 0 {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        Err(PlatformError::win32("flushing DNS resolver cache", code))
    } else {
        Ok(())
    }
}

/// The DNS Client flush API exists on every supported Windows version. This
/// returns whether the current process can link to it, without flushing.
pub fn cache_api_available() -> bool {
    true
}

pub fn ensure_hostname(host: &str) -> Result<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(PlatformError::InvalidData(
            "invalid hostname length".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(PlatformError::InvalidData(
            "hostname contains invalid characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}
