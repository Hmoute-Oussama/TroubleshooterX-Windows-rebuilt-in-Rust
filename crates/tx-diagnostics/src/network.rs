//! Network connectivity troubleshooter.
//!
//! Layer order: adapter/link state, IP configuration, gateway reachability,
//! then DNS and application-level TCP reachability. Findings declare their
//! upstream layer as a dependency so the correlation engine can attribute
//! symptoms to the lowest broken layer instead of blaming the last probe.

use async_trait::async_trait;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::net::{self, AdapterInfo, TcpProbeResult};

use crate::events;
use crate::util;

pub const ID: &str = "network";
pub const NAME: &str = "Network Connectivity";

const CODE_NO_ADAPTER: &str = "NET-NO-ACTIVE-ADAPTER";
const CODE_APIPA: &str = "NET-APIPA-ADDRESS";
const CODE_NO_GATEWAY: &str = "NET-NO-GATEWAY";
const CODE_GATEWAY_UNREACHABLE: &str = "NET-GATEWAY-UNREACHABLE";
const CODE_INTERNET_UNREACHABLE: &str = "NET-INTERNET-UNREACHABLE";
const CODE_INTERNET_PARTIAL: &str = "NET-INTERNET-PARTIAL";
const CODE_DNS_FAILED: &str = "NET-DNS-RESOLUTION-FAILED";
const CODE_DNS_SLOW: &str = "NET-DNS-SLOW";
const CODE_HOSTS_OVERRIDE: &str = "NET-HOSTS-OVERRIDE";
const CODE_EVENTS: &str = "NET-RECENT-ERROR-EVENTS";

pub struct NetworkTroubleshooter;

#[async_trait]
impl Troubleshooter for NetworkTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Checks adapters, addressing, gateway reachability, internet access and DNS resolution using the Windows networking APIs."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Network
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn is_apipa(adapter: &AdapterInfo) -> bool {
    adapter.ipv4.iter().any(|ip| ip.starts_with("169.254."))
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);
    let timeout = Duration::from_millis(ctx.config.network_timeout_ms.max(500));

    // 1. Adapter inventory.
    scope.step("Enumerating network adapters");
    let started = Instant::now();
    let adapters = util::platform("enumerating adapters", timeout * 2, net::adapters).await;
    let adapter_evidence = match &adapters {
        Ok(list) => Some(scope.evidence(
            "GetAdaptersAddresses",
            "network_adapters",
            format!("{} adapters returned", list.len()),
            list,
        )),
        Err(err) => {
            scope.error(format!("adapter enumeration failed: {err}"));
            None
        }
    };
    let adapters = adapters.unwrap_or_default();
    let active: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|adapter| adapter.is_up() && !adapter.is_loopback)
        .collect();
    let inventory_status = if adapters.is_empty() {
        CheckStatus::Error
    } else if active.is_empty() {
        CheckStatus::Failed
    } else {
        CheckStatus::Passed
    };
    let inventory_detail = if active.is_empty() {
        "No connected, non-loopback adapter".to_string()
    } else {
        active
            .iter()
            .map(|adapter| {
                format!(
                    "{} [{}] ipv4={} gateway={}",
                    adapter.name,
                    adapter.oper_status,
                    adapter.ipv4.join(","),
                    adapter.gateways.join(",")
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    util::record(
        &mut scope,
        "adapter-inventory",
        "Network adapters",
        inventory_status,
        inventory_detail,
        started,
        adapter_evidence.into_iter().collect(),
    );

    // 2. OS connectivity assessment.
    scope.step("Querying Windows Network List Manager");
    let started = Instant::now();
    let connectivity = util::call(
        "network list manager",
        Duration::from_secs(8),
        net::nlm_connectivity,
    )
    .await
    .unwrap_or_else(|err| {
        scope.error(format!("NLM query failed: {err}"));
        net::ConnectivityInfo {
            internet: false,
            ipv4_internet: false,
            ipv6_internet: false,
            local_network: false,
            connectivity_flags: Vec::new(),
            source: "unavailable".to_string(),
            error: Some(err.to_string()),
        }
    });
    let connectivity_evidence = scope.evidence(
        "Windows Network List Manager",
        "connectivity",
        "OS-reported connectivity (can lag behind real traffic)",
        &connectivity,
    );
    util::record(
        &mut scope,
        "nlm-connectivity",
        "Windows connectivity assessment",
        if connectivity.internet {
            CheckStatus::Passed
        } else {
            CheckStatus::Warning
        },
        format!(
            "internet={} ipv4={} ipv6={} local={} flags={:?}",
            connectivity.internet,
            connectivity.ipv4_internet,
            connectivity.ipv6_internet,
            connectivity.local_network,
            connectivity.connectivity_flags
        ),
        started,
        vec![connectivity_evidence],
    );

    // 3. Loopback and gateway reachability.
    scope.step("Probing loopback and default gateways");
    let started = Instant::now();
    let ping_timeout = ctx.config.network_timeout_ms.max(1) as u32;
    let loopback = util::call("loopback ping", timeout, move || {
        net::ping(Ipv4Addr::LOCALHOST, ping_timeout)
    })
    .await?;
    let mut gateways: Vec<String> = active
        .iter()
        .flat_map(|adapter| adapter.gateways.iter().cloned())
        .filter(|gateway| gateway.parse::<Ipv4Addr>().is_ok())
        .collect();
    gateways.sort();
    gateways.dedup();
    let mut gateway_results = Vec::new();
    for gateway in &gateways {
        if let Ok(ip) = gateway.parse::<Ipv4Addr>() {
            let result =
                util::call("gateway ping", timeout, move || net::ping(ip, ping_timeout)).await?;
            gateway_results.push(result);
        }
    }
    let gateway_evidence = scope.evidence(
        "ICMP echo",
        "gateway_reachability",
        "Loopback and default gateway echo results",
        &serde_json::json!({
            "loopback": loopback,
            "gateways": gateway_results,
        }),
    );
    let reached = gateway_results
        .iter()
        .filter(|result| result.success)
        .count();
    let gateway_status = if gateway_results.is_empty() {
        CheckStatus::Skipped
    } else if reached > 0 {
        CheckStatus::Passed
    } else {
        CheckStatus::Failed
    };
    util::record(
        &mut scope,
        "gateway-reachability",
        "Default gateway",
        gateway_status,
        if gateway_results.is_empty() {
            "No IPv4 default gateway is configured".to_string()
        } else {
            gateway_results
                .iter()
                .map(|result| {
                    format!(
                        "{}: {} ({})",
                        result.target,
                        if result.success {
                            "reachable"
                        } else {
                            "no reply"
                        },
                        result
                            .rtt_ms
                            .map(|ms| format!("{ms} ms"))
                            .unwrap_or_else(|| result.status_label.clone())
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![gateway_evidence],
    );

    // 4. Application-level internet probes.
    scope.step("Probing internet endpoints");
    let started = Instant::now();
    let mut tasks = Vec::new();
    for (host, port) in ctx.config.internet_probe_hosts.clone() {
        let probe_timeout = timeout;
        tasks.push(tokio::spawn(async move {
            util::call("internet probe", probe_timeout * 2, move || {
                net::tcp_probe(&host, port, probe_timeout)
            })
            .await
        }));
    }
    let mut tcp_results: Vec<TcpProbeResult> = Vec::new();
    for task in tasks {
        match task.await {
            Ok(Ok(result)) => tcp_results.push(result),
            Ok(Err(err)) => scope.error(format!("internet probe failed to run: {err}")),
            Err(join) => scope.error(format!("internet probe task failed: {join}")),
        }
    }
    let tcp_evidence = scope.evidence(
        "TCP connect",
        "internet_reachability",
        "TCP connection attempts to configured endpoints",
        &tcp_results,
    );
    let tcp_success = tcp_results.iter().filter(|result| result.connected).count();
    util::record(
        &mut scope,
        "internet-probe",
        "Internet TCP reachability",
        if tcp_results.is_empty() {
            CheckStatus::Skipped
        } else {
            util::partial_status(tcp_results.len(), tcp_results.len() - tcp_success)
        },
        if tcp_results.is_empty() {
            "No internet probes were configured".to_string()
        } else {
            tcp_results
                .iter()
                .map(|result| {
                    format!(
                        "{}:{} {}",
                        result.host,
                        result.port,
                        if result.connected {
                            format!(
                                "connected{}",
                                result
                                    .latency_ms
                                    .map(|ms| format!(" in {ms} ms"))
                                    .unwrap_or_default()
                            )
                        } else {
                            format!(
                                "failed ({})",
                                result.error.clone().unwrap_or_else(|| "no detail".into())
                            )
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![tcp_evidence],
    );

    // 5. DNS resolution through the system resolver.
    scope.step("Resolving names through the system resolver");
    let started = Instant::now();
    let dns_timeout = Duration::from_millis(ctx.config.dns_timeout_ms.max(500));
    let mut dns_tasks = Vec::new();
    for host in ctx.config.dns_probe_hosts.clone() {
        dns_tasks.push(tokio::spawn(async move {
            util::call("dns resolution", dns_timeout * 2, move || {
                tx_platform::dns::resolve_system(&host, dns_timeout)
            })
            .await
        }));
    }
    let mut dns_results = Vec::new();
    for task in dns_tasks {
        match task.await {
            Ok(Ok(result)) => dns_results.push(result),
            Ok(Err(err)) => scope.error(format!("DNS probe failed to run: {err}")),
            Err(join) => scope.error(format!("DNS probe task failed: {join}")),
        }
    }
    let dns_evidence = scope.evidence(
        "Windows DNS Client",
        "dns_resolution",
        "System resolver results for configured probe hosts",
        &dns_results,
    );
    let dns_failures = dns_results
        .iter()
        .filter(|result| !result.addresses.is_empty())
        .count();
    let dns_status = if dns_results.is_empty() {
        CheckStatus::Skipped
    } else if dns_failures == 0 {
        CheckStatus::Failed
    } else if dns_failures == dns_results.len() {
        CheckStatus::Passed
    } else {
        CheckStatus::Warning
    };
    util::record(
        &mut scope,
        "dns-resolution",
        "Name resolution",
        dns_status,
        if dns_results.is_empty() {
            "No DNS probe hosts configured".to_string()
        } else {
            dns_results
                .iter()
                .map(|result| {
                    format!(
                        "{}: {}",
                        result.host,
                        if result.addresses.is_empty() {
                            format!(
                                "failed ({})",
                                result.error.clone().unwrap_or_else(|| "no answer".into())
                            )
                        } else {
                            format!(
                                "{} in {} ms",
                                result.addresses.join(","),
                                result.duration_ms
                            )
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![dns_evidence],
    );

    // 6. Proxy and hosts configuration.
    scope.step("Reading proxy and hosts configuration");
    let started = Instant::now();
    let proxy = util::call(
        "proxy configuration",
        Duration::from_secs(3),
        net::proxy_config,
    )
    .await
    .unwrap_or_else(|err| {
        scope.error(format!("proxy configuration could not be read: {err}"));
        net::ProxyConfig {
            enabled: false,
            server: None,
            bypass_list: None,
            auto_config_url: None,
            auto_detect: false,
            source: "unavailable".to_string(),
        }
    });
    let hosts = util::call("hosts file", Duration::from_secs(3), net::hosts_entries)
        .await
        .map_err(|err| {
            scope.error(format!("hosts file could not be read: {err}"));
            err
        })
        .ok()
        .and_then(|result| match result {
            Ok(entries) => Some(entries),
            Err(err) => {
                scope.error(format!("hosts file could not be parsed: {err}"));
                None
            }
        })
        .unwrap_or_default();
    let config_evidence = scope.evidence(
        "WinINet / hosts",
        "name_configuration",
        "Proxy configuration and hosts file overrides",
        &serde_json::json!({ "proxy": proxy, "hosts_entries": hosts.len(), "hosts": hosts }),
    );
    let mut overrides = Vec::new();
    for entry in &hosts {
        for hostname in &entry.hostnames {
            if ctx
                .config
                .dns_probe_hosts
                .iter()
                .chain(ctx.config.internet_probe_hosts.iter().map(|(host, _)| host))
                .any(|probe| probe.eq_ignore_ascii_case(hostname))
            {
                overrides.push(format!(
                    "line {}: {} -> {}",
                    entry.line_number,
                    entry.address,
                    entry.hostnames.join(",")
                ));
            }
        }
    }
    util::record(
        &mut scope,
        "proxy-hosts",
        "Proxy and hosts configuration",
        if overrides.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Warning
        },
        format!(
            "proxy_enabled={} proxy_server={:?} autodetect={} hosts_overrides={}",
            proxy.enabled,
            proxy.server,
            proxy.auto_detect,
            overrides.len()
        ),
        started,
        vec![config_evidence],
    );
    if proxy.enabled || proxy.auto_detect || proxy.auto_config_url.is_some() {
        scope.note(format!(
            "Proxy configuration is active (server={:?}, auto-detect={}, PAC={:?}); probes use direct sockets and may bypass it.",
            proxy.server, proxy.auto_detect, proxy.auto_config_url
        ));
    }

    // 7. Event log evidence.
    let events = if ctx.config.collect_event_logs {
        let lookback = ctx.config.event_lookback_hours;
        let max = ctx.config.max_events_per_query;
        let specs = vec![
            events::spec(
                tx_platform::eventlog::CHANNEL_SYSTEM,
                Some("Microsoft-Windows-Dhcp-Client"),
                lookback,
                max,
            ),
            events::spec(
                tx_platform::eventlog::CHANNEL_SYSTEM,
                Some("Tcpip"),
                lookback,
                max,
            ),
            events::spec(
                "Microsoft-Windows-NetworkProfile/Operational",
                None,
                lookback,
                max,
            ),
        ];
        Some(
            events::collect(
                &mut scope,
                "network error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if let Some(evidence) = adapter_evidence {
        if adapters.is_empty() {
            let id = scope.add_finding(
                FindingDraft::new(
                    "NET-ADAPTER-ENUMERATION-FAILED",
                    "Network adapters could not be enumerated",
                    "GetAdaptersAddresses returned no adapters. Networking diagnostics cannot proceed reliably.",
                    Subsystem::Network,
                    Severity::High,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("GetAdaptersAddresses")
                .evidence(&[evidence])
                .action(RecommendedAction::manual(
                    "Check the network driver stack",
                    "Open Device Manager and verify that a network adapter is present and has no error code.",
                )),
            );
            let _ = id;
        }
    }

    if active.is_empty() && !adapters.is_empty() {
        let id = scope.add_finding(
            FindingDraft::new(
                CODE_NO_ADAPTER,
                "No active network adapter",
                format!(
                    "{} adapters exist but none is connected. Wi-Fi may be off, the cable unplugged, or the adapter disabled.",
                    adapters.len()
                ),
                Subsystem::Network,
                Severity::Critical,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetAdaptersAddresses operational status")
            .evidence(&adapter_evidence.into_iter().collect::<Vec<_>>())
            .action(RecommendedAction::manual(
                "Enable or connect an adapter",
                "Turn on Wi-Fi, reconnect the Ethernet cable, or enable the adapter in Network Connections.",
            )),
        );
        let _ = id;
    }

    let apipa: Vec<&AdapterInfo> = active.iter().copied().filter(|a| is_apipa(a)).collect();
    if !apipa.is_empty() && apipa.len() == active.len() {
        let names = apipa
            .iter()
            .map(|adapter| adapter.name.clone())
            .collect::<Vec<_>>()
            .join(", ");
        scope.add_finding(
            FindingDraft::new(
                CODE_APIPA,
                "APIPA address assigned (DHCP failed)",
                format!(
                    "{names} has only a 169.254.x.x address, which means no DHCP server answered."
                ),
                Subsystem::Network,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("IPv4 address prefix 169.254/16 on an active adapter")
            .cause("The DHCP server is unreachable, the lease expired, or the adapter has a static/duplicate configuration")
            .evidence(&adapter_evidence.into_iter().collect::<Vec<_>>())
            .action(RecommendedAction::manual(
                "Check the router or DHCP server",
                "Power-cycle the router and verify that DHCP is enabled on the network.",
            )),
        );
    }

    let has_ipv4 = active
        .iter()
        .any(|adapter| adapter.has_ipv4() && !is_apipa(adapter));
    let has_gateway = !gateways.is_empty();
    if has_ipv4 && !has_gateway {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_GATEWAY,
                "No default gateway configured",
                "An adapter has a usable IPv4 address but no default gateway, so traffic cannot leave the local subnet.",
                Subsystem::Network,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetAdaptersAddresses gateway list")
            .cause("DHCP did not supply a gateway, or a static IP configuration is missing one")
            .evidence(&adapter_evidence.into_iter().collect::<Vec<_>>())
            .action(RecommendedAction::manual(
                "Renew the network configuration",
                "Run `ipconfig /renew` in an elevated prompt, or set the gateway manually.",
            )),
        );
    }

    if has_gateway && !gateway_results.is_empty() && reached == 0 {
        scope.add_finding(
            FindingDraft::new(
                CODE_GATEWAY_UNREACHABLE,
                "Default gateway does not answer",
                format!(
                    "ICMP echo to {} failed. The local link or the router is not forwarding traffic.",
                    gateways.join(", ")
                ),
                Subsystem::Network,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("ICMP echo request to the configured gateway")
            .cause("Router powered off, wrong subnet mask, bad cable/port, or Wi-Fi association problems")
            .evidence(&[gateway_evidence])
            .action(RecommendedAction::manual(
                "Check the router and local link",
                "Verify router power and status lights, reconnect the cable, or rejoin the Wi-Fi network.",
            )),
        );
    }

    let all_tcp_failed = !tcp_results.is_empty() && tcp_success == 0;
    let some_tcp_failed = !tcp_results.is_empty() && tcp_success < tcp_results.len();
    if all_tcp_failed {
        if !connectivity.internet || has_gateway {
            scope.add_finding(
                FindingDraft::new(
                    CODE_INTERNET_UNREACHABLE,
                    "Internet endpoints are unreachable",
                    format!(
                        "All {} TCP probes failed while the gateway is {}.",
                        tcp_results.len(),
                        if has_gateway { "configured" } else { "missing" }
                    ),
                    Subsystem::Network,
                    Severity::High,
                    Confidence::Confirmed,
                )
                .troubleshooter(ID)
                .detection("TCP connect() to configured internet endpoints")
                .cause("Upstream outage, firewall blocking outbound traffic, or a captive portal")
                .dependencies(&[
                    CODE_NO_ADAPTER,
                    CODE_APIPA,
                    CODE_NO_GATEWAY,
                    CODE_GATEWAY_UNREACHABLE,
                ])
                .evidence(&[tcp_evidence])
                .action(RecommendedAction::manual(
                    "Open a browser to test for a captive portal",
                    "Some public networks require sign-in before allowing outbound traffic.",
                )),
            );
        }
    } else if some_tcp_failed && !all_tcp_failed {
        scope.add_finding(
            FindingDraft::new(
                CODE_INTERNET_PARTIAL,
                "Some internet endpoints are unreachable",
                "At least one configured endpoint answered while another failed; this can indicate a partial upstream or a blocked destination.",
                Subsystem::Network,
                Severity::Medium,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("TCP connect() results differ between endpoints")
            .evidence(&[tcp_evidence]),
        );
    }

    let all_dns_failed = !dns_results.is_empty() && dns_failures == 0;
    let some_dns_failed = !dns_results.is_empty() && dns_failures < dns_results.len();
    if all_dns_failed || some_dns_failed {
        scope.add_finding(
            FindingDraft::new(
                CODE_DNS_FAILED,
                "Name resolution is failing",
                format!(
                    "{}/{} configured probe hosts could not be resolved by the Windows DNS Client.",
                    dns_results.len() - dns_failures,
                    dns_results.len()
                ),
                Subsystem::Network,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("getaddrinfo through the Windows DNS Client")
            .cause("DNS server unreachable, wrong DNS configuration, or the DNS Client cache is stale")
            .dependencies(&[
                CODE_NO_ADAPTER,
                CODE_APIPA,
                CODE_NO_GATEWAY,
                CODE_GATEWAY_UNREACHABLE,
                CODE_INTERNET_UNREACHABLE,
            ])
            .evidence(&[dns_evidence])
            .action(
                RecommendedAction::repair(
                    "dns.flush_cache",
                    "Flush the DNS resolver cache",
                    "Clears cached negative or stale answers and retries resolution.",
                ),
            )
            .action(RecommendedAction::manual(
                "Check the configured DNS servers",
                "Compare the adapter DNS servers with a known-good resolver and correct them if needed.",
            )),
        );
        if !gateways.is_empty() && reached > 0 && all_dns_failed {
            scope.note("The gateway responds but DNS fails; this points at the DNS configuration or the resolver rather than the link.");
        }
    }

    if dns_results.iter().any(|result| result.duration_ms > 1_500) {
        scope.add_finding(
            FindingDraft::new(
                CODE_DNS_SLOW,
                "DNS resolution is slow",
                "At least one probe host took more than 1.5 seconds to resolve.",
                Subsystem::Network,
                Severity::Low,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("Resolution latency measured with getaddrinfo")
            .cause("Slow or overloaded DNS server, or a fallback query over a slow link")
            .evidence(&[dns_evidence]),
        );
    }

    if !overrides.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_HOSTS_OVERRIDE,
                "Hosts file overrides a probe host",
                format!("The hosts file redirects: {}.", overrides.join("; ")),
                Subsystem::Network,
                Severity::Medium,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("Parsing %SystemRoot%\\System32\\drivers\\etc\\hosts")
            .cause("A manual override, ad-blocking tool, or malware redirected the name")
            .evidence(&[config_evidence])
            .action(RecommendedAction::manual(
                "Review the hosts file",
                "Remove entries that are not intentional. The file is at %SystemRoot%\\System32\\drivers\\etc\\hosts.",
            )),
        );
    }

    if let Some(events) = &events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            let detail = events.summary(5);
            scope.note(format!("Recent network-related events: {detail}"));
            scope.add_finding(
                FindingDraft::new(
                    CODE_EVENTS,
                    "Recent network error events",
                    format!(
                        "{} warning/error events were recorded by DHCP, TCP/IP or the network profile service in the last {} hours.",
                        problems.len(),
                        ctx.config.event_lookback_hours
                    ),
                    Subsystem::Network,
                    Severity::Medium,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("Windows Event Log (System and NetworkProfile channels)")
                .evidence(&[events.evidence_id])
                .dependencies(&[CODE_GATEWAY_UNREACHABLE, CODE_APIPA, CODE_DNS_FAILED]),
            );
        }
    }

    Ok(scope.finish(ID, NAME))
}
