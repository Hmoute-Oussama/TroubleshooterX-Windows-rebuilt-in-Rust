//! DNS troubleshooter.
//!
//! Distinguishes three failure layers that are commonly conflated:
//! * the DNS Client service being unavailable,
//! * the configured servers not answering direct queries,
//! * the system resolver failing even though the servers answer (cache or
//!   policy problem).
//!
//! Direct queries are real UDP A queries built by `tx-platform`, sent to each
//! configured server, so "server unreachable" is an observation, not a guess.

use async_trait::async_trait;
use std::time::{Duration, Instant};
use tx_core::{
    CheckStatus, Confidence, DiagnosticContext, DiagnosticError, DiagnosticReport, DiagnosticScope,
    FindingDraft, RecommendedAction, Severity, Subsystem, Troubleshooter,
};
use tx_platform::dns::{self, DnsConfig, DnsProbe, ServerDnsResult};
use tx_platform::services;

use crate::events;
use crate::util;

pub const ID: &str = "dns";
pub const NAME: &str = "DNS Resolution";

const CODE_NO_SERVERS: &str = "DNS-NO-SERVERS";
const CODE_CLIENT_STOPPED: &str = "DNS-CLIENT-SERVICE-STOPPED";
const CODE_SERVERS_UNREACHABLE: &str = "DNS-SERVERS-UNREACHABLE";
const CODE_SERVER_PARTIAL: &str = "DNS-SERVER-PARTIAL-FAILURE";
const CODE_SYSTEM_FAILED: &str = "DNS-SYSTEM-RESOLUTION-FAILED";
const CODE_CACHE_STALE: &str = "DNS-CACHE-STALE";
const CODE_HOSTS_OVERRIDE: &str = "DNS-HOSTS-OVERRIDE";
const CODE_SLOW: &str = "DNS-SLOW-RESOLUTION";
const CODE_PLACEHOLDER: &str = "DNS-IPV6-PLACEHOLDER-SERVERS";
const CODE_EVENTS: &str = "DNS-RECENT-ERROR-EVENTS";

pub struct DnsTroubleshooter;

#[async_trait]
impl Troubleshooter for DnsTroubleshooter {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Inspects DNS configuration, queries each configured server directly, and compares that with the system resolver."
    }
    fn subsystem(&self) -> Subsystem {
        Subsystem::Dns
    }
    async fn available(&self, _ctx: &DiagnosticContext) -> Result<bool, DiagnosticError> {
        Ok(true)
    }
    async fn diagnose(&self, ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
        run(ctx).await
    }
}

fn is_placeholder(server: &str) -> bool {
    // Windows lists fec0:0:0:ffff::1/2/3 when no IPv6 DNS server is configured.
    server.starts_with("fec0:0:0:ffff::")
}

pub async fn run(ctx: &DiagnosticContext) -> Result<DiagnosticReport, DiagnosticError> {
    let mut scope = DiagnosticScope::with_module(ctx, ID);
    let dns_timeout = Duration::from_millis(ctx.config.dns_timeout_ms.max(500));
    let probe_host = ctx
        .config
        .dns_probe_hosts
        .first()
        .cloned()
        .unwrap_or_else(|| "www.microsoft.com".to_string());

    // 1. DNS client service.
    scope.step("Checking the DNS Client service");
    let started = Instant::now();
    let client = util::call("dns client service", Duration::from_secs(5), || {
        services::query("Dnscache")
    })
    .await;
    let client_ok = client
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(|info| info.is_running())
        .unwrap_or(false);
    let client_value = match &client {
        Ok(Ok(info)) => serde_json::json!({
            "state": info.state,
            "start_type": info.start_type,
            "running": info.is_running(),
        }),
        Ok(Err(err)) => serde_json::json!({ "error": err.to_string() }),
        Err(err) => serde_json::json!({ "error": err.to_string() }),
    };
    let client_evidence = scope.evidence(
        "Service Control Manager",
        "dns_client_service",
        "State of the Dnscache service",
        &client_value,
    );
    util::record(
        &mut scope,
        "dns-client-service",
        "DNS Client service",
        if client_ok {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        match &client {
            Ok(Ok(info)) => format!("Dnscache is {} ({})", info.state, info.start_type),
            Ok(Err(err)) => format!("Dnscache could not be queried: {err}"),
            Err(err) => format!("Dnscache query failed: {err}"),
        },
        started,
        vec![client_evidence],
    );

    // 2. DNS configuration.
    scope.step("Reading DNS configuration");
    let started = Instant::now();
    let config = util::platform(
        "reading DNS configuration",
        Duration::from_secs(10),
        dns::dns_config,
    )
    .await
    .map_err(|err| {
        scope.error(format!("DNS configuration could not be read: {err}"));
        err
    });
    let config = config.ok();
    let servers = config
        .as_ref()
        .map(|config: &DnsConfig| config.effective_servers.clone())
        .unwrap_or_default();
    let config_evidence = scope.evidence(
        "GetAdaptersAddresses + registry",
        "dns_configuration",
        "Effective DNS servers and per-adapter settings",
        &config,
    );
    util::record(
        &mut scope,
        "dns-configuration",
        "DNS servers",
        if servers.is_empty() {
            CheckStatus::Failed
        } else {
            CheckStatus::Passed
        },
        if servers.is_empty() {
            "No DNS servers are configured".to_string()
        } else {
            servers
                .iter()
                .map(|server| format!("{server} ({})", dns::describe_server(server)))
                .collect::<Vec<_>>()
                .join(", ")
        },
        started,
        vec![config_evidence],
    );

    let usable_servers: Vec<String> = servers
        .iter()
        .filter(|server| !is_placeholder(server))
        .cloned()
        .collect();
    let placeholder_only = !servers.is_empty() && usable_servers.is_empty();

    // 3. Direct queries to each configured server.
    scope.step("Querying configured DNS servers directly");
    let started = Instant::now();
    let query_servers_list = {
        let mut list = usable_servers.clone();
        list.truncate(4);
        list
    };
    let query_servers_for_call = query_servers_list.clone();
    let direct_results: Vec<ServerDnsResult> = if query_servers_list.is_empty() {
        Vec::new()
    } else {
        let host = probe_host.clone();
        util::call("direct DNS queries", dns_timeout * 3, move || {
            dns::query_servers(&query_servers_for_call, &host, dns_timeout)
        })
        .await
        .unwrap_or_else(|err| {
            scope.error(format!("direct DNS queries failed to run: {err}"));
            Vec::new()
        })
    };
    let direct_evidence = scope.evidence(
        "DNS Client API (direct UDP A query)",
        "dns_server_queries",
        format!("Direct A queries for {probe_host} against each configured server"),
        &direct_results,
    );
    let answered = direct_results
        .iter()
        .filter(|result| result.error.is_none() && result.answer_count > 0)
        .count();
    util::record(
        &mut scope,
        "dns-server-queries",
        "Direct server queries",
        if direct_results.is_empty() {
            CheckStatus::Skipped
        } else if answered == direct_results.len() {
            CheckStatus::Passed
        } else if answered == 0 {
            CheckStatus::Failed
        } else {
            CheckStatus::Warning
        },
        if direct_results.is_empty() {
            "No usable DNS servers to query directly".to_string()
        } else {
            direct_results
                .iter()
                .map(|result| {
                    format!(
                        "{}: {} ({} in {} ms)",
                        result.server,
                        if result.error.is_some() {
                            format!("error {}", result.error.clone().unwrap_or_default())
                        } else {
                            format!("{} answers, {}", result.answer_count, result.rcode_label)
                        },
                        result.query_type,
                        result.duration_ms
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        },
        started,
        vec![direct_evidence],
    );

    // 4. System resolver.
    scope.step("Resolving with the system resolver");
    let started = Instant::now();
    let mut probes: Vec<DnsProbe> = Vec::new();
    for host in ctx.config.dns_probe_hosts.clone() {
        let host_for_call = host.clone();
        match util::call("system DNS resolution", dns_timeout * 2, move || {
            dns::resolve_system(&host_for_call, dns_timeout)
        })
        .await
        {
            Ok(probe) => probes.push(probe),
            Err(err) => scope.error(format!("system resolution of {host} failed to run: {err}")),
        }
    }
    let probe_evidence = scope.evidence(
        "Windows DNS Client resolver",
        "dns_system_resolution",
        "Resolution results through getaddrinfo",
        &probes,
    );
    let resolved = probes
        .iter()
        .filter(|probe| !probe.addresses.is_empty())
        .count();
    util::record(
        &mut scope,
        "system-resolution",
        "System resolution",
        if probes.is_empty() {
            CheckStatus::Skipped
        } else if resolved == probes.len() {
            CheckStatus::Passed
        } else if resolved == 0 {
            CheckStatus::Failed
        } else {
            CheckStatus::Warning
        },
        probes
            .iter()
            .map(|probe| {
                format!(
                    "{}: {}",
                    probe.host,
                    if probe.addresses.is_empty() {
                        format!(
                            "failed ({})",
                            probe.error.clone().unwrap_or_else(|| "no answer".into())
                        )
                    } else {
                        format!("{} in {} ms", probe.addresses.join(","), probe.duration_ms)
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
        started,
        vec![probe_evidence],
    );

    // 5. Hosts overrides.
    let hosts = util::call(
        "hosts file",
        Duration::from_secs(3),
        tx_platform::net::hosts_entries,
    )
    .await
    .ok()
    .and_then(|result| result.ok())
    .unwrap_or_default();
    let mut overrides = Vec::new();
    for entry in &hosts {
        for hostname in &entry.hostnames {
            if ctx
                .config
                .dns_probe_hosts
                .iter()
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

    // 6. Event log evidence.
    let events = if ctx.config.collect_event_logs {
        let specs = vec![
            events::spec(
                "Microsoft-Windows-DNS-Client/Operational",
                None,
                ctx.config.event_lookback_hours,
                ctx.config.max_events_per_query,
            ),
            events::spec(
                tx_platform::eventlog::CHANNEL_SYSTEM,
                Some("Microsoft-Windows-DNS-Client"),
                ctx.config.event_lookback_hours,
                ctx.config.max_events_per_query,
            ),
        ];
        Some(
            events::collect(
                &mut scope,
                "dns error events",
                specs,
                Duration::from_secs(15),
            )
            .await?,
        )
    } else {
        None
    };

    // Findings.
    if config.is_some() && servers.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_NO_SERVERS,
                "No DNS servers configured",
                "No adapter or global setting supplies a DNS server, so names cannot be resolved.",
                Subsystem::Dns,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("GetAdaptersAddresses DNS server list and TCP/IP registry settings")
            .evidence(&[config_evidence])
            .action(RecommendedAction::manual(
                "Set a DNS server",
                "Configure a DNS server on the active adapter (for example the router address or 1.1.1.1).",
            )),
        );
    } else if placeholder_only {
        scope.add_finding(
            FindingDraft::new(
                CODE_PLACEHOLDER,
                "Only IPv6 placeholder DNS servers are configured",
                "The DNS list contains only fec0:0:0:ffff:: entries, which Windows uses when no real DNS server is configured.",
                Subsystem::Dns,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Configured DNS server list")
            .evidence(&[config_evidence])
            .action(RecommendedAction::manual(
                "Configure an IPv4 DNS server",
                "Set the DNS server on the active adapter to a reachable resolver.",
            )),
        );
    }

    if !client_ok {
        scope.add_finding(
            FindingDraft::new(
                CODE_CLIENT_STOPPED,
                "DNS Client service is not running",
                "Dnscache is stopped or could not be queried; name resolution will fail or fall back to other mechanisms.",
                Subsystem::Dns,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Service Control Manager query for Dnscache")
            .evidence(&[client_evidence])
            .admin(true)
            .action(
                RecommendedAction::repair(
                    "service.start",
                    "Start the DNS Client service",
                    "Starts Dnscache and reports the resulting state.",
                )
                .admin()
                .target("Dnscache"),
            ),
        );
    }

    if !direct_results.is_empty() && answered == 0 {
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVERS_UNREACHABLE,
                "Configured DNS servers do not answer",
                format!(
                    "Direct A queries to {} failed for every configured server.",
                    query_servers_list.join(", ")
                ),
                Subsystem::Dns,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Direct UDP DNS A query to each configured server")
            .cause(
                "The DNS server address is wrong, the server is down, or a firewall blocks UDP/53",
            )
            .evidence(&[direct_evidence])
            .action(RecommendedAction::manual(
                "Correct or replace the DNS servers",
                "Use a reachable resolver; verify that UDP and TCP port 53 are allowed.",
            )),
        );
    } else if !direct_results.is_empty() && answered < direct_results.len() {
        scope.add_finding(
            FindingDraft::new(
                CODE_SERVER_PARTIAL,
                "Some DNS servers do not answer",
                format!(
                    "{} of {} configured DNS servers answered direct queries.",
                    answered,
                    direct_results.len()
                ),
                Subsystem::Dns,
                Severity::Medium,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("Direct UDP DNS A query to each configured server")
            .evidence(&[direct_evidence]),
        );
    }

    if !probes.is_empty() && resolved == 0 {
        scope.add_finding(
            FindingDraft::new(
                CODE_SYSTEM_FAILED,
                "System name resolution is failing",
                "The Windows DNS Client could not resolve any probe host.",
                Subsystem::Dns,
                Severity::High,
                Confidence::Confirmed,
            )
            .troubleshooter(ID)
            .detection("getaddrinfo through the Windows DNS Client")
            .evidence(&[probe_evidence])
            .dependencies(&[
                CODE_NO_SERVERS,
                CODE_CLIENT_STOPPED,
                CODE_SERVERS_UNREACHABLE,
            ])
            .action(RecommendedAction::repair(
                "dns.flush_cache",
                "Flush the DNS resolver cache",
                "Removes cached negative answers, then resolution can be retried.",
            )),
        );

        if answered > 0 {
            scope.add_finding(
                FindingDraft::new(
                    CODE_CACHE_STALE,
                    "DNS servers answer but the system resolver does not",
                    "Direct server queries succeeded while getaddrinfo failed, which points at a stale cache, NRPT policy, or a resolver service problem.",
                    Subsystem::Dns,
                    Severity::Medium,
                    Confidence::Probable,
                )
                .troubleshooter(ID)
                .detection("Comparison of direct server queries with system resolution")
                .evidence(&[direct_evidence, probe_evidence])
                .action(
                    RecommendedAction::repair(
                        "dns.flush_cache",
                        "Flush the DNS resolver cache",
                        "Clears negative/stale cached entries.",
                    ),
                ),
            );
        }
    }

    if !overrides.is_empty() {
        scope.add_finding(
            FindingDraft::new(
                CODE_HOSTS_OVERRIDE,
                "Hosts file overrides a DNS probe host",
                format!("The hosts file redirects: {}.", overrides.join("; ")),
                Subsystem::Dns,
                Severity::Medium,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("Parsing the hosts file")
            .evidence(&[config_evidence])
            .action(RecommendedAction::manual(
                "Review the hosts file",
                "Remove unintentional entries from %SystemRoot%\\System32\\drivers\\etc\\hosts.",
            )),
        );
    }

    if probes
        .iter()
        .any(|probe| probe.duration_ms > 1_500 && !probe.addresses.is_empty())
    {
        scope.add_finding(
            FindingDraft::new(
                CODE_SLOW,
                "DNS resolution is slow",
                "At least one system resolution took longer than 1.5 seconds.",
                Subsystem::Dns,
                Severity::Low,
                Confidence::Probable,
            )
            .troubleshooter(ID)
            .detection("Resolution latency measured with getaddrinfo")
            .evidence(&[probe_evidence]),
        );
    }

    if let Some(events) = &events {
        let problems = events.problem_events();
        if !problems.is_empty() {
            scope.note(format!("Recent DNS events: {}", events.summary(5)));
            // A single historical warning is not a fault. Only corroborate a
            // finding when the events are repeated or resolution actually failed.
            let resolution_failed = !probes.is_empty() && resolved < probes.len();
            if problems.len() >= 3 || resolution_failed {
                scope.add_finding(
                    FindingDraft::new(
                        CODE_EVENTS,
                        "Recent DNS Client error events",
                        format!(
                            "{} warning/error events were recorded by the DNS Client in the last {} hours.",
                            problems.len(),
                            ctx.config.event_lookback_hours
                        ),
                        Subsystem::Dns,
                        Severity::Medium,
                        Confidence::Probable,
                    )
                    .troubleshooter(ID)
                    .detection("Windows Event Log (DNS Client channels)")
                    .evidence(&[events.evidence_id])
                    .dependencies(&[CODE_SYSTEM_FAILED, CODE_SERVERS_UNREACHABLE]),
                );
            }
        }
    }

    Ok(scope.finish(ID, NAME))
}
