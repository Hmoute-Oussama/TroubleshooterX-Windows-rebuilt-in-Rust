//! Built-in repair actions.
//!
//! Each action is narrowly scoped, validates its preconditions, captures the
//! state it is about to change, executes exactly one documented operation and
//! then verifies the result. Nothing here runs an arbitrary command.

use async_trait::async_trait;
use std::time::Duration;
use tx_core::{
    RepairAction, RepairContext, RepairError, RepairExecution, RepairRisk, SystemSnapshot,
    ValidationResult, VerificationResult,
};
use tx_platform::dns;
use tx_platform::net;
use tx_platform::services;
use uuid::Uuid;

/// Run a blocking platform closure on the blocking pool.
async fn blocking<T, F>(label: &'static str, f: F) -> Result<T, RepairError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|join| RepairError::Execution(format!("{label}: worker task failed: {join}")))
}

fn snapshot(kind: &str, description: impl Into<String>, data: serde_json::Value) -> SystemSnapshot {
    SystemSnapshot {
        id: Uuid::new_v4(),
        kind: kind.to_string(),
        created_at: chrono::Utc::now(),
        description: description.into(),
        data,
    }
}

// ---------------------------------------------------------------------------
// dns.flush_cache
// ---------------------------------------------------------------------------

/// Flush the DNS resolver cache. Addresses stale or poisoned cached records
/// after a DNS server change.
pub struct DnsFlushCache;

#[async_trait]
impl RepairAction for DnsFlushCache {
    fn id(&self) -> &'static str {
        "dns.flush_cache"
    }
    fn title(&self) -> &'static str {
        "Flush the DNS resolver cache"
    }
    fn description(&self) -> &'static str {
        "Removes cached DNS records so the next lookup goes to the configured servers."
    }
    fn impact(&self) -> &'static str {
        "No downtime. Lookups immediately after the flush are slightly slower."
    }
    fn risk(&self) -> RepairRisk {
        RepairRisk::Low
    }
    fn requires_admin(&self) -> bool {
        true
    }
    fn supports_rollback(&self) -> bool {
        false
    }

    async fn validate(&self, ctx: &RepairContext) -> Result<ValidationResult, RepairError> {
        ctx.check_cancelled()?;
        if !dns::cache_api_available() {
            return Ok(ValidationResult::invalid(
                "DnsFlushResolverCache is not available in dnsapi.dll on this system",
            ));
        }
        Ok(ValidationResult::valid(
            "The DNS cache API is available and can be flushed",
        ))
    }

    async fn capture_state(
        &self,
        _ctx: &RepairContext,
    ) -> Result<Option<SystemSnapshot>, RepairError> {
        Ok(Some(snapshot(
            "dns_cache",
            "DNS resolver cache state before the flush",
            serde_json::json!({ "flushed_at": chrono::Utc::now() }),
        )))
    }

    async fn execute(&self, ctx: &RepairContext) -> Result<RepairExecution, RepairError> {
        ctx.check_cancelled()?;
        blocking("dns flush", dns::flush_resolver_cache)
            .await?
            .map_err(RepairError::platform)?;
        Ok(RepairExecution {
            summary: "The DNS resolver cache was flushed".to_string(),
            operations: vec!["DnsFlushResolverCache".to_string()],
            output: None,
            changed: true,
            requires_reboot: false,
            snapshot: None,
        })
    }

    async fn verify(&self, ctx: &RepairContext) -> Result<VerificationResult, RepairError> {
        ctx.check_cancelled()?;
        let host = "www.msftconnecttest.com".to_string();
        let probe = blocking("dns verification", move || {
            dns::resolve_system(&host, Duration::from_secs(4))
        })
        .await?;
        let ok = !probe.addresses.is_empty();
        Ok(VerificationResult {
            resolved: ok,
            summary: if ok {
                format!(
                    "After the flush, {} resolved to {} in {} ms",
                    probe.host,
                    probe.addresses.join(", "),
                    probe.duration_ms
                )
            } else {
                format!(
                    "The cache was flushed but {} still does not resolve ({})",
                    probe.host,
                    probe.error.unwrap_or_else(|| "no answer".to_string())
                )
            },
            evidence: vec![format!(
                "system resolution: {} -> {:?} in {} ms",
                probe.host, probe.addresses, probe.duration_ms
            )],
        })
    }
}

// ---------------------------------------------------------------------------
// service.start
// ---------------------------------------------------------------------------

/// Start a single Windows service and verify it stays running.
pub struct ServiceStart;

#[async_trait]
impl RepairAction for ServiceStart {
    fn id(&self) -> &'static str {
        "service.start"
    }
    fn title(&self) -> &'static str {
        "Start a Windows service"
    }
    fn description(&self) -> &'static str {
        "Requests a start of the named service and checks that it reaches the running state."
    }
    fn impact(&self) -> &'static str {
        "The service and its dependents begin running; behaviour depends on the service."
    }
    fn risk(&self) -> RepairRisk {
        RepairRisk::Low
    }
    fn requires_admin(&self) -> bool {
        true
    }
    fn supports_rollback(&self) -> bool {
        false
    }

    async fn validate(&self, ctx: &RepairContext) -> Result<ValidationResult, RepairError> {
        ctx.check_cancelled()?;
        let name = ctx
            .target
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                RepairError::ValidationFailed(
                    "no service name was supplied as the target".to_string(),
                )
            })?;
        let query_name = name.clone();
        let info = blocking("service query", move || services::query(&query_name))
            .await?
            .map_err(|err| RepairError::ValidationFailed(format!("service '{name}': {err}")))?;
        if info.is_running() {
            return Ok(ValidationResult::invalid(format!(
                "service '{name}' is already running"
            )));
        }
        if info.is_disabled() {
            return Ok(ValidationResult::invalid(format!(
                "service '{name}' is disabled and must be re-enabled before it can start"
            )));
        }
        let mut result = ValidationResult::valid(format!(
            "service '{name}' exists ({}, {}) and is not running",
            info.state, info.start_type
        ));
        result
            .details
            .push(format!("binary path: {:?}", info.binary_path));
        if info.state_code == windows_service_stopped() {
            result
                .details
                .push("the service is stopped and can be started".to_string());
        } else {
            result.warnings.push(format!(
                "the service is in state '{}', not cleanly stopped; a start may fail",
                info.state
            ));
        }
        Ok(result)
    }

    async fn capture_state(
        &self,
        ctx: &RepairContext,
    ) -> Result<Option<SystemSnapshot>, RepairError> {
        let name = ctx.target.clone().unwrap_or_default();
        let query_name = name.clone();
        let info = blocking("service state", move || services::query(&query_name)).await?;
        match info {
            Ok(info) => Ok(Some(snapshot(
                "service_state",
                format!("State of service '{name}' before the start"),
                serde_json::to_value(&info).unwrap_or(serde_json::Value::Null),
            ))),
            Err(err) => Err(RepairError::platform(err)),
        }
    }

    async fn execute(&self, ctx: &RepairContext) -> Result<RepairExecution, RepairError> {
        ctx.check_cancelled()?;
        let name = ctx
            .target
            .clone()
            .ok_or_else(|| RepairError::Execution("no service name was supplied".into()))?;
        let start_name = name.clone();
        blocking("service start", move || services::start(&start_name))
            .await?
            .map_err(RepairError::platform)?;
        Ok(RepairExecution {
            summary: format!("A start was requested for service '{name}'"),
            operations: vec![format!("StartService({name})")],
            output: None,
            changed: true,
            requires_reboot: false,
            snapshot: None,
        })
    }

    async fn verify(&self, ctx: &RepairContext) -> Result<VerificationResult, RepairError> {
        ctx.check_cancelled()?;
        let name = ctx.target.clone().unwrap_or_default();
        let query_name = name.clone();
        let info = blocking("service verification", move || services::query(&query_name))
            .await?
            .map_err(RepairError::platform)?;
        Ok(VerificationResult {
            resolved: info.is_running(),
            summary: if info.is_running() {
                format!("service '{name}' is running")
            } else {
                format!("service '{name}' is {}", info.state)
            },
            evidence: vec![format!(
                "state={} start_type={} win32_exit={} service_exit={}",
                info.state, info.start_type, info.win32_exit_code, info.service_exit_code
            )],
        })
    }
}

/// Numeric SERVICE_STOPPED value, without leaking platform types into this crate.
fn windows_service_stopped() -> u32 {
    1
}

// ---------------------------------------------------------------------------
// net.renew_dhcp
// ---------------------------------------------------------------------------

/// Renew the DHCP lease of one adapter. Disruptive: the adapter briefly loses
/// its address.
pub struct NetRenewDhcp;

#[async_trait]
impl RepairAction for NetRenewDhcp {
    fn id(&self) -> &'static str {
        "net.renew_dhcp"
    }
    fn title(&self) -> &'static str {
        "Renew the DHCP address"
    }
    fn description(&self) -> &'static str {
        "Releases and renews the DHCP lease of the selected adapter."
    }
    fn impact(&self) -> &'static str {
        "The adapter loses its IPv4 address for a few seconds; active connections may drop."
    }
    fn risk(&self) -> RepairRisk {
        RepairRisk::Medium
    }
    fn requires_admin(&self) -> bool {
        true
    }
    fn disruptive(&self) -> bool {
        true
    }
    fn supports_rollback(&self) -> bool {
        false
    }

    async fn validate(&self, ctx: &RepairContext) -> Result<ValidationResult, RepairError> {
        ctx.check_cancelled()?;
        let target = ctx.target.clone().ok_or_else(|| {
            RepairError::ValidationFailed(
                "no adapter interface index was supplied as the target".into(),
            )
        })?;
        let index: u32 = target.trim().parse().map_err(|_| {
            RepairError::ValidationFailed(format!(
                "target '{target}' is not a numeric interface index"
            ))
        })?;
        let adapter = blocking("adapter lookup", move || net::adapter_by_index(index))
            .await?
            .map_err(|err| RepairError::ValidationFailed(format!("adapter {index}: {err}")))?;
        let mut result = ValidationResult::valid(format!(
            "adapter '{}' (index {}) is present",
            adapter.name, adapter.if_index
        ));
        result
            .details
            .push(format!("description: {}", adapter.description));
        if !adapter.is_up() {
            result
                .warnings
                .push("the adapter is not up; renewal may fail".to_string());
        }
        Ok(result)
    }

    async fn capture_state(
        &self,
        ctx: &RepairContext,
    ) -> Result<Option<SystemSnapshot>, RepairError> {
        let index: u32 = ctx
            .target
            .as_deref()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let adapter = blocking("adapter state", move || net::adapter_by_index(index)).await?;
        match adapter {
            Ok(adapter) => Ok(Some(snapshot(
                "adapter_state",
                format!("Addresses of adapter '{}' before renewal", adapter.name),
                serde_json::to_value(&adapter).unwrap_or(serde_json::Value::Null),
            ))),
            Err(err) => Err(RepairError::platform(err)),
        }
    }

    async fn execute(&self, ctx: &RepairContext) -> Result<RepairExecution, RepairError> {
        ctx.check_cancelled()?;
        let index: u32 = ctx
            .target
            .as_deref()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| {
                RepairError::Execution("no adapter interface index was supplied".into())
            })?;
        let adapter = blocking("adapter lookup", move || net::adapter_by_index(index))
            .await?
            .map_err(RepairError::platform)?;
        let name = adapter.name.clone();
        let output = blocking("dhcp renew", move || net::renew_dhcp(index, &name))
            .await?
            .map_err(RepairError::platform)?;
        Ok(RepairExecution {
            summary: format!(
                "DHCP lease renewal completed for adapter '{}'",
                adapter.name
            ),
            operations: output.clone(),
            output: Some(output.join("\n")),
            changed: true,
            requires_reboot: false,
            snapshot: None,
        })
    }

    async fn verify(&self, ctx: &RepairContext) -> Result<VerificationResult, RepairError> {
        ctx.check_cancelled()?;
        let index: u32 = ctx
            .target
            .as_deref()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let adapter = blocking("adapter verification", move || net::adapter_by_index(index))
            .await?
            .map_err(RepairError::platform)?;
        let has_address = adapter.has_ipv4();
        Ok(VerificationResult {
            resolved: has_address,
            summary: if has_address {
                format!(
                    "adapter '{}' has address {}",
                    adapter.name,
                    adapter.primary_ipv4().cloned().unwrap_or_default()
                )
            } else {
                format!(
                    "adapter '{}' has no IPv4 address after renewal",
                    adapter.name
                )
            },
            evidence: vec![format!(
                "ipv4={:?} gateways={:?} dhcp_server={:?}",
                adapter.ipv4, adapter.gateways, adapter.dhcp_v4_server
            )],
        })
    }
}

// ---------------------------------------------------------------------------
// print.restart_spooler
// ---------------------------------------------------------------------------

/// Restart the print spooler. Clears a wedged queue or a spooler that stopped
/// responding without touching the queued documents.
pub struct PrintSpoolerRestart;

#[async_trait]
impl RepairAction for PrintSpoolerRestart {
    fn id(&self) -> &'static str {
        "print.restart_spooler"
    }
    fn title(&self) -> &'static str {
        "Restart the print spooler"
    }
    fn description(&self) -> &'static str {
        "Stops and starts the Spooler service so a stuck queue can be processed again."
    }
    fn impact(&self) -> &'static str {
        "Printing pauses for a few seconds; queued documents are kept."
    }
    fn risk(&self) -> RepairRisk {
        RepairRisk::Medium
    }
    fn requires_admin(&self) -> bool {
        true
    }
    fn disruptive(&self) -> bool {
        true
    }
    fn supports_rollback(&self) -> bool {
        false
    }

    async fn validate(&self, ctx: &RepairContext) -> Result<ValidationResult, RepairError> {
        ctx.check_cancelled()?;
        let info = blocking("spooler query", || services::query("Spooler"))
            .await?
            .map_err(|err| RepairError::ValidationFailed(format!("print spooler: {err}")))?;
        let mut result = ValidationResult::valid(format!(
            "Spooler exists ({}, {})",
            info.state, info.start_type
        ));
        if info.is_disabled() {
            return Ok(ValidationResult::invalid(
                "the print spooler is disabled and must be re-enabled first",
            ));
        }
        result
            .details
            .push(format!("binary path: {:?}", info.binary_path));
        if !info.is_running() {
            result
                .warnings
                .push("the spooler is not running; a restart will attempt a start".to_string());
        }
        Ok(result)
    }

    async fn capture_state(
        &self,
        _ctx: &RepairContext,
    ) -> Result<Option<SystemSnapshot>, RepairError> {
        let info = blocking("spooler state", || services::query("Spooler")).await?;
        match info {
            Ok(info) => Ok(Some(snapshot(
                "service_state",
                "Print spooler state before the restart",
                serde_json::to_value(&info).unwrap_or(serde_json::Value::Null),
            ))),
            Err(err) => Err(RepairError::platform(err)),
        }
    }

    async fn execute(&self, ctx: &RepairContext) -> Result<RepairExecution, RepairError> {
        ctx.check_cancelled()?;
        blocking("spooler restart", || services::restart("Spooler"))
            .await?
            .map_err(RepairError::platform)?;
        Ok(RepairExecution {
            summary: "The print spooler was restarted".to_string(),
            operations: vec!["ControlService(STOP) + StartService(Spooler)".to_string()],
            output: None,
            changed: true,
            requires_reboot: false,
            snapshot: None,
        })
    }

    async fn verify(&self, ctx: &RepairContext) -> Result<VerificationResult, RepairError> {
        ctx.check_cancelled()?;
        let info = blocking("spooler verification", || services::query("Spooler"))
            .await?
            .map_err(RepairError::platform)?;
        Ok(VerificationResult {
            resolved: info.is_running(),
            summary: if info.is_running() {
                "the print spooler is running after the restart".to_string()
            } else {
                format!("the print spooler is {} after the restart", info.state)
            },
            evidence: vec![format!(
                "state={} start_type={} win32_exit={}",
                info.state, info.start_type, info.win32_exit_code
            )],
        })
    }
}

// ---------------------------------------------------------------------------
// wu.restart_services
// ---------------------------------------------------------------------------

const UPDATE_SERVICES: [&str; 3] = ["wuauserv", "UsoSvc", "BITS"];

/// Start the services Windows Update depends on and verify each one.
pub struct WindowsUpdateServicesRestart;

#[async_trait]
impl RepairAction for WindowsUpdateServicesRestart {
    fn id(&self) -> &'static str {
        "wu.restart_services"
    }
    fn title(&self) -> &'static str {
        "Restart Windows Update services"
    }
    fn description(&self) -> &'static str {
        "Starts wuauserv, UsoSvc and BITS if they are not running, then checks each state."
    }
    fn impact(&self) -> &'static str {
        "A running update download may be interrupted; Windows resumes it later."
    }
    fn risk(&self) -> RepairRisk {
        RepairRisk::Low
    }
    fn requires_admin(&self) -> bool {
        true
    }
    fn supports_rollback(&self) -> bool {
        false
    }

    async fn validate(&self, ctx: &RepairContext) -> Result<ValidationResult, RepairError> {
        ctx.check_cancelled()?;
        let infos = blocking("update services", || {
            UPDATE_SERVICES
                .iter()
                .map(|name| ((*name).to_string(), services::query(name)))
                .collect::<Vec<_>>()
        })
        .await?;
        let mut result = ValidationResult::valid("Windows Update services were located");
        for (name, info) in infos {
            match info {
                Ok(info) if info.is_disabled() => {
                    return Ok(ValidationResult::invalid(format!(
                        "service '{name}' is disabled; re-enable it before restarting"
                    )));
                }
                Ok(info) => result
                    .details
                    .push(format!("{name}: {} ({})", info.state, info.start_type)),
                Err(err) => result.warnings.push(format!("{name}: {err}")),
            }
        }
        Ok(result)
    }

    async fn capture_state(
        &self,
        _ctx: &RepairContext,
    ) -> Result<Option<SystemSnapshot>, RepairError> {
        let state = blocking("update service state", || {
            UPDATE_SERVICES
                .iter()
                .map(|name| {
                    let value = match services::query(name) {
                        Ok(info) => serde_json::json!({
                            "state": info.state,
                            "start_type": info.start_type,
                            "running": info.is_running(),
                        }),
                        Err(err) => serde_json::json!({ "error": err.to_string() }),
                    };
                    ((*name).to_string(), value)
                })
                .collect::<serde_json::Map<String, serde_json::Value>>()
        })
        .await?;
        Ok(Some(snapshot(
            "service_state",
            "Windows Update services before the restart",
            serde_json::Value::Object(state),
        )))
    }

    async fn execute(&self, ctx: &RepairContext) -> Result<RepairExecution, RepairError> {
        ctx.check_cancelled()?;
        let outcome = blocking("update service restart", || {
            let mut operations = Vec::new();
            let mut errors = Vec::new();
            for name in UPDATE_SERVICES {
                match services::query(name) {
                    Ok(info) if info.is_running() => {
                        operations.push(format!("{name} already running"));
                    }
                    Ok(_) => match services::start(name) {
                        Ok(()) => operations.push(format!("StartService({name})")),
                        Err(err) => errors.push(format!("{name}: {err}")),
                    },
                    Err(err) => errors.push(format!("{name}: {err}")),
                }
            }
            (operations, errors)
        })
        .await?;

        if !outcome.1.is_empty() {
            return Err(RepairError::Execution(format!(
                "some update services could not be started: {}",
                outcome.1.join("; ")
            )));
        }
        Ok(RepairExecution {
            summary: "Windows Update services were started".to_string(),
            operations: outcome.0,
            output: None,
            changed: true,
            requires_reboot: false,
            snapshot: None,
        })
    }

    async fn verify(&self, ctx: &RepairContext) -> Result<VerificationResult, RepairError> {
        ctx.check_cancelled()?;
        let infos = blocking("update service verification", || {
            UPDATE_SERVICES
                .iter()
                .map(|name| ((*name).to_string(), services::query(name)))
                .collect::<Vec<_>>()
        })
        .await?;
        let mut evidence = Vec::new();
        let mut running = 0usize;
        for (name, info) in &infos {
            match info {
                Ok(info) => {
                    if info.is_running() {
                        running += 1;
                    }
                    evidence.push(format!("{name}: {}", info.state));
                }
                Err(err) => evidence.push(format!("{name}: error {err}")),
            }
        }
        Ok(VerificationResult {
            resolved: running == UPDATE_SERVICES.len(),
            summary: format!(
                "{running} of {} Windows Update services are running",
                UPDATE_SERVICES.len()
            ),
            evidence,
        })
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// All repair actions known to this build.
#[derive(Default)]
pub struct RepairRegistry {
    actions: Vec<std::sync::Arc<dyn RepairAction>>,
}

impl RepairRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<A: RepairAction + 'static>(&mut self, action: A) {
        self.actions.push(std::sync::Arc::new(action));
    }

    pub fn get(&self, id: &str) -> Option<std::sync::Arc<dyn RepairAction>> {
        self.actions
            .iter()
            .find(|action| action.id() == id)
            .cloned()
    }

    pub fn list(&self) -> Vec<std::sync::Arc<dyn RepairAction>> {
        self.actions.clone()
    }

    pub fn ids(&self) -> Vec<&'static str> {
        self.actions.iter().map(|action| action.id()).collect()
    }
}

/// Registry with the built-in actions.
pub fn builtin_registry() -> RepairRegistry {
    let mut registry = RepairRegistry::new();
    registry.register(DnsFlushCache);
    registry.register(ServiceStart);
    registry.register(NetRenewDhcp);
    registry.register(PrintSpoolerRestart);
    registry.register(WindowsUpdateServicesRestart);
    registry
}
