//! Privileged helper.
//!
//! Reads one JSON `HelperRequest` from stdin, performs only the allowlisted
//! operation it names, and writes one JSON `HelperResponse` to stdout. It is
//! started by the app through an elevation prompt and exits after one request,
//! so it never lingers as a privileged service.

use std::io::{Read, Write};

use tx_core::RepairError;
use tx_permissions::{HelperOperation, HelperRequest, HelperResponse, PermissionStatus};
use tx_platform::{dns, net, services};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut input = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut input) {
        fail_early(&format!("could not read the request: {err}"));
    }

    let request: HelperRequest = match serde_json::from_str(input.trim()) {
        Ok(request) => request,
        Err(err) => fail_early(&format!("invalid request JSON: {err}")),
    };

    let response = handle(&request);
    let ok = response.ok;
    println!(
        "{}",
        serde_json::to_string(&response).unwrap_or_else(|err| format!(
            "{{\"ok\":false,\"message\":\"could not encode response: {err}\"}}"
        ))
    );
    let _ = std::io::stdout().flush();
    if !ok {
        std::process::exit(2);
    }
}

fn fail_early(message: &str) -> ! {
    // No request id is known yet; emit a response with a nil id.
    let response = HelperResponse::failure(uuid::Uuid::nil(), message);
    println!("{}", serde_json::to_string(&response).unwrap_or_default());
    let _ = std::io::stdout().flush();
    std::process::exit(2);
}

fn status() -> PermissionStatus {
    tx_permissions::status()
}

fn handle(request: &HelperRequest) -> HelperResponse {
    let privilege = status();
    tracing::info!(
        operation = request.operation.label(),
        target = ?request.target,
        elevated = privilege.elevated,
        "helper request"
    );

    if request.operation.requires_admin() && !privilege.elevated {
        return HelperResponse::failure(
            request.id,
            "the helper is not running elevated; refusing the privileged operation",
        );
    }
    if let Err(err) = request.operation.validate_target(request.target.as_deref()) {
        return HelperResponse::failure(request.id, err.to_string());
    }

    match run_operation(request) {
        Ok((message, output)) => HelperResponse::success(request.id, message, output),
        Err(err) => HelperResponse::failure(request.id, err),
    }
}

fn run_operation(request: &HelperRequest) -> Result<(String, Vec<String>), String> {
    match request.operation {
        HelperOperation::QueryService => {
            let name = request.target.clone().unwrap_or_default();
            let info = services::query(&name).map_err(|err| err.to_string())?;
            Ok((
                format!("{} is {} ({})", info.name, info.state, info.start_type),
                vec![serde_json::to_string(&info).unwrap_or_default()],
            ))
        }
        HelperOperation::StartService => {
            let name = request.target.clone().unwrap_or_default();
            services::start(&name).map_err(|err| err.to_string())?;
            let info = services::query(&name).map_err(|err| err.to_string())?;
            Ok((
                format!("{} is now {}", info.name, info.state),
                vec![serde_json::to_string(&info).unwrap_or_default()],
            ))
        }
        HelperOperation::FlushDnsCache => {
            dns::flush_resolver_cache().map_err(|err| err.to_string())?;
            Ok(("DNS resolver cache flushed".to_string(), Vec::new()))
        }
        HelperOperation::RenewDhcp => {
            let index: u32 = request
                .target
                .as_deref()
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| "missing interface index".to_string())?;
            let adapter = net::adapter_by_index(index).map_err(|err| err.to_string())?;
            let output = net::renew_dhcp(index, &adapter.name).map_err(|err| err.to_string())?;
            Ok((format!("Renewed DHCP on {}", adapter.name), output))
        }
        HelperOperation::RestartSpooler => {
            services::restart("Spooler").map_err(|err| err.to_string())?;
            let info = services::query("Spooler").map_err(|err| err.to_string())?;
            Ok((
                format!("Print spooler is {}", info.state),
                vec![serde_json::to_string(&info).unwrap_or_default()],
            ))
        }
    }
}

/// Map a repair error into the message shown by the app.
#[allow(dead_code)]
fn describe(err: RepairError) -> String {
    err.to_string()
}
