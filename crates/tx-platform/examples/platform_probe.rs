//! Developer probe for the platform layer. Not part of the shipped
//! application: it prints what the real Windows APIs return on this machine so
//! API assumptions can be checked by hand.
//!
//! Run with: `cargo run -p tx-platform --example platform_probe`

use std::time::Duration;

fn main() {
    println!("== system ==");
    let os = tx_platform::system::os_info();
    println!("{os:?}");

    println!("\n== services ==");
    for name in ["Dnscache", "Spooler", "bthserv", "WlanSvc", "Audiosrv"] {
        match tx_platform::services::query(name) {
            Ok(info) => println!(
                "{name}: state={} start={} pid={}",
                info.state, info.start_type, info.process_id
            ),
            Err(err) => println!("{name}: {err}"),
        }
    }

    println!("\n== network ==");
    match tx_platform::net::adapters() {
        Ok(adapters) => {
            println!("{} adapters", adapters.len());
            for adapter in adapters.iter().take(5) {
                println!(
                    "  {} | {} | {} | ipv4={:?} gw={:?} dns={:?}",
                    adapter.name,
                    adapter.if_type,
                    adapter.oper_status,
                    adapter.ipv4,
                    adapter.gateways,
                    adapter.dns_servers
                );
            }
        }
        Err(err) => println!("adapters failed: {err}"),
    }
    let connectivity = tx_platform::net::nlm_connectivity();
    println!("nlm: {connectivity:?}");
    println!(
        "ping 127.0.0.1: {:?}",
        tx_platform::net::ping(std::net::Ipv4Addr::LOCALHOST, 1000)
    );
    match tx_platform::dns::dns_config() {
        Ok(config) => println!("dns config: {config:?}"),
        Err(err) => println!("dns config failed: {err}"),
    }
    println!(
        "resolve localhost: {:?}",
        tx_platform::dns::resolve_system("localhost", Duration::from_secs(2))
    );

    println!("\n== event log ==");
    let spec = tx_platform::eventlog::EventQuerySpec::new(
        tx_platform::eventlog::CHANNEL_SYSTEM,
        Vec::new(),
        24,
    )
    .level_max(2)
    .max(2);
    let result = tx_platform::eventlog::query_channel(&spec);
    println!(
        "system errors: {} records, error={:?}",
        result.events.len(),
        result.error
    );

    println!("\n== devices ==");
    match tx_platform::devices::enumerate_present() {
        Ok(devices) => {
            let problems = devices.iter().filter(|d| d.has_problem).count();
            println!("{} devices, {} with problems", devices.len(), problems);
            for device in devices.iter().filter(|d| d.has_problem).take(5) {
                println!(
                    "  {} | {} | {}",
                    device.description, device.problem_label, device.instance_id
                );
            }
        }
        Err(err) => println!("devices failed: {err}"),
    }

    println!("\n== wlan ==");
    match tx_platform::wlan::interfaces() {
        Ok(interfaces) => println!("{interfaces:?}"),
        Err(err) => println!("wlan failed: {err}"),
    }

    println!("\n== audio ==");
    let audio = tx_platform::audio::snapshot();
    println!("{audio:?}");

    println!("\n== bluetooth ==");
    println!(
        "service running: {}",
        tx_platform::bluetooth::support_service_running()
    );
    match tx_platform::bluetooth::radios() {
        Ok(radios) => println!("radios: {radios:?}"),
        Err(err) => println!("radios failed: {err}"),
    }
    match tx_platform::bluetooth::known_devices() {
        Ok(devices) => println!("{} known devices", devices.len()),
        Err(err) => println!("devices failed: {err}"),
    }

    println!("\n== printing ==");
    let print = tx_platform::printing::snapshot();
    println!(
        "{} printers, default={:?}, spooler={:?}, error={:?}",
        print.printers.len(),
        print.default_printer,
        print.spooler.as_ref().map(|s| s.state.clone()),
        print.spooler_error
    );
    for printer in print.printers.iter().take(5) {
        println!(
            "  {} | {} | {} | jobs={}",
            printer.name,
            printer.status_label,
            printer.port.clone().unwrap_or_default(),
            printer.queued_jobs
        );
    }

    println!("\n== storage ==");
    let storage = tx_platform::storage::snapshot();
    for volume in &storage.volumes {
        println!("  {}", tx_platform::storage::volume_summary(volume));
    }
    for disk in &storage.disks {
        println!("  {disk:?}");
    }
    println!("  disk notes: {:?}", storage.disk_notes);
    println!("  paging files: {:?}", storage.paging_files);

    println!("\n== performance ==");
    println!("processor: {:?}", tx_platform::perf::processor_info());
    match tx_platform::perf::memory_status() {
        Some(memory) => println!(
            "memory: {}% used, {}/{} bytes, commit {}/{}",
            memory.load_percent,
            memory.available_physical_bytes,
            memory.total_physical_bytes,
            memory.commit_total_bytes,
            memory.commit_limit_bytes
        ),
        None => println!("memory: unavailable"),
    }
    println!(
        "cpu usage: {:?}",
        tx_platform::perf::cpu_usage(Duration::from_millis(300))
    );
    println!(
        "top cpu: {:?}",
        tx_platform::perf::process_load(Duration::from_millis(300), 5)
    );
    println!("\nprobe complete");
}
