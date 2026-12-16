//! Built-in troubleshooters.
//!
//! Each module is a thin, read-only composition of `tx-platform` calls with an
//! explicit finding model. Findings carry evidence identifiers and dependency
//! edges so `tx-core` can distinguish root causes from symptoms.
//!
//! Coverage map (the whole set, grouped):
//! * Connectivity: network, dns, wifi, bluetooth
//! * Hardware and output: audio, display, printing, camera, devices, storage
//! * Platform health: services, task-scheduler, performance, power, time
//! * System and security: windows-update, system-files, security, startup

pub mod audio;
pub mod bluetooth;
pub mod camera;
pub mod devices;
pub mod display;
pub mod dns;
pub mod events;
pub mod network;
pub mod performance;
pub mod power;
pub mod printing;
pub mod security;
pub mod services;
pub mod startup;
pub mod storage;
pub mod system_files;
pub mod tasks;
pub mod time_sync;
pub mod util;
pub mod wifi;
pub mod windows_update;

use tx_core::TroubleshooterRegistry;

/// Register every built-in troubleshooter.
pub fn register_builtins(registry: &TroubleshooterRegistry) {
    registry.register(network::NetworkTroubleshooter);
    registry.register(dns::DnsTroubleshooter);
    registry.register(wifi::WifiTroubleshooter);
    registry.register(bluetooth::BluetoothTroubleshooter);
    registry.register(audio::AudioTroubleshooter);
    registry.register(display::DisplayTroubleshooter);
    registry.register(printing::PrintingTroubleshooter);
    registry.register(camera::CameraTroubleshooter);
    registry.register(devices::DevicesTroubleshooter);
    registry.register(storage::StorageTroubleshooter);
    registry.register(services::ServicesTroubleshooter);
    registry.register(tasks::TaskSchedulerTroubleshooter);
    registry.register(performance::PerformanceTroubleshooter);
    registry.register(power::PowerTroubleshooter);
    registry.register(time_sync::TimeTroubleshooter);
    registry.register(windows_update::WindowsUpdateTroubleshooter);
    registry.register(system_files::SystemFilesTroubleshooter);
    registry.register(security::SecurityTroubleshooter);
    registry.register(startup::StartupTroubleshooter);
}

/// Convenience constructor for a registry containing only built-ins.
pub fn builtin_registry() -> TroubleshooterRegistry {
    let registry = TroubleshooterRegistry::new();
    register_builtins(&registry);
    registry
}
