//! Built-in troubleshooters.
//!
//! Each module is a thin, read-only composition of `tx-platform` calls with an
//! explicit finding model. Findings carry evidence identifiers and dependency
//! edges so `tx-core` can distinguish root causes from symptoms.

pub mod audio;
pub mod bluetooth;
pub mod devices;
pub mod display;
pub mod dns;
pub mod events;
pub mod network;
pub mod performance;
pub mod printing;
pub mod services;
pub mod storage;
pub mod system_files;
pub mod util;
pub mod wifi;
pub mod windows_update;

use tx_core::TroubleshooterRegistry;

/// Register every built-in troubleshooter.
pub fn register_builtins(registry: &TroubleshooterRegistry) {
    registry.register(network::NetworkTroubleshooter);
    registry.register(dns::DnsTroubleshooter);
    registry.register(wifi::WifiTroubleshooter);
    registry.register(audio::AudioTroubleshooter);
    registry.register(bluetooth::BluetoothTroubleshooter);
    registry.register(windows_update::WindowsUpdateTroubleshooter);
    registry.register(printing::PrintingTroubleshooter);
    registry.register(system_files::SystemFilesTroubleshooter);
    registry.register(storage::StorageTroubleshooter);
    registry.register(services::ServicesTroubleshooter);
    registry.register(devices::DevicesTroubleshooter);
    registry.register(display::DisplayTroubleshooter);
    registry.register(performance::PerformanceTroubleshooter);
}

/// Convenience constructor for a registry containing only built-ins.
pub fn builtin_registry() -> TroubleshooterRegistry {
    let registry = TroubleshooterRegistry::new();
    register_builtins(&registry);
    registry
}
