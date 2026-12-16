//! Repair engine: narrowly scoped, validated, verifiable actions.
//!
//! A repair only runs after an explicit approval, requires the captured state
//! to be recorded, and derives its final status from verification.

pub mod actions;
pub mod manager;

pub use actions::{
    builtin_registry, DnsFlushCache, NetRenewDhcp, PrintSpoolerRestart, RepairRegistry,
    ServiceStart, WindowsUpdateServicesRestart,
};
pub use manager::{builtin_manager, PreparedRepair, RepairManager, RepairOutcome};
