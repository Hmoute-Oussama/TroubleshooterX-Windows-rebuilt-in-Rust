//! Native Windows platform layer.
//!
//! Everything here talks to documented Windows APIs. Nothing in this crate
//! fabricates state: if an API fails, the failure is returned to the caller and
//! surfaced as evidence rather than being silently converted into a result.

pub mod audio;
pub mod bluetooth;
pub mod devices;
pub mod display;
pub mod dns;
pub mod elevation;
pub mod error;
pub mod eventlog;
pub mod net;
pub mod perf;
pub mod power;
pub mod printing;
pub mod process;
pub mod registry;
pub mod services;
pub mod storage;
pub mod system;
pub mod util;
pub mod wlan;

pub use error::{PlatformError, Result};
