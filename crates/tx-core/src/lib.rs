//! TroubleshooterX core: domain model, diagnostic engine and correlation.
//!
//! This crate is UI agnostic. Everything the GUI displays is produced by the
//! engine and can equally be consumed by a CLI, a service or an automated test.

pub mod context;
pub mod engine;
pub mod error;
pub mod graph;
pub mod registry;
pub mod traits;
pub mod types;
pub mod util;

pub use context::{
    DiagnosticConfig, DiagnosticContext, DiagnosticScope, FindingDraft, ProgressEvent, ProgressSink,
};
pub use engine::Engine;
pub use error::{DiagnosticError, RepairError};
pub use graph::correlate;
pub use registry::TroubleshooterRegistry;
pub use traits::{
    RepairAction, RepairAuditRecord, RepairContext, RepairExecution, RepairRisk, RepairState,
    Troubleshooter, ValidationResult, VerificationResult,
};
pub use types::*;
