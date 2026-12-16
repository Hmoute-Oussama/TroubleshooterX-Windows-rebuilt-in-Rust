//! Shared helpers for the built-in troubleshooters.
//!
//! The rules enforced here:
//! * every blocking Windows call runs on a blocking worker with a hard timeout;
//! * a failed probe becomes an error check and a collection error, never a
//!   silently missing result;
//! * checks carry the evidence identifiers that support them.

use std::time::{Duration, Instant};
use tx_core::{CheckStatus, DiagnosticError, DiagnosticScope};
use uuid::Uuid;

/// Run a blocking closure on the blocking pool with a hard timeout.
pub async fn call<T, F>(label: &'static str, timeout: Duration, f: F) -> Result<T, DiagnosticError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(join)) => Err(DiagnosticError::Internal(format!(
            "{label}: worker task failed: {join}"
        ))),
        Err(_) => Err(DiagnosticError::Timeout(
            timeout.as_millis() as u64,
            label.to_string(),
        )),
    }
}

/// Blocking platform call whose `Result` is converted into a diagnostic error.
pub async fn platform<T, F>(
    label: &'static str,
    timeout: Duration,
    f: F,
) -> Result<T, DiagnosticError>
where
    T: Send + 'static,
    F: FnOnce() -> tx_platform::Result<T> + Send + 'static,
{
    call(label, timeout, f)
        .await?
        .map_err(DiagnosticError::platform)
}

/// Record a check with elapsed time and supporting evidence.
pub fn record(
    scope: &mut DiagnosticScope,
    id: &str,
    title: &str,
    status: CheckStatus,
    detail: impl Into<String>,
    started: Instant,
    evidence_ids: Vec<Uuid>,
) {
    scope.check_timed(id, title, status, detail, started.elapsed(), evidence_ids);
}

/// Status for "some probes succeeded, some failed".
pub fn partial_status(total: usize, failures: usize) -> CheckStatus {
    if total > 0 && failures == 0 {
        CheckStatus::Passed
    } else if total > 0 && failures < total {
        CheckStatus::Warning
    } else {
        CheckStatus::Failed
    }
}

/// Human-readable byte size.
pub fn bytes(value: u64) -> String {
    tx_platform::storage::format_bytes(value)
}

/// Milliseconds since `started`, saturated to u64.
pub fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// True when any evidence string is non-empty after trimming.
pub fn any_text(values: &[Option<String>]) -> bool {
    values.iter().any(|value| {
        value
            .as_deref()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    })
}
