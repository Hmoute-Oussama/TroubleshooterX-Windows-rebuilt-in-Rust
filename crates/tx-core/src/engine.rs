use crate::context::{DiagnosticConfig, DiagnosticContext, ProgressEvent};
use crate::error::DiagnosticError;
use crate::graph::correlate;
use crate::registry::TroubleshooterRegistry;
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;

/// The engine owns module execution, cancellation, timeouts and correlation.
/// It has no knowledge of the UI; the GUI subscribes to `ctx.progress`.
#[derive(Clone)]
pub struct Engine {
    registry: Arc<TroubleshooterRegistry>,
    config: DiagnosticConfig,
}

impl Engine {
    pub fn new(registry: Arc<TroubleshooterRegistry>, config: DiagnosticConfig) -> Self {
        Self { registry, config }
    }

    pub fn registry(&self) -> &Arc<TroubleshooterRegistry> {
        &self.registry
    }

    pub fn config(&self) -> &DiagnosticConfig {
        &self.config
    }

    pub async fn availability(&self, ctx: &DiagnosticContext) -> Vec<ModuleAvailability> {
        let mut out = Vec::new();
        for module in self.registry.list() {
            let status = module.available(ctx).await;
            out.push(ModuleAvailability {
                id: module.id().to_string(),
                name: module.name().to_string(),
                description: module.description().to_string(),
                subsystem: module.subsystem(),
                prefers_elevation: module.prefers_elevation(),
                available: status.as_ref().copied().unwrap_or(false),
                reason: status.err().map(|e| e.to_string()),
            });
        }
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        out
    }

    /// Run a single troubleshooter with timeout, cancellation and correlation.
    pub async fn run(
        &self,
        id: &str,
        ctx: &DiagnosticContext,
    ) -> Result<crate::types::DiagnosticReport, DiagnosticError> {
        let module = self.registry.require(id)?;

        if ctx.is_cancelled() {
            return Err(DiagnosticError::Cancelled);
        }

        ctx.progress.emit(ProgressEvent::Started {
            troubleshooter: id.to_string(),
            at: Utc::now(),
        });

        let available = module
            .available(ctx)
            .await
            .map_err(|e| DiagnosticError::Unavailable(id.to_string(), e.to_string()))?;
        if !available {
            return Err(DiagnosticError::Unavailable(
                id.to_string(),
                "required subsystem is not present on this system".to_string(),
            ));
        }

        let timeout = Duration::from_millis(self.config.total_run_timeout_ms.max(10_000));
        let started = std::time::Instant::now();
        let result = tokio::select! {
            _ = ctx.cancel.cancelled() => Err(DiagnosticError::Cancelled),
            timed = tokio::time::timeout(timeout, module.diagnose(ctx)) => {
                match timed {
                    Ok(r) => r,
                    Err(_) => Err(DiagnosticError::Timeout(
                        timeout.as_millis() as u64,
                        format!("running '{id}'"),
                    )),
                }
            }
        };

        match result {
            Ok(mut report) => {
                correlate(&mut report);
                ctx.progress.emit(ProgressEvent::Finished {
                    troubleshooter: id.to_string(),
                    cancelled: report.cancelled,
                    findings: report.findings.len(),
                    duration_ms: started.elapsed().as_millis() as u64,
                });
                tracing::info!(
                    troubleshooter = id,
                    checks = report.checks.len(),
                    findings = report.findings.len(),
                    roots = report.root_causes.len(),
                    "diagnostic run complete"
                );
                Ok(report)
            }
            Err(e) => {
                ctx.progress.emit(ProgressEvent::Finished {
                    troubleshooter: id.to_string(),
                    cancelled: matches!(e, DiagnosticError::Cancelled),
                    findings: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
                tracing::warn!(troubleshooter = id, error = %e, "diagnostic run failed");
                Err(e)
            }
        }
    }

    /// Run a set of modules sequentially. One failure does not abort the rest;
    /// each report or error is returned to the caller.
    pub async fn run_many(&self, ids: &[String], ctx: &DiagnosticContext) -> Vec<ModuleRun> {
        let mut out = Vec::new();
        for id in ids {
            if ctx.is_cancelled() {
                out.push(ModuleRun {
                    id: id.clone(),
                    result: Err(DiagnosticError::Cancelled),
                });
                continue;
            }
            out.push(ModuleRun {
                id: id.clone(),
                result: self.run(id, ctx).await,
            });
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct ModuleRun {
    pub id: String,
    pub result: Result<crate::types::DiagnosticReport, DiagnosticError>,
}

#[derive(Debug, Clone)]
pub struct ModuleAvailability {
    pub id: String,
    pub name: String,
    pub description: String,
    pub subsystem: crate::types::Subsystem,
    pub prefers_elevation: bool,
    pub available: bool,
    pub reason: Option<String>,
}
