//! Repair lifecycle: proposal, explicit approval, validated execution,
//! verification and rollback.
//!
//! The manager enforces the contract the UI and any automation must follow:
//! nothing runs without `approved_by_user`, every run captures state first, and
//! the final state is derived from verification rather than from the mere fact
//! that an API call returned success.

use std::sync::Arc;
use tx_core::{
    RepairAction, RepairAuditRecord, RepairContext, RepairError, RepairExecution, RepairState,
    ValidationResult, VerificationResult,
};
use uuid::Uuid;

use crate::actions::RepairRegistry;

/// A validated proposal. It cannot execute until `approve` is called.
#[derive(Clone)]
pub struct PreparedRepair {
    pub action: Arc<dyn RepairAction>,
    pub record: RepairAuditRecord,
    pub validation: ValidationResult,
    /// Target supplied by the caller (service name, adapter index...).
    pub target: Option<String>,
}

/// Result of an approved run.
#[derive(Clone)]
pub struct RepairOutcome {
    pub record: RepairAuditRecord,
    pub execution: Option<RepairExecution>,
    pub verification: Option<VerificationResult>,
}

/// Coordinates repair actions over a registry.
#[derive(Clone)]
pub struct RepairManager {
    registry: Arc<RepairRegistry>,
}

impl RepairManager {
    pub fn new(registry: RepairRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
        }
    }

    pub fn registry(&self) -> &RepairRegistry {
        &self.registry
    }

    /// Validate an action and create an audit record awaiting approval.
    pub async fn prepare(
        &self,
        action_id: &str,
        finding_codes: Vec<String>,
        target: Option<String>,
        ctx: &RepairContext,
    ) -> Result<PreparedRepair, RepairError> {
        let action = self
            .registry
            .get(action_id)
            .ok_or_else(|| RepairError::UnknownAction(action_id.to_string()))?;

        let mut record = RepairAuditRecord {
            id: Uuid::new_v4(),
            action_id: action.id().to_string(),
            action_title: action.title().to_string(),
            finding_codes,
            requested_at: chrono::Utc::now(),
            approved_by_user: false,
            elevated: ctx.elevated,
            state: RepairState::AwaitingApproval,
            operations: Vec::new(),
            snapshot: None,
            execution_summary: None,
            verification: None,
            error: None,
            finished_at: None,
        };

        let mut effective = ctx.clone();
        if target.is_some() {
            effective.target = target.clone();
        }
        let mut validation = action.validate(&effective).await?;
        if action.requires_admin() && !ctx.elevated {
            validation.ok = false;
            validation.summary = format!(
                "{} Administrator rights are required and this process is not elevated.",
                validation.summary
            );
            validation.details.push(
                "run TroubleshooterX elevated, or approve the repair through the helper"
                    .to_string(),
            );
        }
        if !validation.ok {
            record.state = RepairState::Failed;
            record.error = Some(validation.summary.clone());
            record.finished_at = Some(chrono::Utc::now());
        }

        Ok(PreparedRepair {
            action,
            record,
            validation,
            target,
        })
    }

    /// Explicit user approval. Without it `run` refuses to execute.
    pub fn approve(prepared: &mut PreparedRepair) {
        prepared.record.approved_by_user = true;
        if prepared.record.state == RepairState::AwaitingApproval {
            prepared.record.state = RepairState::Proposed;
        }
    }

    /// Execute an approved repair: validate, capture state, execute, verify.
    pub async fn run(
        &self,
        mut prepared: PreparedRepair,
        ctx: &RepairContext,
    ) -> Result<RepairOutcome, RepairError> {
        if !prepared.record.approved_by_user {
            return Err(RepairError::ValidationFailed(
                "the repair was not approved by the user".to_string(),
            ));
        }
        let mut effective = ctx.clone();
        if prepared.target.is_some() {
            effective.target = prepared.target.clone();
        }
        let ctx = &effective;
        if prepared.action.requires_admin() && !ctx.elevated {
            prepared.record.state = RepairState::Failed;
            prepared.record.error = Some(RepairError::PrivilegeRequired.to_string());
            prepared.record.finished_at = Some(chrono::Utc::now());
            return Err(RepairError::PrivilegeRequired);
        }
        if !prepared.validation.ok {
            return Err(RepairError::ValidationFailed(
                prepared.validation.summary.clone(),
            ));
        }

        prepared.record.state = RepairState::Validating;
        let revalidation = prepared.action.validate(ctx).await;
        match revalidation {
            Ok(result) if result.ok => prepared.validation = result,
            Ok(result) => {
                prepared.record.state = RepairState::Failed;
                prepared.record.error = Some(result.summary);
                prepared.record.finished_at = Some(chrono::Utc::now());
                return Ok(RepairOutcome {
                    record: prepared.record,
                    execution: None,
                    verification: None,
                });
            }
            Err(err) => {
                prepared.record.state = RepairState::Failed;
                prepared.record.error = Some(err.to_string());
                prepared.record.finished_at = Some(chrono::Utc::now());
                return Ok(RepairOutcome {
                    record: prepared.record,
                    execution: None,
                    verification: None,
                });
            }
        }

        prepared.record.state = RepairState::Executing;
        let captured = prepared.action.capture_state(ctx).await;
        match captured {
            Ok(snapshot) => prepared.record.snapshot = snapshot,
            Err(err) => {
                prepared.record.state = RepairState::Failed;
                prepared.record.error = Some(format!("state capture failed: {err}"));
                prepared.record.finished_at = Some(chrono::Utc::now());
                return Ok(RepairOutcome {
                    record: prepared.record,
                    execution: None,
                    verification: None,
                });
            }
        }

        let execution = prepared.action.execute(ctx).await;
        let execution = match execution {
            Ok(execution) => execution,
            Err(err) => {
                prepared.record.state = match err {
                    RepairError::Cancelled => RepairState::Cancelled,
                    _ => RepairState::Failed,
                };
                prepared.record.error = Some(err.to_string());
                prepared.record.finished_at = Some(chrono::Utc::now());
                return Ok(RepairOutcome {
                    record: prepared.record,
                    execution: None,
                    verification: None,
                });
            }
        };
        prepared.record.operations = execution.operations.clone();
        prepared.record.execution_summary = Some(execution.summary.clone());

        prepared.record.state = RepairState::Verifying;
        let verification = prepared.action.verify(ctx).await;
        match verification {
            Ok(verification) => {
                prepared.record.state = if verification.resolved {
                    if execution.requires_reboot {
                        RepairState::RequiresReboot
                    } else {
                        RepairState::Succeeded
                    }
                } else if execution.changed {
                    RepairState::PartiallySucceeded
                } else {
                    RepairState::Failed
                };
                prepared.record.verification = Some(verification.clone());
                prepared.record.finished_at = Some(chrono::Utc::now());
                Ok(RepairOutcome {
                    record: prepared.record,
                    execution: Some(execution),
                    verification: Some(verification),
                })
            }
            Err(err) => {
                prepared.record.state = RepairState::PartiallySucceeded;
                prepared.record.error = Some(format!("verification failed: {err}"));
                prepared.record.finished_at = Some(chrono::Utc::now());
                Ok(RepairOutcome {
                    record: prepared.record,
                    execution: Some(execution),
                    verification: None,
                })
            }
        }
    }

    /// Restore a captured snapshot when the action implements rollback.
    pub async fn rollback(
        &self,
        record: &RepairAuditRecord,
        ctx: &RepairContext,
    ) -> Result<RepairExecution, RepairError> {
        let action = self
            .registry
            .get(&record.action_id)
            .ok_or_else(|| RepairError::UnknownAction(record.action_id.clone()))?;
        if !action.supports_rollback() {
            return Err(RepairError::RollbackUnavailable(format!(
                "'{}' does not support rollback",
                record.action_id
            )));
        }
        let snapshot = record.snapshot.as_ref().ok_or_else(|| {
            RepairError::RollbackUnavailable("no state snapshot was captured".to_string())
        })?;
        action.rollback(ctx, snapshot).await
    }
}

/// Convenience: manager over the built-in action registry.
pub fn builtin_manager() -> RepairManager {
    RepairManager::new(crate::actions::builtin_registry())
}
