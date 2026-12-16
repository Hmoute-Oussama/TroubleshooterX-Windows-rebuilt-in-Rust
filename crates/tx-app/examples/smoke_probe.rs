//! End-to-end developer smoke test.
//!
//! Runs real troubleshooters, then exercises history persistence, every
//! export format, the repair approval/elevation gates, the scheduler,
//! permission checks and plugin discovery. Assertions are the test: a failure
//! panics with the step that broke.
//!
//! ```text
//! cargo run -p tx-app --example smoke_probe
//! ```

use std::sync::Arc;

use tx_core::{DiagnosticConfig, DiagnosticContext, Engine, RepairContext, RepairError};
use tx_history::HistoryStore;
use tx_permissions::{HelperOperation, HelperRequest};
use tx_plugin_api::{discover, PluginPolicy};
use tx_repair::{builtin_manager, RepairManager};
use tx_reporting::{ReportBundle, ReportFormat};
use tx_scheduler::{execute_task, Schedule, ScheduledTask, Scheduler};

#[tokio::main]
async fn main() {
    let registry = tx_diagnostics::builtin_registry();
    let engine = Engine::new(Arc::new(registry), DiagnosticConfig::default());
    let ctx = DiagnosticContext::new();

    // 1. Diagnostics: three modules that cover network, name resolution and disks.
    let mut reports = Vec::new();
    for id in ["network", "dns", "storage"] {
        let report = engine
            .run(id, &ctx)
            .await
            .unwrap_or_else(|err| panic!("troubleshooter {id} failed: {err}"));
        assert!(!report.checks.is_empty(), "{id} produced no checks");
        println!(
            "diagnostics {id}: {} checks, {} findings, {} root causes",
            report.checks.len(),
            report.findings.len(),
            report.root_causes.len()
        );
        reports.push(report);
    }

    // 2. History: save, list, reload and count.
    let dir = std::env::temp_dir().join(format!("tx-smoke-{}", std::process::id()));
    let store = HistoryStore::open(dir.join("history.db")).expect("history store");
    for report in &reports {
        store.save_report(report).expect("save report");
    }
    let listed = store.list_reports(10).expect("list reports");
    assert_eq!(listed.len(), reports.len(), "history list length");
    let loaded = store.get_report(reports[0].id).expect("get report");
    assert_eq!(loaded.troubleshooter_id, reports[0].troubleshooter_id);
    let (report_count, repair_count) = store.counts().expect("counts");
    assert_eq!(report_count, reports.len());
    assert_eq!(repair_count, 0);
    println!("history: saved and reloaded {} reports", listed.len());

    // 3. Reporting: every format renders and HTML is a complete document.
    let bundle = ReportBundle::new(reports.clone());
    for format in [
        ReportFormat::Text,
        ReportFormat::Markdown,
        ReportFormat::Json,
        ReportFormat::Html,
    ] {
        let rendered = bundle.render(format);
        assert!(!rendered.is_empty(), "{format:?} rendered empty");
        if format == ReportFormat::Html {
            assert!(rendered.starts_with("<!DOCTYPE html>"), "html document");
            assert!(rendered.trim_end().ends_with("</html>"), "html closed");
        }
        if format == ReportFormat::Json {
            let parsed: ReportBundle = serde_json::from_str(&rendered).expect("json round trip");
            assert_eq!(parsed.reports.len(), reports.len());
        }
        println!("reporting {format:?}: {} bytes", rendered.len());
    }

    // 4. Repair gates: validation, approval, and elevation refusal.
    let manager = builtin_manager();
    let mut repair_ctx = RepairContext::new();
    repair_ctx.elevated = false;

    let prepared = manager
        .prepare(
            "dns.flush_cache",
            vec!["DNS-CACHE-STALE".to_string()],
            None,
            &repair_ctx,
        )
        .await
        .expect("prepare dns.flush_cache");
    assert!(
        !prepared.validation.ok,
        "an admin repair must not validate in a non-elevated process"
    );
    assert!(!prepared.record.approved_by_user);

    let unapproved = manager.run(prepared.clone(), &repair_ctx).await;
    assert!(
        matches!(unapproved, Err(RepairError::ValidationFailed(_))),
        "unapproved repairs must be refused"
    );

    let mut approved = prepared.clone();
    RepairManager::approve(&mut approved);
    let denied = manager.run(approved, &repair_ctx).await;
    assert!(
        matches!(denied, Err(RepairError::PrivilegeRequired)),
        "approved admin repairs must still require elevation"
    );

    let unknown = manager
        .prepare("does.not.exist", Vec::new(), None, &repair_ctx)
        .await;
    assert!(unknown.is_err(), "unknown repair actions must be rejected");
    println!("repair gates: validation, approval and elevation enforced");

    // 4b. Every repair id referenced by any troubleshooter must be registered.
    let mut referenced = std::collections::BTreeSet::new();
    for id in engine.registry().ids() {
        if let Ok(report) = engine.run(&id, &ctx).await {
            for finding in &report.findings {
                for action in &finding.recommended_actions {
                    if let Some(repair_id) = &action.repair_id {
                        referenced.insert(repair_id.clone());
                    }
                }
            }
        }
    }
    for repair_id in &referenced {
        assert!(
            manager.registry().get(repair_id).is_some(),
            "a finding references the unregistered repair '{repair_id}'"
        );
    }
    for expected in [
        "dns.flush_cache",
        "service.start",
        "net.renew_dhcp",
        "print.restart_spooler",
        "wu.restart_services",
    ] {
        assert!(
            manager.registry().get(expected).is_some(),
            "the built-in repair '{expected}' is missing"
        );
    }
    println!(
        "repair catalog: {} action(s), {} referenced by live findings",
        manager.registry().ids().len(),
        referenced.len()
    );

    // 5. Scheduler: due computation, disabling, and a real task execution.
    let mut scheduler = Scheduler::new();
    let task_id = scheduler.add(ScheduledTask::new(
        "smoke task",
        vec!["dns".to_string()],
        Schedule::Interval { seconds: 60 },
    ));
    let later = chrono::Utc::now() + chrono::Duration::seconds(61);
    let due = scheduler.take_due(later);
    assert_eq!(due.len(), 1, "interval task must be due after 61 s");
    assert!(
        scheduler.take_due(later).is_empty(),
        "a due task must not run twice"
    );
    scheduler.set_enabled(task_id, false);
    assert!(
        scheduler
            .take_due(later + chrono::Duration::hours(1))
            .is_empty(),
        "a disabled task must not run"
    );
    let (task_reports, task_errors) = execute_task(&engine, &due[0], &ctx).await;
    assert_eq!(
        task_reports.len(),
        1,
        "scheduled task should run one module"
    );
    assert!(
        task_errors.is_empty(),
        "scheduled task errors: {task_errors:?}"
    );
    println!("scheduler: due, deduplicated, disabled and executed");

    // 6. Permissions: status and helper request validation.
    let status = tx_permissions::status();
    println!(
        "permissions: elevated={} integrity={:?}",
        status.elevated, status.integrity_level
    );
    let good = HelperRequest::new(HelperOperation::StartService, Some("Spooler".into()));
    assert!(good.validated().is_ok());
    let bad = HelperRequest::new(HelperOperation::StartService, Some("bad;name".into()));
    assert!(
        bad.validated().is_err(),
        "invalid helper targets must be rejected"
    );
    let numeric = HelperRequest::new(HelperOperation::RenewDhcp, Some("12".into()));
    assert!(numeric.validated().is_ok());

    // 7. Plugin discovery: missing directory is empty, policy defaults to deny.
    let plugins = discover(dir.join("plugins"), &PluginPolicy::default());
    assert!(plugins.is_empty(), "no plugin manifests expected");
    println!("plugins: discovery returned {} manifests", plugins.len());

    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
    println!("\nsmoke probe: every assertion passed");
}
