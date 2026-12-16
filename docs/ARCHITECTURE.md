# Architecture

TroubleshooterX is a Rust workspace with a strict separation between UI,
diagnostic logic, Windows access and repair.

```
tx-app (egui) ──► tx-core engine ──► tx-diagnostics ──► tx-platform ──► Win32
     │                │                     │
     │                └── correlation       └── findings + evidence
     ├──► tx-repair ──────► tx-platform
     ├──► tx-history (SQLite)
     ├──► tx-reporting (text/MD/JSON/HTML)
     ├──► tx-scheduler
     ├──► tx-permissions ──► tx-helper (elevated, allowlisted)
     └──► tx-plugin-api (manifest discovery only)
```

## Reliability rules

- Every blocking Windows call runs on a blocking worker with a hard timeout
  (`tx-diagnostics::util::call`). A hung API can delay one check, not the run.
- A failed probe becomes an `Error` check plus a collection error. It is never
  silently replaced by a default value.
- Each troubleshooter has an availability check; a missing subsystem (no
  Bluetooth radio, no printer) is skipped with an explanation.
- The engine enforces a total run timeout and cooperative cancellation.

## Finding model

A finding carries:

- a stable code, severity, confidence and the troubleshooter that produced it;
- a detection method and an optional possible cause;
- recommended actions, some of which name a repair action ID;
- evidence IDs pointing at the raw values collected;
- dependency codes naming findings that are *more fundamental*.

`tx-core::graph::correlate` builds a graph from the dependency edges and marks
the highest-severity failing upstream findings as root causes. Downstream
findings get `symptom_of` set to the root finding, so the UI can explain "this
is a symptom of that".

## Repair lifecycle

`tx-repair::RepairManager` enforces:

1. `prepare` - look up the action, validate preconditions, check elevation.
2. `approve` - explicit user approval; nothing runs without it.
3. `run` - re-validate, capture state (`SystemSnapshot`), execute, verify.
   Final state is `Succeeded`, `PartiallySucceeded`, `Failed`,
   `RequiresReboot` or `Cancelled`, derived from verification.
4. `rollback` - only for actions that implement it and only with a captured
   snapshot.

Audit records (including the snapshot and verification evidence) are persisted
to SQLite by the app.

## Privilege model

The app runs as the user. Read-only diagnostics degrade gracefully when
unelevated. For privileged repairs the app can start `tx-helper` through a
`runas` elevation prompt. The helper:

- reads exactly one JSON request from stdin;
- re-checks that it is elevated;
- accepts only a closed enum of operations (`start_service`, `flush_dns_cache`,
  `renew_dhcp`, `restart_spooler`, `query_service`);
- validates targets (service names, numeric interface indexes);
- writes one JSON response and exits.

## Plugins

`tx-plugin-api` reads `plugin.json` manifests from
`%LOCALAPPDATA%\TroubleshooterX\plugins\<id>\`. Manifests are validated
(API version, id format, relative entrypoint without `..`, declared
capabilities). Execution is gated by an explicit allowlist and a master switch
that defaults to off; no plugin code is loaded in-process.

## UI

`tx-app` is an eframe/egui application. Diagnostic runs happen on a Tokio
runtime; progress and reports return over a channel and the UI requests a
repaint. Views: Dashboard, Troubleshooters, Results, Repairs, History,
Settings. Dark and light themes are provided. The UI performs no diagnosis of
its own.

The look follows the Windows troubleshooter: Segoe UI, Segoe MDL2 Assets and
Consolas are loaded from the Windows font directory at runtime (with egui's
built-in fonts as fallback), and the layout uses Fluent cards, a Settings-style
side navigation and the same information hierarchy as the built-in
troubleshooter pages.
