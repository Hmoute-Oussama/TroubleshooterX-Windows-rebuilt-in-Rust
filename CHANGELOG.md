# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Two more verified repair actions: `print.restart_spooler` (clears a wedged
  print queue) and `wu.restart_services` (starts wuauserv, UsoSvc and BITS and
  verifies each), plus a smoke-probe check that every repair id referenced by a
  finding is registered.
- README section "Why not just the built-in troubleshooter?" mapping each
  native limitation to what TroubleshooterX does instead, including what it
  does not replace.
- Benchmark suite: Criterion micro-benchmarks for correlation, evidence
  redaction, history, report rendering and scheduling; a live `bench_probe`
  example that times all 19 troubleshooters; a native Windows cmdlet
  comparison (`scripts/bench-native.ps1`); `docs/BENCHMARKS.md` with the
  measured results and a comparison protocol for the Windows troubleshooters;
  and `scripts/bench.ps1` to reproduce them.

### Changed

- Performance: the CPU and per-process load now share one 250 ms sampling
  window, service enumeration reads configuration only for services that are
  not running, and `Engine::run_many_concurrent` runs a full sweep with bounded
  concurrency. "Run all" uses 8-way concurrency: the complete 19-module sweep
  measured 2602 ms sequentially and 661 ms at 8-way concurrency on the reference
  laptop.
- Redesigned the desktop UI to follow the Windows troubleshooter: Fluent
  light/dark theme with Segoe UI and Segoe MDL2 Assets loaded from the system,
  Settings-style navigation, card layouts, grouped troubleshooter rows with
  Run buttons, result pages with root cause and collapsible details, and
  Microsoft-style repair approval screens.

### Fixed

- The troubleshooter list now shows "Running…" only for the module that is
  actually running, and disables the other Run buttons while a run is active.

## [0.2.0] - 2026-12-16

Fuller system coverage and repair-target fixes.

### Added

- Six new troubleshooters, bringing the built-in set to nineteen:
  - **Security and protection**: Defender service and policy state, firewall
    profiles, UAC, Secure Boot, SMBv1, Defender detection events.
  - **Power, battery and crash reliability**: AC/battery state, active power
    scheme, Kernel-Power/BugCheck/unexpected-shutdown events, crash dumps.
  - **Startup programs**: Run/RunOnce entries whose executable no longer
    exists, with environment-variable expansion.
  - **Time and clock synchronization**: Windows Time service, NTP
    configuration, time zone and UTC offset, Time-Service errors.
  - **Task Scheduler**: Schedule service, bounded task inventory, recent task
    failures.
  - **Camera and webcam**: Frame Server service, camera devices, app camera
    permission.
- `tx-platform::power` wrapper (`GetSystemPowerStatus`, active power scheme
  through PowrProf).
- Repair recommendations now carry the concrete target they act on.
- An end-to-end `smoke_probe` example covering diagnostics, history, all export
  formats, repair gates, scheduler, permissions and plugin discovery.

### Changed

- Demand-start services (Windows Time, Frame Server, Network Location
  Awareness) that are merely stopped are no longer reported as faults; only
  disabled or automatic-start failures are findings.
- Event ID parsing handles XML tags with attributes, so Service Control Manager
  events show their real IDs.

### Fixed

- Preparing a repair with an empty target now shows a clear validation message
  instead of `opening service ''`; the UI pre-fills the target and blocks empty
  submissions.
- `EnumServicesStatusExW` could fail with access denied because the Service
  Control Manager was opened without enumerate access.

## [0.1.0] - 2026-12-16

First public preview.

### Added

- Diagnostic engine with per-module availability checks, hard timeouts,
  cancellation and deterministic root-cause correlation.
- Thirteen built-in troubleshooters: network, DNS, Wi-Fi, Bluetooth, audio,
  Windows Update, printing, system files/servicing, storage, services, devices
  and drivers, display/graphics and performance.
- Finding model with stable codes, severity, confidence, detection method,
  possible cause, recommended actions, admin requirement and linked evidence.
- Repair engine with an approval gate, precondition validation, state capture,
  execution and post-repair verification. Built-in actions: flush DNS cache,
  start a service, renew a DHCP lease.
- Local SQLite history for reports and repair audit records, with pruning.
- Report export to plain text, Markdown, JSON and self-contained offline HTML.
- Deterministic scheduler for recurring diagnostic tasks.
- Privilege layer: elevation status, an allowlisted helper protocol and a
  `runas` elevation request.
- `tx-helper`, a one-request privileged helper restricted to a closed set of
  operations with validated targets.
- Plugin manifest discovery and validation; plugin execution is disabled unless
  explicitly allowlisted.
- egui/eframe desktop UI with Dashboard, Troubleshooters, Results, Repairs,
  History and Settings views, dark and light themes, progress and cancellation.
- Application logo, Windows icon and version resource, Inno Setup installer,
  portable ZIP packaging, GitHub Actions CI and release workflows.

### Known limitations

- External plugins are discovered but not executed.
- Scheduled tasks are implemented in `tx-scheduler` but not yet exposed in the
  UI.
- The app does not spawn the helper itself yet; repairs that need administrator
  rights require running the app elevated.
- No code signing: SmartScreen may warn about the installer.
