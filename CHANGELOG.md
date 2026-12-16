# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
