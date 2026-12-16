# Contributing

## Ground rules

- **Never fabricate a result.** A probe that fails must produce an error check
  and a collection error, not a plausible-looking value. Findings are only for
  real problems; benign observations belong in notes or evidence.
- **Diagnostics are read-only.** Any state change belongs in a `RepairAction`
  with validation, state capture, execution and verification.
- **Bound every blocking call.** Use `tx-diagnostics::util::call` or
  `tx-diagnostics::util::platform` with a timeout; never call a blocking Win32
  API directly from an async task.
- **Prefer documented Windows APIs** through `tx-platform`. PowerShell or
  command-line tools are fallbacks only, must be bounded, and must be justified
  in the code.
- **Evidence supports findings.** Every finding should reference the evidence
  IDs collected for it, and a check should carry the evidence it was based on.

## Adding a troubleshooter

1. Implement `Troubleshooter` in `crates/tx-diagnostics/src/<name>.rs`, following
   an existing module (for example `printing.rs`).
2. Use stable finding codes (`SUBSYSTEM-SHORT-NAME`), set severity and
   confidence honestly, and add `dependencies` for less fundamental findings.
3. Register it in `crates/tx-diagnostics/src/lib.rs`.
4. Validate it against real hardware with
   `cargo run -p tx-diagnostics --example diagnose_probe -- <name>`.

## Adding a repair

Implement `RepairAction` in `crates/tx-repair/src/actions.rs`, register it in
`builtin_registry`, and make `verify` prove the outcome rather than restating
that the API returned success. Repairs that need privileges must declare
`requires_admin` and go through the helper protocol when the app is not
elevated.

## Style

- `cargo fmt` and `cargo clippy --workspace --all-targets` before submitting.
- Public items get doc comments; modules start with a short `//!` explanation
  of what they check and what they deliberately do not do.
- Keep the UI thin: it displays engine output and never re-derives findings.

## Tests

`cargo test --workspace` must pass. Unit tests should not require elevation or
hardware; hardware probes belong in the `examples/` probes.
