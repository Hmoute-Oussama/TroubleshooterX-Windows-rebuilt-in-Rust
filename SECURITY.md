# Security policy

TroubleshooterX runs with access to system state and can perform privileged
repairs after approval, so security reports are taken seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| 0.1.x | No |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting:
<https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/security/advisories/new>

Include:

- the TroubleshooterX version (Settings page or the installer name),
- your Windows version and build (`winver`),
- what an attacker could achieve and which component is affected
  (`tx-app`, `tx-helper`, a `tx-platform` wrapper, the plugin loader...),
- steps to reproduce, and any log or report excerpt that helps.

You can expect an acknowledgement within about a week. This is a volunteer
project with no bug bounty; fixes are published as a new release and credited
in the advisory unless you prefer to stay anonymous.

## Security design in brief

- Diagnostics are read-only. State changes exist only in repair actions, which
  require explicit approval, an elevation check, validation and a captured
  state snapshot.
- `tx-helper` is not a general privileged executor: it accepts a closed enum of
  named operations with validated targets, handles one request, and exits.
- External plugins are discovered from manifests but never loaded in-process
  unless explicitly allowlisted.
- The application makes no network connections except the connectivity probes
  run by diagnostics.
- There is no code signing yet, so Windows SmartScreen may warn about the
  installer. Verify the SHA-256 checksum published with each release.
