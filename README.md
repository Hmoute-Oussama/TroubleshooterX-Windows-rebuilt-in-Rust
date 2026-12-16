<p align="center">
  <img src="assets/icon.png" width="112" alt="TroubleshooterX logo">
</p>

<h1 align="center">TroubleshooterX</h1>

<p align="center">Native Windows diagnostics and repair, written in Rust.</p>

<p align="center">
  <a href="https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/actions/workflows/ci.yml"><img src="https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/actions/workflows/release.yml"><img src="https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4" alt="Windows 10/11">
</p>

TroubleshooterX runs real checks against Windows APIs, explains what it found
with evidence, correlates symptoms into root causes, and proposes narrowly
scoped repairs that run only after explicit approval and are verified
afterwards.

## Why not just the built-in troubleshooter?

The native troubleshooters are convenient but opaque. TroubleshooterX keeps
what works and fixes the parts that do not:

| Limitation of the native troubleshooters | What TroubleshooterX does |
| --- | --- |
| Free-text results with no supporting data | Every finding has a stable code, severity, confidence, detection method, possible cause and evidence IDs |
| No root-cause analysis: symptoms are shown as separate problems | A dependency graph attributes symptoms to the most fundamental failing cause |
| One wizard at a time, GUI only, no automation | Headless engine; 19 modules in one 2.6 s sweep (0.7 s with concurrency) |
| Nothing is recorded: you cannot compare before/after | Local SQLite history and text/Markdown/JSON/HTML export |
| Fixes run with little explanation | Repairs require explicit approval, capture state, execute one documented operation and are verified |
| Often depends on the Get Help app or internet | Fully offline by design |
| Admin requirements are unclear | Shown per finding and per action |
| Some troubleshooters were deprecated or removed | Our modules do not depend on `msdt.exe` |

What it does not replace: the native troubleshooters still perform some
automatic fixes that TroubleshooterX does not have. Our repair catalog is
smaller on purpose - every action must be validated, state-captured and
verified before it ships.

## Install

### Installer (recommended)

1. Download `TroubleshooterX-<version>-setup.exe` from the
   [latest release](https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/releases).
2. Run it. The default install is per-user and does not need administrator
   rights; an administrator can choose a machine-wide install.
3. Start **TroubleshooterX** from the Start menu.

Windows SmartScreen may warn because the builds are not code-signed yet.
Verify the SHA-256 checksum published with the release (`SHA256SUMS.txt`) before
running the installer.

### If Windows shows "Windows protected your PC"

The installers are unsigned, so SmartScreen labels them as an unrecognized app.
Before bypassing the warning, verify the download:

```powershell
Get-FileHash .\TroubleshooterX-<version>-setup.exe -Algorithm SHA256
```

Compare the result with the line for that file in the `SHA256SUMS.txt` attached
to the same [release](https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust/releases).
If the hashes match, click **More info -> Run anyway**. If they differ, delete
the file and download it again. Code signing is planned; until then the warning
is expected.

### Portable package

Download `TroubleshooterX-<version>-portable.zip`, extract it anywhere and run
`tx-app.exe`. Keep `tx-helper.exe` next to it.

### Build from source

Requires Windows 10/11 (x64 or ARM64), a Rust toolchain with the MSVC target
and the MSVC build tools.

```powershell
git clone https://github.com/Hmoute-Oussama/TroubleshooterX-Windows-rebuilt-in-Rust.git
cd TroubleshooterX-Windows-rebuilt-in-Rust
cargo build --release -p tx-app -p tx-helper
```

The binaries are in `target\release`. To build the installer you also need
[Inno Setup 6](https://jrsoftware.org/isinfo.php):

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\TroubleshooterX.iss
```

## Use

1. Start the app. Diagnostics run as a standard user; privileged checks say so
   when they are skipped.
2. Choose troubleshooters (or a quick scan) and run them.
3. Read **Results**: root causes first, then findings, checks, evidence, notes
   and collection errors.
4. For a finding with an automated action, prepare the repair, review what it
   will do, then approve it under **Repairs**.
5. Exports (text, Markdown, JSON, offline HTML) and the local SQLite history
   live in `%LOCALAPPDATA%\TroubleshooterX`.

Repairs that need administrator rights require the app to be elevated
("Run as administrator"). The helper binary implements the same allowlisted
operations for privileged use, but the app does not spawn it automatically yet.

## What it checks

| Troubleshooter | Covers |
| --- | --- |
| Network | Adapters, connectivity, gateway, TCP probes, proxy, hosts, firewall |
| DNS | Client service, configured servers, direct queries, system resolution, cache, hosts overrides |
| Wi-Fi | WLAN service, interfaces, radio state, visible networks, security, events |
| Bluetooth | Support service, radios, paired/connected devices, PnP devices |
| Audio | Audio services, Core Audio endpoints and defaults, audio devices |
| Display | Adapters, current modes, attached monitors, display devices, TDR events |
| Printing | Spooler, printers, queues, stuck jobs, print events |
| Camera | Frame Server, camera devices, app camera permission |
| Devices | Present devices with problem codes, drivers, PnP events, pending restart |
| Storage | Volumes and free space, physical disks and SMART predict-failure, paging files, disk events |
| Services | Core services, auto-start failures with exit codes, stuck transitions, SCM events |
| Task Scheduler | Schedule service, task inventory, recent task failures |
| Performance | Memory and commit pressure, CPU load, top consumers |
| Power | AC/battery state and power scheme, unexpected shutdowns, crash dumps |
| Time | Windows Time service, NTP configuration, time zone, Time-Service errors |
| Windows Update | Update services, policies, scan/install history, pending restart, client events |
| System files | Core binaries and versions, CBS servicing log, pending servicing restart |
| Security | Defender, firewall profiles, UAC, Secure Boot, SMB1, Defender events |
| Startup | Run/RunOnce entries whose executable is missing |

Every finding carries a stable code, severity, confidence, detection method,
possible cause, recommended actions, an admin requirement and evidence IDs.

## Benchmarks

Measured on a Dell Latitude 5550 (Intel Core Ultra 5 135U, 16 GB RAM, NVMe SSD,
Windows 11 Pro build 26200), release build with rustc 1.93. Environment,
methodology and the full tables are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

**A complete sweep of all 19 troubleshooters takes about 2.6 seconds**
sequentially (median 2602 ms) and **about 0.66 seconds with 8-way concurrency**
(661 ms), which "Run all" uses.

| Slowest diagnostic areas | Median | Why |
| --- | ---: | --- |
| Display | 473 ms | GDI adapters, monitors and modes |
| Services | 304 ms | state for every service, configuration for stopped ones |
| Performance | 290 ms | one shared 250 ms CPU sampling window |
| Network | 242 ms | gateway ping, TCP connect and DNS probes |
| Storage | 206 ms | volumes, physical disks, SMART, paging files |
| Camera | 191 ms | Frame Server, device tree, consent store |
| Devices | 147 ms | all present devices and problem codes |
| Bluetooth | 146 ms | service, radios, paired devices |
| Printing | 140 ms | spooler, printers and queues |
| DNS | 113 ms | client service, servers, direct queries, resolution |

The remaining modules (audio, power, time, Wi-Fi, security, Windows Update,
system files, startup, Task Scheduler) finish in about 100 ms or less each.

Micro-benchmarks (`cargo bench --workspace`):

| Operation | Median |
| --- | ---: |
| Correlate 100 findings | 119.6 µs |
| Correlate 500 findings | 820 µs |
| Redact 200 nested evidence fields | 364 µs |
| Save one report to SQLite | 20.5 µs |
| Render an HTML report bundle (5 reports) | 235 µs |
| Compute the next daily schedule | 20 ns |

### Versus the Windows troubleshooters

The built-in troubleshooters are interactive GUI wizards without a supported
automation API, so their wall-clock time includes human clicking and cannot be
compared fairly with a headless engine call. Their timing column is
intentionally left unmeasured; [docs/BENCHMARKS.md](docs/BENCHMARKS.md#timing-comparison)
contains a protocol for contributing honest measurements.

The native cmdlets behind Windows diagnostics *can* be timed on the same PC
(3 runs, median, warm in-process). Ratio = native / TroubleshooterX, so values
above 1 mean TroubleshooterX was faster. The native one-liners only gather
data; they do not diagnose or correlate:

| Native Windows mechanism | Windows | TroubleshooterX | TX | Ratio |
| --- | ---: | --- | ---: | ---: |
| Get-NetIPConfiguration + Test-NetConnection | 581 ms | network | 242 ms | 2.4x |
| netsh wlan show interfaces/networks | 161 ms | wifi | 43 ms | 3.7x |
| Get-PnpDevice Bluetooth + Get-Service bthserv | 327 ms | bluetooth | 146 ms | 2.2x |
| Get-PnpDevice -PresentOnly | 345 ms | devices | 147 ms | 2.3x |
| Win32_Processor/OS + Get-Process | 1200 ms | performance | 290 ms | 4.1x |
| Get-MpComputerStatus + Get-NetFirewallProfile | 94 ms | security | 35 ms | 2.7x |
| Win32_StartupCommand | 23 ms | startup | 1 ms | 23x |
| Get-Service | 104 ms | services | 304 ms | 0.3x |
| Get-Volume + Get-PhysicalDisk + pagefile | 131 ms | storage | 206 ms | 0.6x |
| Win32_VideoController + Win32_DesktopMonitor | 42 ms | display | 473 ms | 0.1x |
| Get-Printer + Get-Service Spooler | 25 ms | printing | 140 ms | 0.2x |
| Resolve-DnsName + Get-DnsClientServerAddress | 55 ms | dns | 113 ms | 0.5x |
| w32tm /query /status | 12 ms | time | 79 ms | 0.2x |

**Totals: 4127 ms for the native mechanisms versus 2602 ms for a sequential
TroubleshooterX sweep (1.6x) and 661 ms with 8-way concurrency (6.2x; 5.3x
without the non-equivalent `Get-ScheduledTask` row).** Some native one-liners
do far less work - `Win32_VideoController` does not enumerate display modes,
`Win32_SoundDevice` does not open Core Audio - which explains the rows where
TroubleshooterX is slower. Full table, caveats and the manual protocol:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Aspect | Windows troubleshooters | TroubleshooterX |
| --- | --- | --- |
| Interaction | click-through wizard | GUI app or headless engine call |
| Automated checks | one category at a time | 19 modules, ~2.6 s sequential / ~0.7 s with 8-way concurrency |
| Output per problem | free text | structured finding + evidence IDs |
| Root-cause correlation | no | yes, deterministic dependency graph |
| Export (text / Markdown / JSON / HTML) | no | yes |
| Local history | no | SQLite |
| Repairs | built-in automatic fixes | approved, state-captured and verified |
| Admin requirement | shown sometimes | per finding and per action |

## Safety model

- Diagnostics never change system state; all state changes live in repair
  actions.
- A repair cannot run without explicit approval, a successful validation, an
  elevation check and a captured state snapshot.
- Final repair status comes from post-repair verification, not from the fact
  that an API call returned success.
- `tx-helper` is not a general privileged executor: it accepts a closed set of
  named operations with validated targets, handles one request and exits.
- External plugins are discovered from manifests but never loaded unless
  explicitly allowlisted.

## Known limitations

- External plugin execution is disabled by design; manifests are shown only.
- Scheduled tasks are implemented in `tx-scheduler` but not yet exposed in the UI.
- The helper is not spawned by the app automatically; run the app elevated for
  admin repairs.
- No code signing yet, so SmartScreen may warn.
- The UI is English-only.
- Validated on real hardware, but only a limited set of Windows builds so far.

## Privacy

No telemetry, no accounts, no background network traffic. Reports stay on your
machine. See [docs/PRIVACY.md](docs/PRIVACY.md).

## Development

```powershell
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
```

Live probes against real hardware:

```powershell
cargo run -p tx-platform --example platform_probe
cargo run -p tx-diagnostics --example diagnose_probe -- network dns storage
cargo run -p tx-diagnostics --example diagnose_probe            # every default module
```

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the crate layout and the
engine/repair design, [CONTRIBUTING.md](CONTRIBUTING.md) before sending a pull
request, and [docs/PLUGIN.md](docs/PLUGIN.md) for the plugin manifest format.
Measured timings and the comparison with the Windows troubleshooters are in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## License

MIT. See [LICENSE](LICENSE).
