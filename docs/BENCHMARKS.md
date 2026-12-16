# Benchmarks

This document records what TroubleshooterX costs on real hardware and how it
compares with the native Windows diagnostic mechanisms. Numbers are never
estimated: every value below was measured with the commands in
[Reproducing](#reproducing).

## What is and is not comparable

The Windows troubleshooters (Settings > System > Troubleshoot > Other
troubleshooters, and the older `msdt.exe` wizards) are **interactive GUI
programs**. Their "duration" includes a person clicking Next, reading text and
sometimes answering questions. There is no supported way to automate them, and
many were replaced by the Get Help app or removed in recent Windows versions.

TroubleshooterX modules are **headless engine calls** that run a fixed set of
probes and return a structured report. What can be compared honestly:

1. **Probe cost against native mechanisms**: how long the equivalent Windows
   cmdlets take to gather the same data (measured below).
2. **Throughput**: wall time of a complete sweep, sequential or with bounded
   concurrency.
3. **Coverage and output**: which Windows troubleshooter corresponds to which
   module, and what the user gets (root cause, evidence, repairs, export).

The GUI-troubleshooter timing column is intentionally left as *not measured*;
contributors can fill it with the protocol below.

## Environment

| Item | Value |
| --- | --- |
| Machine | Dell Latitude 5550 |
| CPU | Intel Core Ultra 5 135U (12 cores / 14 logical, 1.6 GHz base) |
| Memory | 16 GB |
| Storage | KIOXIA NVMe SSD |
| OS | Windows 11 Professional, 10.0.26200 |
| Toolchain | rustc 1.93.0, cargo 1.93.0 |
| Build | `--release` (`lto = "thin"`, `codegen-units = 1`, `strip = "debuginfo"`) |

## 1. Live troubleshooter sweep

`cargo run --release -p tx-diagnostics --example bench_probe -- 3`: one warm-up
run per module, then three measured runs. Wall time covers the whole engine call
(availability check, probes, findings, correlation).

| Troubleshooter | Runs | Min (ms) | Median (ms) | Mean (ms) | Max (ms) | Checks | Findings |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| audio | 3 | 98 | 101 | 100.3 | 102 | 3 | 0 |
| bluetooth | 3 | 142 | 146 | 146.0 | 150 | 4 | 0 |
| camera | 3 | 188 | 191 | 207.3 | 243 | 3 | 0 |
| devices | 3 | 146 | 147 | 155.0 | 172 | 2 | 0 |
| display | 3 | 275 | 473 | 417.3 | 504 | 3 | 0 |
| dns | 3 | 106 | 113 | 112.7 | 119 | 4 | 0 |
| network | 3 | 240 | 242 | 243.3 | 248 | 6 | 0 |
| performance | 3 | 286 | 290 | 289.0 | 291 | 2 | 0 |
| power | 3 | 80 | 81 | 82.3 | 86 | 2 | 1 |
| printing | 3 | 137 | 140 | 141.3 | 147 | 3 | 0 |
| security | 3 | 35 | 35 | 36.0 | 38 | 3 | 0 |
| services | 3 | 275 | 304 | 294.7 | 305 | 3 | 0 |
| startup | 3 | 1 | 1 | 1.0 | 1 | 1 | 1 |
| storage | 3 | 206 | 206 | 207.3 | 210 | 3 | 1 |
| system-files | 3 | 4 | 4 | 4.3 | 5 | 3 | 0 |
| task-scheduler | 3 | 1 | 1 | 1.0 | 1 | 2 | 0 |
| time | 3 | 79 | 79 | 81.7 | 87 | 2 | 0 |
| wifi | 3 | 40 | 43 | 43.0 | 46 | 4 | 0 |
| windows-update | 3 | 5 | 5 | 5.0 | 5 | 3 | 1 |

**Median total across all 19 modules: 2602 ms (~2.6 s)** sequentially. Two
modules were optimized for this measurement:

- `performance` shares a single 250 ms sampling window between CPU usage and
  per-process load (previously two windows, 529 -> 290 ms).
- `services` reads each service's configuration only when it is not already
  running (previously every service was opened, 364 -> 304 ms).

### Parallel full sweep

The same 19 modules with bounded concurrency (`run_many_concurrent`), measured
by `bench_probe` (3 runs, median):

| Concurrency | Median (ms) | vs native total (4127 ms) | vs native without Get-ScheduledTask (3475 ms) |
| ---: | ---: | ---: | ---: |
| 4 | 1192 | 3.5x | 2.9x |
| 8 | 661 | **6.2x** | **5.3x** |
| 16 | 639 | 6.5x | 5.4x |

Concurrency changes wall time only: every module still runs its own probes and
produces its own report (0 errors in every measured sweep). The application uses
8-way concurrency for "Run all".

## 2. Micro-benchmarks

`cargo bench --workspace` (Criterion, median point estimates of one run):

| Benchmark | Median | What it measures |
| --- | ---: | --- |
| `correlate/10` | 11.7 µs | root-cause graph for 10 findings |
| `correlate/100` | 119.6 µs | root-cause graph for 100 findings |
| `correlate/500` | 820.3 µs | root-cause graph for 500 findings |
| `redact_json/200_fields` | 363.6 µs | evidence redaction of 200 nested fields |
| `history/save_report` | 20.5 µs | SQLite upsert of one report |
| `history/get_report` | 7.8 µs | SQLite read by id |
| `history/list_50` | 55.8 µs | list 50 summaries |
| `history/counts` | 4.1 µs | two COUNT queries |
| `report_render/plain text` | 240.7 µs | 5 reports x 20 findings |
| `report_render/markdown` | 252.6 µs | same bundle |
| `report_render/json` | 276.5 µs | same bundle |
| `report_render/html` | 235.5 µs | same bundle |
| `scheduler/next_daily` | 20 ns | next daily due time |
| `scheduler/next_interval` | 9 ns | next interval due time |
| `scheduler/take_due_100_tasks` | 7.9 µs | due scan over 100 tasks |

Correlation scales roughly linearly (10 -> 500 findings is ~50x the work for
~70x the input), and rendering a full multi-report bundle stays under 0.3 ms.

## 3. TroubleshooterX vs the native Windows mechanisms

The Windows troubleshooters are GUI-only, but the native PowerShell/cmdlet
mechanisms behind Windows diagnostics can be timed on the same PC. Each native
command was run in-process (warm) three times and the median taken; the
TroubleshooterX column is the median from the live sweep above. Ratio =
native / TroubleshooterX, so **values above 1 mean TroubleshooterX was faster**.

| Native Windows mechanism | Windows (ms) | TroubleshooterX module | TX (ms) | Ratio |
| --- | ---: | --- | ---: | ---: |
| Get-NetIPConfiguration + Test-NetConnection | 581 | network | 242 | 2.4x |
| Resolve-DnsName + Get-DnsClientServerAddress | 55 | dns | 113 | 0.5x |
| netsh wlan show interfaces/networks | 161 | wifi | 43 | 3.7x |
| Get-PnpDevice Bluetooth + Get-Service bthserv | 327 | bluetooth | 146 | 2.2x |
| Win32_SoundDevice + audio services | 22 | audio | 101 | 0.2x |
| Get-Printer + Get-Service Spooler | 25 | printing | 140 | 0.2x |
| Get-Volume + Get-PhysicalDisk + pagefile | 131 | storage | 206 | 0.6x |
| Get-Service | 104 | services | 304 | 0.3x |
| Get-PnpDevice -PresentOnly | 345 | devices | 147 | 2.3x |
| Win32_VideoController + Win32_DesktopMonitor | 42 | display | 473 | 0.1x |
| Win32_Processor/OS + Get-Process | 1200 | performance | 290 | 4.1x |
| Get-MpComputerStatus + Get-NetFirewallProfile | 94 | security | 35 | 2.7x |
| Win32_Battery + powercfg /getactivescheme | 22 | power | 81 | 0.3x |
| Win32_StartupCommand | 23 | startup | 1 | 23.0x |
| w32tm /query /status | 12 | time | 79 | 0.2x |
| Get-ScheduledTask | 652 | task-scheduler | 1 | see note |
| Get-PnpDevice Camera + Get-Service FrameServer | 328 | camera | 191 | 1.7x |
| Get-Service wuauserv,UsoSvc,BITS | 3 | windows-update | 5 | 0.6x |

**Totals: native mechanisms 4127 ms vs a sequential TroubleshooterX sweep of
2602 ms (1.6x), or 661 ms with 8-way concurrency (6.2x; 5.3x without the
non-equivalent `Get-ScheduledTask` row).**

How to read this honestly:

- The native commands only *collect* data. TroubleshooterX modules also
  analyse it, build findings with severity and confidence, attach evidence and
  correlate root causes - so the work is not identical.
- Where a native one-liner is much shallower, the ratio is not a fair "win":
  `Win32_VideoController` does not enumerate every GDI mode, `Win32_SoundDevice`
  does not open Core Audio endpoints, and `Get-Service` does not read each
  service's configuration. Those rows explain why some modules are slower.
- The `task-scheduler` row is **not equivalent**: `Get-ScheduledTask`
  materializes every task object, while the module only checks the service,
  counts task files and reads failures from the event log. Its ratio is not
  meaningful.
- The native side is measured warm, in-process. A cold `powershell -Command`
  adds roughly half a second of process startup to every command.
- Per-module 5x is not physically possible where the native command barely does
  anything (Display's 42 ms WMI query). The 5x+ figure applies to the complete
  sweep with concurrency, which is what the application uses for "Run all".

## 4. Coverage mapping

The list in Windows 11 Settings varies by build and is partly served through the
Get Help app; this is a representative mapping.

| Windows troubleshooter | TroubleshooterX module(s) | Notes |
| --- | --- | --- |
| Network and Internet | `network`, `dns`, `wifi` | adapter, gateway, TCP, DNS servers, resolution, WLAN |
| Bluetooth | `bluetooth` | service, radio, paired devices |
| Audio | `audio` | services, Core Audio endpoints, defaults |
| Camera | `camera` | Frame Server, devices, privacy consent |
| Printer | `printing` | spooler, queues, stuck jobs |
| Windows Update | `windows-update` | services, policy, scan history, restart |
| Power | `power` | battery/AC, scheme, crashes, dumps |
| Keyboard / input devices | `devices` | HID devices with problem codes |
| Devices and Hardware | `devices`, `display` | device tree, graphics, TDR |
| System and Security | `security`, `system-files` | Defender, firewall, UAC, binaries, CBS |
| Maintenance | `task-scheduler`, `services`, `performance` | scheduled tasks, services, load |
| BITS | `services`, `windows-update` | service state included |
| Video Playback / DirectX | `display` | adapters, modes, driver resets |
| Search and Indexing | - | not covered yet |
| Windows Store Apps | - | not covered yet |
| Program Compatibility | - | not covered yet |
| System Restore | - | not covered yet |

## 5. Timing the GUI troubleshooters (protocol)

The Windows troubleshooter timings have **not been measured**. To add them:

1. Use a freshly started Windows session, on AC power, with no other heavy
   application running.
2. Open Settings > System > Troubleshoot > Other troubleshooters.
3. Start a stopwatch when you click **Run**, stop it when the result text
   appears (do not include time spent reading the result).
4. Repeat three times and report the median.
5. Report the Windows build (`winver`), CPU, RAM, and which troubleshooter.

| Windows troubleshooter | Windows median (s) | TroubleshooterX module | TX median (ms) |
| --- | ---: | --- | ---: |
| Network and Internet | not measured | network + dns + wifi | 242 + 113 + 43 |
| Audio | not measured | audio | 101 |
| Bluetooth | not measured | bluetooth | 146 |
| Printer | not measured | printing | 140 |
| Windows Update | not measured | windows-update | 5 |
| Power | not measured | power | 81 |
| Camera | not measured | camera | 191 |
| Devices and Hardware | not measured | devices | 147 |
| System and Security | not measured | security + system-files | 35 + 4 |

## 6. Functional comparison

| Aspect | Windows troubleshooters | TroubleshooterX |
| --- | --- | --- |
| Interaction | GUI wizard, click-through | GUI app or headless engine call |
| Automation / scripting | no supported API | engine, JSON reports, CLI probes |
| Works offline | mostly | yes, by design |
| Evidence for each problem | free text only | structured evidence with IDs |
| Root-cause correlation | no | deterministic dependency graph |
| Reports that can be exported | no | text, Markdown, JSON, HTML |
| History | no | local SQLite |
| Repairs | built-in automatic fixes | explicit approval, state capture, verification |
| Admin requirement shown | sometimes | per finding and per action |
| Extensible | no | plugin manifests (execution restricted) |

## Reproducing

```powershell
# Live sweep of every troubleshooter (release build)
cargo run --release -p tx-diagnostics --example bench_probe -- 3

# One module, five runs
cargo run --release -p tx-diagnostics --example bench_probe -- 5 storage

# Criterion micro-benchmarks (HTML reports in target\criterion)
cargo bench --workspace

# Native Windows cmdlet comparison (writes docs\bench-native.local.md)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-native.ps1 -Iterations 3
```

`scripts/bench.ps1` runs the first and third commands and writes the output to
`docs/bench-results.local.md` (gitignored).

## Caveats

- Network and DNS timings depend on the network path; compare only on the same
  machine and network.
- The `performance` module intentionally waits for a sampling window.
- The sweep was taken on a laptop with other applications running; medians vary
  by roughly 10-30% between runs (Display is the noisiest).
- Parallel sweep numbers are throughput, not per-module latency; a single
  module still takes its own measured time.
- Windows troubleshooter timings are human-driven and will vary far more; that
  is exactly why they are collected manually and reported with their protocol.
