# Runs the live troubleshooter sweep and the Criterion micro-benchmarks and
# writes the raw output to docs\bench-results.local.md (gitignored).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench.ps1 -Iterations 5

param([int]$Iterations = 3)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    $output = Join-Path $root 'docs\bench-results.local.md'
    $lines = @()
    $lines += "# Benchmark run"
    $lines += ""
    $lines += "- Date: $(Get-Date -Format o)"
    $lines += "- Host: $env:COMPUTERNAME"
    $lines += "- Iterations: $Iterations"
    $lines += ""
    $lines += "## Live troubleshooter sweep"
    $lines += ""
    $lines += (cargo run --release -p tx-diagnostics --example bench_probe -- $Iterations 2>&1 | Out-String)
    $lines += ""
    $lines += "## Criterion micro-benchmarks"
    $lines += ""
    $lines += (cargo bench --workspace 2>&1 | Out-String)

    New-Item -ItemType Directory -Force (Split-Path $output -Parent) | Out-Null
    $lines | Set-Content -Path $output -Encoding utf8
    Write-Host "Wrote $output"
}
finally {
    Pop-Location
}
