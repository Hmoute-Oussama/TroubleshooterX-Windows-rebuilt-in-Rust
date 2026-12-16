# Compares TroubleshooterX modules with the native Windows diagnostic cmdlets
# on the same PC.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-native.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-native.ps1 -Iterations 5
#
# The native side is measured in-process (warm), which is the fair analogue of
# the in-process Win32 calls used by TroubleshooterX. A cold PowerShell process
# adds roughly half a second of startup on top of every command.
#
# Native cmdlets only *collect* data; they do not correlate it or produce
# findings. The table compares data-gathering cost, not the full diagnosis.

param(
    [int]$Iterations = 3,
    [string]$Output = 'docs\bench-native.local.md'
)

$ErrorActionPreference = 'Stop'
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $cargoPath = Join-Path $env:USERPROFILE '.cargo\bin'
    if (Test-Path (Join-Path $cargoPath 'cargo.exe')) {
        $env:PATH = "$cargoPath;$env:PATH"
    } else {
        throw 'cargo was not found on PATH or in %USERPROFILE%\.cargo\bin'
    }
}
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    $cases = @(
        @{ Module = 'network'; Name = 'Get-NetIPConfiguration + Test-NetConnection'; Block = { $null = Get-NetIPConfiguration; $null = Test-NetConnection -ComputerName 1.1.1.1 -Port 53 -InformationLevel Quiet -WarningAction SilentlyContinue } },
        @{ Module = 'dns'; Name = 'Resolve-DnsName + Get-DnsClientServerAddress'; Block = { $null = Resolve-DnsName www.msftconnecttest.com -ErrorAction SilentlyContinue; $null = Get-DnsClientServerAddress } },
        @{ Module = 'wifi'; Name = 'netsh wlan show interfaces/networks'; Block = { $null = netsh wlan show interfaces; $null = netsh wlan show networks } },
        @{ Module = 'bluetooth'; Name = 'Get-PnpDevice Bluetooth + Get-Service bthserv'; Block = { $null = Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue; $null = Get-Service bthserv -ErrorAction SilentlyContinue } },
        @{ Module = 'audio'; Name = 'Win32_SoundDevice + audio services'; Block = { $null = Get-CimInstance Win32_SoundDevice; $null = Get-Service Audiosrv, AudioEndpointBuilder -ErrorAction SilentlyContinue } },
        @{ Module = 'printing'; Name = 'Get-Printer + Get-Service Spooler'; Block = { $null = Get-Printer -ErrorAction SilentlyContinue; $null = Get-Service Spooler } },
        @{ Module = 'storage'; Name = 'Get-Volume + Get-PhysicalDisk + pagefile'; Block = { $null = Get-Volume; $null = Get-PhysicalDisk; $null = Get-CimInstance Win32_PageFileUsage } },
        @{ Module = 'services'; Name = 'Get-Service'; Block = { $null = Get-Service } },
        @{ Module = 'devices'; Name = 'Get-PnpDevice -PresentOnly'; Block = { $null = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue } },
        @{ Module = 'display'; Name = 'Win32_VideoController + Win32_DesktopMonitor'; Block = { $null = Get-CimInstance Win32_VideoController; $null = Get-CimInstance Win32_DesktopMonitor } },
        @{ Module = 'performance'; Name = 'Win32_Processor/OS + Get-Process'; Block = { $null = Get-CimInstance Win32_Processor; $null = Get-CimInstance Win32_OperatingSystem; $null = Get-Process } },
        @{ Module = 'security'; Name = 'Get-MpComputerStatus + Get-NetFirewallProfile'; Block = { $null = Get-MpComputerStatus -ErrorAction SilentlyContinue; $null = Get-NetFirewallProfile -ErrorAction SilentlyContinue } },
        @{ Module = 'power'; Name = 'Win32_Battery + powercfg /getactivescheme'; Block = { $null = Get-CimInstance Win32_Battery; $null = powercfg /getactivescheme } },
        @{ Module = 'startup'; Name = 'Win32_StartupCommand'; Block = { $null = Get-CimInstance Win32_StartupCommand } },
        @{ Module = 'time'; Name = 'w32tm /query /status'; Block = { $null = w32tm /query /status 2>$null } },
        @{ Module = 'task-scheduler'; Name = 'Get-ScheduledTask'; Block = { $null = Get-ScheduledTask -ErrorAction SilentlyContinue } },
        @{ Module = 'camera'; Name = 'Get-PnpDevice Camera + Get-Service FrameServer'; Block = { $null = Get-PnpDevice -Class Camera -ErrorAction SilentlyContinue; $null = Get-Service FrameServer -ErrorAction SilentlyContinue } },
        @{ Module = 'windows-update'; Name = 'Get-Service wuauserv,UsoSvc,BITS'; Block = { $null = Get-Service wuauserv, UsoSvc, BITS } }
    )

    function Get-Median([double[]]$Values) {
        if ($Values.Count -eq 0) { return 0 }
        $sorted = $Values | Sort-Object
        return $sorted[[int]($sorted.Count / 2)]
    }

    Write-Host "Measuring native mechanisms ($Iterations runs each)..." -ForegroundColor Cyan
    $native = @{}
    foreach ($case in $cases) {
        # Warm-up so module autoloading is not part of the measurement.
        $null = & $case.Block
        $times = @()
        for ($i = 0; $i -lt $Iterations; $i++) {
            $elapsed = Measure-Command { $null = & $case.Block }
            $times += $elapsed.TotalMilliseconds
        }
        $native[$case.Module] = [pscustomobject]@{
            Name = $case.Name
            Median = Get-Median $times
        }
        Write-Host ("  {0,-16} {1,8:N0} ms  {2}" -f $case.Module, $native[$case.Module].Median, $case.Name)
    }

    Write-Host "Measuring TroubleshooterX modules..." -ForegroundColor Cyan
    $probe = (cargo run -q --release -p tx-diagnostics --example bench_probe -- $Iterations 2>&1 | Out-String)
    $ours = @{}
    foreach ($line in ($probe -split "`n")) {
        if ($line -match '^\|\s*([a-z][a-z0-9\-]+)\s*\|\s*(\d+)[^|]*\|[^|]*\|\s*(\d+)\s*\|') {
            $ours[$matches[1]] = [int]$matches[3]
        }
    }

    $rows = @()
    $rows += '| Native Windows mechanism | Windows (ms) | TroubleshooterX module | TX (ms) | Ratio |'
    $rows += '| --- | ---: | --- | ---: | ---: |'
    foreach ($module in ($cases | ForEach-Object { $_.Module })) {
        $nativeMs = [math]::Round($native[$module].Median, 0)
        $ourMs = if ($ours.ContainsKey($module)) { $ours[$module] } else { 'n/a' }
        $ratio = if ($ours.ContainsKey($module) -and $ours[$module] -gt 0) {
            '{0:N1}x' -f ($nativeMs / $ours[$module])
        } elseif ($ours.ContainsKey($module)) {
            'faster'
        } else {
            'n/a'
        }
        $rows += "| $($native[$module].Name) | $nativeMs | $module | $ourMs | $ratio |"
    }

    $header = @(
        '# Native Windows comparison',
        '',
        "- Date: $(Get-Date -Format o)",
        "- Iterations: $Iterations (median)",
        "- Host: $env:COMPUTERNAME",
        '',
        'Native PowerShell/cmdlet mechanisms measured in-process against the same',
        'TroubleshooterX modules on the same PC. Native commands only gather data;',
        'they do not correlate findings or verify repairs.',
        ''
    )
    $all = $header + $rows
    New-Item -ItemType Directory -Force (Split-Path $Output -Parent) | Out-Null
    $all | Set-Content -Path $Output -Encoding utf8
    $rows | ForEach-Object { Write-Host $_ }
    Write-Host "`nWrote $Output"
}
finally {
    Pop-Location
}
