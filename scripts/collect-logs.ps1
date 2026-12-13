<#
.SYNOPSIS
  Collects OpenSidecar diagnostics into one zip file.

.DESCRIPTION
  Always collected (no elevation needed): the driver text logs from %ProgramData%\OpenSidecar\Logs, install state,
  OpenSidecarCtl status, PnP state of the OpenSidecar device and all monitors, the Windows display configuration and
  the OpenSidecar mode list, the tail of setupapi.dev.log, and relevant System / UMDF event log entries.

  -TraceSeconds N (elevated) also records an ETW trace of the "OpenSidecar.Driver" TraceLogging provider at verbose
  level for N seconds, which includes one "Frame" event per acquired frame, and decodes it to CSV. Generate desktop
  activity on the virtual display while it runs.

  Prints a short summary (errors, last mode commit, last frame statistics) and the zip path.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3600)][int]$TraceSeconds = 0,
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"

if (!$OutputDirectory) { $OutputDirectory = Join-Path $RepoRoot 'artifacts\logs' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$work = Join-Path $OutputDirectory "opensidecar-logs-$stamp"
New-Item -ItemType Directory -Force $work | Out-Null

function Save-Text([string]$Name, [scriptblock]$Block) {
    try {
        & $Block 2>&1 | Out-String -Width 400 | Set-Content -Encoding UTF8 (Join-Path $work $Name)
    } catch {
        "FAILED: $_" | Set-Content -Encoding UTF8 (Join-Path $work $Name)
    }
}

# Optional ETW capture first, so the rest of the collection does not delay it.
if ($TraceSeconds -gt 0) {
    Assert-Administrator
    $etl = Join-Path $work 'OpenSidecarDriver.etl'
    $session = "OpenSidecarTrace$stamp"
    & logman.exe start $session -p $EtwProviderGuid 0xffffffffffffffff 0xff -o $etl -ets | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "logman start failed ($LASTEXITCODE)" }
    Write-Output "Recording ETW trace for $TraceSeconds s; use the virtual display now..."
    Start-Sleep -Seconds $TraceSeconds
    & logman.exe stop $session -ets | Out-Null
    & tracerpt.exe $etl -o (Join-Path $work 'OpenSidecarDriver-etw.csv') -of CSV -y | Out-Null
    Save-Text 'OpenSidecarDriver-etw-events.txt' {
        Get-WinEvent -Path $etl -Oldest -ErrorAction SilentlyContinue |
            ForEach-Object { '{0:o} {1} {2}' -f $_.TimeCreated, $_.Id, (($_.Properties | ForEach-Object { $_.Value }) -join ' | ') }
    }
}

foreach ($file in 'OpenSidecarDriver.log', 'OpenSidecarDriver.1.log') {
    $path = Join-Path $LogRoot $file
    if (Test-Path $path) { Copy-Item $path $work }
}
if (Test-Path $StateFile) { Copy-Item $StateFile $work }

Save-Text 'ctl-status.txt' { & (Find-Ctl) status; "exit=$LASTEXITCODE" }
Save-Text 'pnp-devices.txt' {
    Get-PnpDevice -Class Display, Monitor -ErrorAction SilentlyContinue |
        Format-Table -AutoSize Status, Class, FriendlyName, InstanceId, Problem
    Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains $HardwareId } | ForEach-Object {
        "== Properties of $($_.InstanceId)"
        Get-PnpDeviceProperty -InstanceId $_.InstanceId -ErrorAction SilentlyContinue |
            Where-Object { $_.Data -ne $null } | Format-Table -AutoSize KeyName, Data
    }
}
Save-Text 'pnputil-device.txt' { & pnputil.exe /enum-devices /class Display /drivers }
Save-Text 'displays.txt' {
    '== Display configuration'
    Get-DisplaySummary | Format-Table -AutoSize
    $display = Get-OpenSidecarDisplay
    if ($display) {
        "== Modes offered by Windows for $($display.DeviceName) (OpenSidecar)"
        [OpenSidecar.DisplayInterop]::Modes($display.DeviceName) |
            ForEach-Object { '{0}x{1} @ {2} Hz, {3} bpp' -f $_.dmPelsWidth, $_.dmPelsHeight, $_.dmDisplayFrequency, $_.dmBitsPerPel } |
            Sort-Object -Unique
    } else {
        '== No OpenSidecar display adapter found'
    }
    '== WMI monitor IDs'
    Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | ForEach-Object {
        $name = -join ($_.UserFriendlyName | Where-Object { $_ } | ForEach-Object { [char]$_ })
        $serial = -join ($_.SerialNumberID | Where-Object { $_ } | ForEach-Object { [char]$_ })
        '{0}  name="{1}" serial="{2}" active={3}' -f $_.InstanceName, $name, $serial, $_.Active
    }
}
Save-Text 'setupapi.dev.tail.log' { Get-Content (Join-Path $env:windir 'INF\setupapi.dev.log') -Tail 4000 }
Save-Text 'eventlog-system.txt' {
    $providers = 'Microsoft-Windows-Kernel-PnP', 'Microsoft-Windows-DriverFrameworks-UserMode', 'Microsoft-Windows-UserPnp', 'Display', 'Microsoft-Windows-Kernel-Power'
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $providers; StartTime = (Get-Date).AddDays(-2) } -ErrorAction SilentlyContinue |
        Format-List TimeCreated, ProviderName, Id, LevelDisplayName, Message
}
Save-Text 'eventlog-umdf.txt' {
    Get-WinEvent -LogName 'Microsoft-Windows-DriverFrameworks-UserMode/Operational' -MaxEvents 500 -ErrorAction SilentlyContinue |
        Format-List TimeCreated, Id, LevelDisplayName, Message
}
Save-Text 'system.txt' {
    Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, BuildNumber, LastBootUpTime
    Get-CimInstance Win32_VideoController | Format-List Name, DriverVersion, Status
    & git.exe -C $RepoRoot log -1 --format='commit %H %s' 2>$null
}

$zip = "$work.zip"
Compress-Archive -Path (Join-Path $work '*') -DestinationPath $zip -Force
Remove-Item -Recurse -Force $work

Write-Output "== Summary"
if (Test-Path $DriverLog) {
    $lines = Get-Content $DriverLog
    Write-Output ("Driver log: {0} lines, {1} ERROR, {2} WARN" -f $lines.Count,
        @($lines | Select-String ' ERROR ').Count, @($lines | Select-String ' WARN  ').Count)
    foreach ($event in 'DriverEntry', 'MonitorArrival', 'CommitModes', 'FirstFrame', 'FrameStats ', ' ERROR ') {
        $last = $lines | Select-String -SimpleMatch $event | Select-Object -Last 1
        if ($last) { Write-Output "  last $($event.Trim()): $($last.Line)" }
    }
} else {
    Write-Output "Driver log not found at $DriverLog"
}
Write-Output "Diagnostics: $zip"
