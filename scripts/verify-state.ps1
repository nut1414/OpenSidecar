<#
.SYNOPSIS
  Checks that OpenSidecar is healthy right now, e.g. after sign-in or reboot (no elevation needed).

.DESCRIPTION
  PASS requires: exactly one OpenSidecar device, started, no problem code; the OpenSidecar display attached to the
  desktop; a driver start (DriverEntry) and MonitorArrival logged after the last boot; and frames received after that
  driver start. -ExpectWidth/-ExpectHeight additionally require that the display kept that resolution.
  -CheckFrames creates a disposable test window to verify new frames, rather than only historical log entries.
#>
[CmdletBinding()]
param([int]$ExpectWidth = 0, [int]$ExpectHeight = 0, [switch]$CheckFrames)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"

$failures = @()
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Output "Last boot: $($boot.ToString('yyyy-MM-dd HH:mm:ss'))"

$status = Invoke-OpenSidecarCtl -Ctl (Find-Ctl) -Arguments 'status'
$status.Output | ForEach-Object { Write-Output "  status: $_" }
if ($status.ExitCode -ne 0) { $failures += 'device not exactly one / not started / has a problem code' }

$display = Get-OpenSidecarDisplay
if (!$display) {
    $failures += 'no OpenSidecar display adapter'
} else {
    $mode = [OpenSidecar.DisplayInterop]::Current($display.DeviceName)
    Write-Output ('Display {0}: attached={1} mode={2}x{3}@{4} at ({5},{6}) monitor={7}' -f $display.DeviceName,
        $display.AttachedToDesktop, $mode.dmPelsWidth, $mode.dmPelsHeight, $mode.dmDisplayFrequency, $mode.dmPositionX,
        $mode.dmPositionY, ($display.MonitorNames -join ', '))
    if (!$display.AttachedToDesktop) { $failures += 'OpenSidecar display not extended' }
    if ($ExpectWidth -and ($mode.dmPelsWidth -ne $ExpectWidth -or $mode.dmPelsHeight -ne $ExpectHeight)) {
        $failures += "resolution not kept (expected ${ExpectWidth}x${ExpectHeight})"
    }
}

$lines = if (Test-Path $DriverLog) { @(Get-Content $DriverLog) } else { @() }
function Get-LineTime([string]$Line) {
    [datetime]::ParseExact($Line.Substring(0, 23), 'yyyy-MM-dd HH:mm:ss.fff', $null)
}
$entryIndex = -1
for ($i = $lines.Count - 1; $i -ge 0; $i--) { if ($lines[$i] -match ' DriverEntry ') { $entryIndex = $i; break } }
if ($entryIndex -lt 0) {
    $failures += 'no DriverEntry in the driver log'
} else {
    $entryTime = Get-LineTime $lines[$entryIndex]
    $after = $lines[$entryIndex..($lines.Count - 1)]
    Write-Output "Last driver start: $($lines[$entryIndex])"
    if ($entryTime -lt $boot) { $failures += 'driver has not logged a start since the last boot' }
    if (!($after -match ' MonitorArrival ')) { $failures += 'no MonitorArrival after the last driver start' }
    $frames = @($after | Where-Object { $_ -match ' (FirstFrame|FrameStats) ' })
    if (!$frames) { $failures += 'no frames after the last driver start' } else { Write-Output "Last frame line: $($frames[-1])" }
    $errors = @($after | Where-Object { $_ -match ' ERROR ' })
    Write-Output "ERROR lines since driver start: $($errors.Count)"
    if ($errors.Count) { $failures += 'driver logged errors since its latest start' }
    $errors | Select-Object -First 5 | ForEach-Object { Write-Output "  $_" }
}

if ($CheckFrames -and !$failures) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\test-window-move.ps1" -Seconds 5
    if ($LASTEXITCODE -ne 0) { $failures += 'fresh frame check failed during generated desktop activity' }
}
if ($failures) { Write-Output "RESULT: FAIL - $($failures -join '; ')"; exit 1 }
Write-Output 'RESULT: PASS - device started, display extended, startup and frame history verified.'
if (!$CheckFrames) { Write-Output 'Live frame production was not tested; use -CheckFrames to generate activity and verify fresh frames.' }
exit 0
