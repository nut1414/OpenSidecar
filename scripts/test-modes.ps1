<#
.SYNOPSIS
  Automated GREEN mode test: checks the mode list and switches the OpenSidecar display through every required mode.

.DESCRIPTION
  Uses the same Win32 path as Display Settings (EnumDisplaySettingsEx / ChangeDisplaySettingsEx with
  CDS_UPDATEREGISTRY). For each mode it verifies that:
    * Windows reports the new current mode for the OpenSidecar display,
    * the driver logged a CommitModes line with that mode,
    * the driver received frames of that size (FirstFrame / FrameStats / FrameFormatChange lines).
  The original mode is restored at the end. The virtual display must be extended (attached to the desktop).
  No elevation needed.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 100)][int]$Cycles = 1,
    [ValidateRange(1, 60)][int]$SettleSeconds = 4
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"

$required = @(
    @{ W = 1280; H = 720 }, @{ W = 1920; H = 1080 }, @{ W = 1920; H = 1200 }, @{ W = 2048; H = 1536 }, @{ W = 2560; H = 1440 }
    @{ W = 2732; H = 2048 }
)

$display = Get-OpenSidecarDisplay
if (!$display) { Write-Output 'RESULT: FAIL - no OpenSidecar display adapter. Is the driver installed?'; exit 1 }
if (!$display.AttachedToDesktop) {
    Write-Output "RESULT: FAIL - $($display.DeviceName) is not part of the desktop. Extend the desktop onto it first."
    exit 1
}
Write-Output "OpenSidecar display: $($display.DeviceName), monitor(s): $($display.MonitorNames -join ', ')"

$offered = [OpenSidecar.DisplayInterop]::Modes($display.DeviceName) |
    ForEach-Object { '{0}x{1}@{2}' -f $_.dmPelsWidth, $_.dmPelsHeight, $_.dmDisplayFrequency } | Sort-Object -Unique
Write-Output "Modes offered by Windows: $($offered -join ', ')"

$failures = 0
foreach ($mode in $required) {
    $key = '{0}x{1}@60' -f $mode.W, $mode.H
    if ($offered -notcontains $key) { $failures++; Write-Output "  MISSING mode $key" }
}

$original = [OpenSidecar.DisplayInterop]::Current($display.DeviceName)
Write-Output ('Original mode: {0}x{1}@{2}' -f $original.dmPelsWidth, $original.dmPelsHeight, $original.dmDisplayFrequency)

function Get-LogLineCount { if (Test-Path $DriverLog) { @(Get-Content $DriverLog).Count } else { 0 } }

try {
for ($cycle = 1; $cycle -le $Cycles; $cycle++) {
    foreach ($mode in $required) {
        $before = Get-LogLineCount
        $result = [OpenSidecar.DisplayInterop]::SetMode($display.DeviceName, $mode.W, $mode.H, 60)
        Start-Sleep -Seconds $SettleSeconds

        $current = [OpenSidecar.DisplayInterop]::Current($display.DeviceName)
        $newLines = @(Get-Content $DriverLog -ErrorAction SilentlyContinue | Select-Object -Skip $before)
        $sizeText = '{0}x{1}' -f $mode.W, $mode.H
        $commit = @($newLines | Where-Object { $_ -match 'CommitModes' -and $_ -match "$sizeText @ 60\.000 Hz" }).Count -gt 0
        $frames = @($newLines | Where-Object { $_ -match '(FirstFrame|FrameStats|FrameFormatChange)' -and $_ -match "size=$sizeText|-> $sizeText" }).Count -gt 0
        $osOk = $current -and $current.dmPelsWidth -eq $mode.W -and $current.dmPelsHeight -eq $mode.H -and $current.dmDisplayFrequency -eq 60
        $ok = ($result -eq 0) -and $osOk -and $commit -and $frames
        if (!$ok) { $failures++ }
        Write-Output ('  [cycle {0}] {1}@60: ChangeDisplaySettingsEx={2} osCurrent={3}x{4}@{5} driverCommit={6} framesAtSize={7} -> {8}' -f
            $cycle, $sizeText, $result, $current.dmPelsWidth, $current.dmPelsHeight, $current.dmDisplayFrequency,
            $commit, $frames, $(if ($ok) { 'OK' } else { 'FAIL' }))
    }
}

} finally {
$restore = [OpenSidecar.DisplayInterop]::SetMode($display.DeviceName, $original.dmPelsWidth, $original.dmPelsHeight, $original.dmDisplayFrequency)
Write-Output "Restored original mode (ChangeDisplaySettingsEx=$restore)"
if ($restore -ne 0) { $failures++; Write-Output 'FAIL - original display mode could not be restored.' }
}

if ($failures) { Write-Output "RESULT: FAIL - $failures check(s) failed."; exit 1 }
Write-Output "RESULT: PASS - all $($required.Count) required modes offered and switched $Cycles time(s) with driver commit and frames at each size."
exit 0
