#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$InstallDriver, [switch]$ModeOnly)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"

function Find-NativeIpadDisplay {
    $display = Get-OpenSidecarDisplay
    if (!$display -or !$display.AttachedToDesktop -or $display.Primary) { return }
    $native = [OpenSidecar.DisplayInterop]::Modes($display.DeviceName) |
        Where-Object { $_.dmPelsWidth -eq 2732 -and $_.dmPelsHeight -eq 2048 -and $_.dmDisplayFrequency -eq 60 }
    if ($native) { return $display }
}

$display = Find-NativeIpadDisplay
if ($InstallDriver) {
    $package = Join-Path $RepoRoot 'build\native-ipad-package\Release\package'
    # install.ps1 verifies that the catalog is signed by the package's own
    # OpenSidecarDriver.cer. Each builder gets a distinct test certificate, so
    # no shared thumbprint is pinned here.
    & "$PSScriptRoot\install.ps1" -PackagePath $package -VerifyOnly:($null -ne $display)
    if ($LASTEXITCODE -ne 0) { throw 'Display driver installation failed.' }
    if ((Get-Content $StateFile -Raw | ConvertFrom-Json).rebootRequired -eq '1') {
        Write-Warning 'Windows requires a reboot. Save your work, reboot and run start-native-ipad.ps1 again without -InstallDriver.'
        return
    }
    for ($i = 0; $i -lt 15 -and !$display; $i++) {
        Start-Sleep -Seconds 1
        $display = Find-NativeIpadDisplay
    }
}
if (!$display) {
    throw 'No extended secondary OpenSidecar display offering 2732 x 2048. Check Windows Display Settings and the installed driver.'
}
$device = $display.DeviceName
$mode = [OpenSidecar.DisplayInterop]::Current($device)
if ($mode.dmPelsWidth -ne 2732 -or $mode.dmPelsHeight -ne 2048) {
    $result = [OpenSidecar.DisplayInterop]::SetMode($device, 2732, 2048, 60)
    if ($result -ne 0) { throw "Windows rejected the display mode ($result)." }
    Start-Sleep -Seconds 2
    $mode = [OpenSidecar.DisplayInterop]::Current($device)
}
if ($mode.dmPelsWidth -ne 2732 -or $mode.dmPelsHeight -ne 2048) {
    throw "Native resolution verification failed on $device."
}
Write-Host "Verified $device at 2732 x 2048."
if (!$ModeOnly) { & "$PSScriptRoot\run-first-frame-probe-elevated.ps1" -PhysicalDpi }
