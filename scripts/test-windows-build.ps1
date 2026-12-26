# Offline checks for a native Windows build. Do not install a driver or open a device.
[CmdletBinding()]
param([ValidateSet('Debug', 'Release')][string]$Configuration = 'Release')

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$root = Split-Path $PSScriptRoot -Parent
$bin = Join-Path $root "build/$platform/$Configuration"
$probe = Join-Path $bin 'OpenSidecarNativeProbe.exe'
$trigger = Join-Path (Get-OpenSidecarPackageRoot $root) "usb-trigger/$Configuration/OpenSidecarNativeProbe.exe"
$ui = Join-Path $bin 'OpenSidecarUi.exe'
$hostExe = Join-Path $bin 'OpenSidecarSessionHost.exe'
foreach ($path in $probe, $trigger, $ui, $hostExe) {
    Assert-OpenSidecarBinaryPlatform -Path $path -Platform $platform
    Write-Output "$platform $([IO.Path]::GetFileName($path)) verified"
}
foreach ($check in @(
    '--rdlink-verify-wifi-selftest',
    '--usb-session-resume-selftest',
    '--ncm-notification-self-test',
    '--ncm-ra-self-test',
    '--ncm-neighbor-retry-self-test',
    '--remoted-rsd-self-test',
    '--sidecar-display-init-profile-self-test',
    '--hidrelay-input-bridge-self-test'
)) {
    & $probe $check
    if ($LASTEXITCODE -ne 0) { throw "Probe test failed: $check ($LASTEXITCODE)" }
}
& $trigger --validate-nwpath-stream-profile (Join-Path $root 'profiles/nwpath-stream-profile-control.json')
if ($LASTEXITCODE -ne 0) { throw "USB trigger profile validation failed ($LASTEXITCODE)" }
$process = Start-Process $ui -ArgumentList '--self-test' -Wait -PassThru
if ($process.ExitCode -ne 0) { throw "UI self-test failed ($($process.ExitCode))" }
& (Join-Path $PSScriptRoot 'test-sidecar-connection.ps1')
& (Join-Path $PSScriptRoot 'test-readonly-pnp-inventory.ps1')
Write-Output "Offline $platform Windows checks passed."
