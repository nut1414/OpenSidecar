#Requires -Version 7.0
<#
.SYNOPSIS
  One-time developer bootstrap: Python venv, native build, offline checks.

.DESCRIPTION
  Does not touch USB hardware, drivers, or credentials. Safe to run from a
  normal PowerShell. Re-running is idempotent.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$PythonExe,
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [ValidateSet('x64', 'ARM64')][string]$Platform
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'python-runtime.ps1')

Write-Host '== Python virtual environment =='
$venv = Join-Path $root '.venv-native-identity'
$venvPython = Join-Path $venv 'Scripts\python.exe'
if (!(Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    $base = Resolve-OpenSidecarPythonExe -RequestedPath $PythonExe
    & $base -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw "python -m venv failed ($LASTEXITCODE)." }
}
if ($Platform -eq 'ARM64' -and (Get-OpenSidecarPlatform) -eq 'ARM64') {
    $architecture = & $venvPython -c 'import sysconfig; print(sysconfig.get_platform())'
    if ($LASTEXITCODE -ne 0 -or $architecture -ne 'win-arm64') {
        throw 'Install CPython for Windows ARM64 and recreate .venv-native-identity with -PythonExe pointing to that interpreter.'
    }
}
& $venvPython -c 'import cryptography' 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Installing cryptography into the local virtual environment...'
    & $venvPython -m pip install --disable-pip-version-check --quiet cryptography
    if ($LASTEXITCODE -ne 0) { throw "pip install cryptography failed ($LASTEXITCODE)." }
}
Write-Host "Python: $venvPython"

if (!$SkipBuild) {
    Write-Host '== Native probe build =='
    & (Join-Path $PSScriptRoot 'build-native-probe.ps1') -Configuration $Configuration -Platform $Platform
    if ($LASTEXITCODE -ne 0) { throw "Native probe build failed ($LASTEXITCODE)." }
    & (Join-Path $PSScriptRoot 'build-native-probe.ps1') -Configuration $Configuration -Platform $Platform -UsbTriggerBuild
    if ($LASTEXITCODE -ne 0) { throw "USB-trigger build failed ($LASTEXITCODE)." }
}

if (!$SkipTests) {
    Write-Host '== Offline self-tests =='
    $probe = Join-Path $root "build\$Platform\$Configuration\OpenSidecarNativeProbe.exe"
    if (!(Test-Path -LiteralPath $probe -PathType Leaf)) {
        throw "Probe not found: $probe. Run without -SkipBuild first."
    }
    Assert-OpenSidecarBinaryPlatform -Path $probe -Platform $Platform
    & $probe --rdlink-verify-wifi-selftest
    if ($LASTEXITCODE -ne 0) { throw "Pair-Verify self-test failed ($LASTEXITCODE)." }
    & $probe --validate-nwpath-stream-profile (Join-Path $root 'profiles\nwpath-stream-profile-control.json')
    if ($LASTEXITCODE -ne 0) { throw "NWPath profile check failed ($LASTEXITCODE)." }

    Write-Host '== Python unit tests =='
    & $venvPython -m unittest discover -s (Join-Path $root 'tools\native-sidecar') -p 'test_*.py'
    if ($LASTEXITCODE -ne 0) { throw "Native-sidecar Python tests failed ($LASTEXITCODE)." }
    & $venvPython -m unittest discover -s (Join-Path $root 'tools\macos-lab') -p 'test_*.py'
    if ($LASTEXITCODE -ne 0) { throw "macOS-lab Python tests failed ($LASTEXITCODE)." }
}

Write-Host ''
Write-Host 'Bootstrap complete. Offline path is ready.'
Write-Host 'Next: docs/macos-identity-capture.md, then docs/usb-runbook.md.'
