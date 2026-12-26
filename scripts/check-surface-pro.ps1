#Requires -Version 5.1
# Local readiness report. No elevation, pairing, capture or system changes.
[CmdletBinding()]
param(
    [ValidateSet('Auto','Hardware','Software')][string]$Mode = 'Auto',
    [string]$FfmpegPath = $env:OPENSIDECAR_FFMPEG_PATH
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
. (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
. (Join-Path $PSScriptRoot 'sidecar-connection.ps1')
$platform = Get-OpenSidecarPlatform
if ($platform -ne 'ARM64' -or $env:OS -ne 'Windows_NT') {
    throw 'Run this check on Windows 11 ARM64. Use test-video-encoder.ps1 for other Windows hosts.'
}
$root = Split-Path $PSScriptRoot -Parent
$inputs = Get-SidecarSessionInputs -RepoRoot $root
$build = Get-OpenSidecarPackageRoot $root
$video = & (Join-Path $PSScriptRoot 'test-video-encoder.ps1') -Mode $Mode -FfmpegPath $FfmpegPath
$usb = $null
if (Test-Path -LiteralPath (Join-Path $build 'usb-diagnostic-package')) {
    $usb = Test-UsbDiagnosticPackage -RepoRoot $root
}
$display = Join-Path $build 'package/Release'
$displayPresent = Test-Path -LiteralPath $display -PathType Container
if ($displayPresent) { Assert-OpenSidecarDisplayPackage -PackagePath $display }
$boot = $null
try {
    $boot = Get-UsbDriverEnvironment
} catch {
    Write-Warning 'Cannot read the boot policy or USB inventory. Check the driver environment separately before using USB.'
}
if ($boot -and !$boot.TestDriverBootReady) {
    Write-Warning 'Current boot policy blocks the diagnostic USB driver. Video tests still work. Stop before driver setup.'
}
$model = Get-ItemPropertyValue 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -Name SystemProductName -ErrorAction SilentlyContinue
$cpu = Get-ItemPropertyValue 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name ProcessorNameString -ErrorAction SilentlyContinue
[pscustomobject]@{
    Platform = $platform
    Model = $model
    Processor = $cpu
    Encoder = $video.encoder
    QualcommRegistered = $video.qualcomm_registered
    QualcommEncoded = $video.qualcomm_encoded
    HardwareError = $video.hardware_error
    UsbPackageVerified = [bool]$usb
    DisplayPackageArm64 = $displayPresent
    SecureBoot = $boot.SecureBoot
    TestDriverBootReady = $boot.TestDriverBootReady
    SupportedIpadsConnected = $boot.ExactIpadCount
    PythonEnvironmentPresent = Test-Path -LiteralPath (Join-Path $root '.venv-native-identity/Scripts/python.exe')
    ImportedMacIdentityPresent = $inputs.ImportedMacIdentityPresent
    NativePairingPresent = $inputs.NativePairingPresent
    DisplayProfilePresent = $inputs.DisplayProfilePresent
}
