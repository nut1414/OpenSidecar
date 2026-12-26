[CmdletBinding()]
param(
    [string]$Mode3Capture = 'artifacts/usb-debug/ipad-win-mode3.bin',
    [string]$InitialCapture = 'artifacts/usb-debug/ipad-win-now.bin',
    [ValidateSet('x64', 'ARM64')][string]$Platform,
    [switch]$Synthetic
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform -RequireWdk
if ($toolchain.DriverPlatformToolsets -notcontains 'WindowsKernelModeDriver10.0' -or
    $toolchain.DriverPlatformToolsets -notcontains 'WindowsApplicationForDrivers10.0') {
    throw "The selected Visual Studio installation has no registered WDK 10.0 kernel/application toolsets. Install the matching WDK and register its toolsets; no device or boot settings were changed. Detected: $($toolchain.InstallationPath) / $($toolchain.PlatformToolset) / SDK $($toolchain.WindowsTargetPlatformVersion)."
}
$msbuild = $toolchain.MSBuildPath
foreach ($name in 'OpenSidecarUsb', 'ConfigPlanTest') {
    $args = @((Join-Path $repoRoot "src/OpenSidecarUsb/$name.vcxproj"), '/p:Configuration=Release',
        "/p:Platform=$Platform", "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
    $args += $toolchain.DriverArguments
    if ($toolchain.ForceImportAfterCppTargets) { $args += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)" }
    $args += @('/nologo', '/v:minimal')
    & $msbuild @args
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
$testExe = Join-Path $repoRoot "build/$Platform/usb/ConfigPlanTest.exe"
Invoke-OpenSidecarUsbDescriptorTest -Platform $Platform -TestExe $testExe -Mode3Capture $Mode3Capture `
    -InitialCapture $InitialCapture -Synthetic:$Synthetic
Write-Output 'Kernel component compiled and descriptor checks passed. No driver installed or device changed.'
