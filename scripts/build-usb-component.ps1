[CmdletBinding()]
param(
    [string]$Mode3Capture = 'artifacts/usb-debug/ipad-win-mode3.bin',
    [string]$InitialCapture = 'artifacts/usb-debug/ipad-win-now.bin'
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
if ($toolchain.DriverPlatformToolsets -notcontains 'WindowsKernelModeDriver10.0' -or
    $toolchain.DriverPlatformToolsets -notcontains 'WindowsApplicationForDrivers10.0') {
    throw "The selected Visual Studio installation has no registered WDK 10.0 kernel/application toolsets. Install the matching WDK and register its toolsets; no device or boot settings were changed. Detected: $($toolchain.InstallationPath) / $($toolchain.PlatformToolset) / SDK $($toolchain.WindowsTargetPlatformVersion)."
}
$msbuild = $toolchain.MSBuildPath
foreach ($name in 'OpenSidecarUsb', 'ConfigPlanTest') {
    $args = @((Join-Path $repoRoot "src/OpenSidecarUsb/$name.vcxproj"), '/p:Configuration=Release',
        '/p:Platform=x64', "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
    if ($toolchain.ForceImportAfterCppTargets) { $args += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)" }
    $args += @('/nologo', '/v:minimal')
    & $msbuild @args
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
if (![IO.Path]::IsPathRooted($Mode3Capture)) { $Mode3Capture = Join-Path $repoRoot $Mode3Capture }
if (![IO.Path]::IsPathRooted($InitialCapture)) { $InitialCapture = Join-Path $repoRoot $InitialCapture }
if (!(Test-Path -LiteralPath $Mode3Capture) -or !(Test-Path -LiteralPath $InitialCapture)) {
    throw 'Build passed; descriptor fixture tests require both locally captured USB blobs'
}
& (Join-Path $repoRoot 'build/usb/ConfigPlanTest.exe') $Mode3Capture $InitialCapture
if ($LASTEXITCODE -ne 0) { throw 'Configuration descriptor tests failed' }
Write-Output 'Kernel component compiled and descriptor checks passed. No driver installed or device changed.'
