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
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform

$project = Join-Path $repoRoot 'src/OpenSidecarUsb/ConfigPlanTest.vcxproj'
$args = @($project, '/t:Rebuild', '/p:Configuration=Release', "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $args += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this test build.'
}
$args += @('/nologo', '/verbosity:minimal')
& $toolchain.MSBuildPath @args
if ($LASTEXITCODE -ne 0) { throw "USB config-plan test build failed ($LASTEXITCODE)" }

$testExe = Join-Path $repoRoot "build/$Platform/usb/ConfigPlanTest.exe"
Invoke-OpenSidecarUsbDescriptorTest -Platform $Platform -TestExe $testExe -Mode3Capture $Mode3Capture `
    -InitialCapture $InitialCapture -Synthetic:$Synthetic
Write-Output "USB config-plan tests passed using $($toolchain.PlatformToolset) / SDK $($toolchain.WindowsTargetPlatformVersion). No WDK kernel build or device operation was performed."
