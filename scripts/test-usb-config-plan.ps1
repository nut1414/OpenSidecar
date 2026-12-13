[CmdletBinding()]
param(
    [string]$Mode3Capture = 'artifacts/usb-debug/ipad-win-mode3.bin',
    [string]$InitialCapture = 'artifacts/usb-debug/ipad-win-now.bin'
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain

if (![IO.Path]::IsPathRooted($Mode3Capture)) { $Mode3Capture = Join-Path $repoRoot $Mode3Capture }
if (![IO.Path]::IsPathRooted($InitialCapture)) { $InitialCapture = Join-Path $repoRoot $InitialCapture }
foreach ($capture in @($Mode3Capture, $InitialCapture)) {
    if (!(Test-Path -LiteralPath $capture -PathType Leaf)) {
        throw "USB descriptor fixture is missing: $capture"
    }
}

$project = Join-Path $repoRoot 'src/OpenSidecarUsb/ConfigPlanTest.vcxproj'
$args = @($project, '/t:Rebuild', '/p:Configuration=Release', '/p:Platform=x64',
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $args += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this test build.'
}
$args += @('/nologo', '/verbosity:minimal')
& $toolchain.MSBuildPath @args
if ($LASTEXITCODE -ne 0) { throw "USB config-plan test build failed ($LASTEXITCODE)" }

$testExe = Join-Path $repoRoot 'build/usb/ConfigPlanTest.exe'
& $testExe $Mode3Capture $InitialCapture
if ($LASTEXITCODE -ne 0) { throw "USB config-plan fixture test failed ($LASTEXITCODE)" }
Write-Output "USB config-plan tests passed using $($toolchain.PlatformToolset) / SDK $($toolchain.WindowsTargetPlatformVersion). No WDK kernel build or device operation was performed."
