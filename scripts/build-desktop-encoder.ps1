[CmdletBinding()]
param([ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$msbuildArgs = @('/t:Build', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)",
    '/nologo', '/verbosity:minimal')
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
foreach ($name in @('OpenSidecarDesktopEncoderTest', 'OpenSidecarDecodeCheck')) {
    & $toolchain.MSBuildPath (Join-Path $root "src\OpenSidecarEncoder\$name.vcxproj") @msbuildArgs
    if ($LASTEXITCODE -ne 0) { throw "$name build failed ($LASTEXITCODE)" }
    Write-Output "Built: $root\build\$Platform\$Configuration\$name.exe"
}
