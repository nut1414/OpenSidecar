[CmdletBinding()]
param([ValidateSet('Release', 'Debug')][string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$msbuildArgs = @('/t:Build', "/p:Configuration=$Configuration", '/p:Platform=x64',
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
    Write-Output "Built: $root\build\x64\$Configuration\$name.exe"
}
