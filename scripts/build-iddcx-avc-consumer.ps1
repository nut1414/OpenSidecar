[CmdletBinding()]
param([ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$solutionDir = $root.TrimEnd('\') + '\'
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $root 'src\OpenSidecarEncoder\OpenSidecarIddCxAvcConsumerTest.vcxproj'
$msbuildArgs = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:SolutionDir=$solutionDir", "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
$msbuildArgs += @('/nologo', '/verbosity:minimal')
& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) { throw "IddCx AVC consumer test build failed ($LASTEXITCODE)" }
Write-Output "Built: $root\build\$Platform\$Configuration\OpenSidecarIddCxAvcConsumerTest.exe"
