[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OutputDirectory,
    [ValidateSet('x64', 'ARM64')][string]$Platform
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent

$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild -Platform $Platform
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }

$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$project = Join-Path $root 'src\OpenSidecarSessionHost\OpenSidecarSessionHost.vcxproj'
$msbuildArgs = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
$msbuildArgs += @('/nologo', '/verbosity:minimal')
if ($OutputDirectory) {
    $OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
    $msbuildArgs += "/p:OutDir=$($OutputDirectory.TrimEnd('\'))\"
}
& $toolchain.MSBuildPath @msbuildArgs
if ($LASTEXITCODE -ne 0) { throw "SessionHost build failed ($LASTEXITCODE)" }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root "build\$Platform\$Configuration" }
Write-Output "Built: $(Join-Path $OutputDirectory 'OpenSidecarSessionHost.exe')"
