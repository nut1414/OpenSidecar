[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }

. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$project = Join-Path $root 'src\OpenSidecarSessionHost\OpenSidecarSessionHost.vcxproj'
$msbuildArgs = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", '/p:Platform=x64',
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
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root "build\x64\$Configuration" }
Write-Output "Built: $(Join-Path $OutputDirectory 'OpenSidecarSessionHost.exe')"
