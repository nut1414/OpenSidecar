[CmdletBinding()]
param([ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repo = Split-Path $PSScriptRoot -Parent
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform

$project = Join-Path $repo 'src\OpenSidecarEncoder\OpenSidecarRapportSessionStartTest.vcxproj'
$buildArguments = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)", '/nologo', '/verbosity:minimal')
if ($toolchain.ForceImportAfterCppTargets) {
    $buildArguments += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
}
& $toolchain.MSBuildPath @buildArguments
if ($LASTEXITCODE -ne 0) { throw "Native Rapport session-start test build failed ($LASTEXITCODE)" }

$testExe = Join-Path $repo "build\$Platform\$Configuration\OpenSidecarRapportSessionStartTest\OpenSidecarRapportSessionStartTest.exe"
& $testExe
if ($LASTEXITCODE -ne 0) { throw "Native Rapport session-start serializer test failed ($LASTEXITCODE)" }
