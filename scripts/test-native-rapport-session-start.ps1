[CmdletBinding()]
param([ValidateSet('Debug', 'Release')][string]$Configuration = 'Release')

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain

$project = Join-Path $repo 'src\OpenSidecarEncoder\OpenSidecarRapportSessionStartTest.vcxproj'
$buildArguments = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", '/p:Platform=x64',
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)", '/nologo', '/verbosity:minimal')
if ($toolchain.ForceImportAfterCppTargets) {
    $buildArguments += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
}
& $toolchain.MSBuildPath @buildArguments
if ($LASTEXITCODE -ne 0) { throw "Native Rapport session-start test build failed ($LASTEXITCODE)" }

$testExe = Join-Path $repo "build\x64\$Configuration\OpenSidecarRapportSessionStartTest\OpenSidecarRapportSessionStartTest.exe"
& $testExe
if ($LASTEXITCODE -ne 0) { throw "Native Rapport session-start serializer test failed ($LASTEXITCODE)" }
