[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$project = Join-Path $root 'src\OpenSidecarEncoder\OpenSidecarNcmDiscoveryRetryTest.vcxproj'
$arguments = @($project, '/t:Rebuild', '/p:Configuration=Release', '/p:Platform=x64',
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $arguments += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
}
$arguments += @('/nologo', '/verbosity:minimal')
& $toolchain.MSBuildPath @arguments
if ($LASTEXITCODE -ne 0) { throw "NCM discovery regression build failed ($LASTEXITCODE)" }
$test = Join-Path $root 'build\x64\Release\OpenSidecarNcmDiscoveryRetryTest.exe'
& $test
if ($LASTEXITCODE -ne 0) { throw "NCM discovery retry regression failed ($LASTEXITCODE)" }
Write-Output "Verified: $test"
