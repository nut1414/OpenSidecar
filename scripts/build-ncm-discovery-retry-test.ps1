[CmdletBinding()]
param([ValidateSet('x64', 'ARM64')][string]$Platform)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$project = Join-Path $root 'src\OpenSidecarEncoder\OpenSidecarNcmDiscoveryRetryTest.vcxproj'
$arguments = @($project, '/t:Rebuild', '/p:Configuration=Release', "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $arguments += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
}
$arguments += @('/nologo', '/verbosity:minimal')
& $toolchain.MSBuildPath @arguments
if ($LASTEXITCODE -ne 0) { throw "NCM discovery regression build failed ($LASTEXITCODE)" }
$test = Join-Path $root "build\$Platform\Release\OpenSidecarNcmDiscoveryRetryTest.exe"
& $test
if ($LASTEXITCODE -ne 0) { throw "NCM discovery retry regression failed ($LASTEXITCODE)" }
Write-Output "Verified: $test"
