[CmdletBinding()]
param(
    [string]$OpenSslCryptoDll,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repo = Split-Path $PSScriptRoot -Parent
$dllItem = Resolve-OpenSidecarCryptoDll -Platform $Platform -Configuration $Configuration -Path $OpenSslCryptoDll -Required
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $repo 'src\OpenSidecarEncoder\OpenSidecarCompanionSrpTest.vcxproj'
& (Join-Path $PSScriptRoot 'build-libsodium.ps1') -Platform $Platform
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }
$buildArguments = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)", '/nologo', '/verbosity:minimal')
if ($toolchain.ForceImportAfterCppTargets) {
    $buildArguments += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
}
& $msbuild @buildArguments
if ($LASTEXITCODE -ne 0) { throw "Native SRP test build failed ($LASTEXITCODE)" }

$testDirectory = Join-Path $repo "build\$Platform\$Configuration\OpenSidecarCompanionSrpTest"
$outputDll = Join-Path $testDirectory $dllItem.Name
if (-not [string]::Equals([System.IO.Path]::GetFullPath($dllItem.FullName),
        [System.IO.Path]::GetFullPath($outputDll), [System.StringComparison]::OrdinalIgnoreCase)) {
    Copy-Item -LiteralPath $dllItem.FullName -Destination $outputDll -Force
}
$testExe = Join-Path $testDirectory 'OpenSidecarCompanionSrpTest.exe'
& $testExe
if ($LASTEXITCODE -ne 0) { throw "Native SRP synthetic test failed ($LASTEXITCODE)" }
