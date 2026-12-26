[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OpenSslCryptoDll,
    [ValidateSet('x64', 'ARM64')][string]$Platform
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild -Platform $Platform
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }
$cryptoDll = Resolve-OpenSidecarCryptoDll -Platform $Platform -Configuration $Configuration -Path $OpenSslCryptoDll -Required
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $root 'src\OpenSidecarEncoder\OpenSidecarLiveAvcTest.vcxproj'
$msbuildArgs = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
$msbuildArgs += @('/nologo', '/verbosity:minimal')
& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }
$outputDirectory = Join-Path $root "build\$Platform\$Configuration"
$destinationDll = Join-Path $outputDirectory $cryptoDll.Name
if ([IO.Path]::GetFullPath($cryptoDll.FullName) -ine [IO.Path]::GetFullPath($destinationDll)) {
    Copy-Item -LiteralPath $cryptoDll.FullName -Destination $destinationDll -Force
}
Write-Output "Built: $root\build\$Platform\$Configuration\OpenSidecarLiveAvcTest.exe"
