[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OpenSslCryptoDll,
    [switch]$UsbTriggerBuild,
    [ValidateSet('x64', 'ARM64')][string]$Platform
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$outputDirectory = Join-Path $root "build\$Platform\$Configuration"
if ($UsbTriggerBuild) { $outputDirectory = Join-Path (Get-OpenSidecarPackageRoot $root $Platform) "usb-trigger\$Configuration" }
$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild -Platform $Platform
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }
$cryptoDll = Resolve-OpenSidecarCryptoDll -Platform $Platform -Configuration $Configuration -Path $OpenSslCryptoDll
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $root 'src\OpenSidecarNativeProbe\OpenSidecarNativeProbe.vcxproj'
$msbuildArgs = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
if ($UsbTriggerBuild) {
    $intermediate = Join-Path $root "build\obj\OpenSidecarUsbTrigger\$Platform\$Configuration"
    $msbuildArgs += @("/p:OutDir=$outputDirectory\", "/p:IntDir=$intermediate\")
}
$msbuildArgs += @('/nologo', '/verbosity:minimal')
& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) { throw "Native probe build failed ($LASTEXITCODE)" }
Assert-OpenSidecarBinaryPlatform -Path (Join-Path $outputDirectory 'OpenSidecarNativeProbe.exe') -Platform $Platform
if ($cryptoDll) {
    $destinationDll = Join-Path $outputDirectory $cryptoDll.Name
    if ([IO.Path]::GetFullPath($cryptoDll.FullName) -ine [IO.Path]::GetFullPath($destinationDll)) {
        Copy-Item -LiteralPath $cryptoDll.FullName -Destination $destinationDll -Force
    }
}
Write-Output "Built: $outputDirectory\OpenSidecarNativeProbe.exe"
if (-not $cryptoDll) {
    Write-Warning 'Discovery works without OpenSSL. Auth-8 Pair-Setup requires -OpenSslCryptoDll; the probe fails closed before USB requests when the runtime is absent.'
}
