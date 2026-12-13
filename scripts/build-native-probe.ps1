[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OpenSslCryptoDll,
    [switch]$UsbTriggerBuild
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$outputDirectory = Join-Path $root "build\x64\$Configuration"
if ($UsbTriggerBuild) { $outputDirectory = Join-Path $root "build\usb-trigger\$Configuration" }
$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }
$testRuntimeDirectory = Join-Path $root "build\x64\$Configuration\OpenSidecarCompanionSrpTest"
if (-not $OpenSslCryptoDll) {
    foreach ($candidate in @(
        (Join-Path $root 'external\openssl\libcrypto-3-x64.dll'),
        (Join-Path $testRuntimeDirectory 'libcrypto-3-x64.dll')
    )) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $OpenSslCryptoDll = $candidate; break }
    }
}
$cryptoDll = $null
if ($OpenSslCryptoDll -and -not (Test-Path -LiteralPath $OpenSslCryptoDll -PathType Leaf)) {
    throw "OpenSSL runtime DLL not found: $OpenSslCryptoDll"
}
if ($OpenSslCryptoDll) {
    $cryptoDll = Get-Item -LiteralPath $OpenSslCryptoDll
    if ($cryptoDll.Name -ne 'libcrypto-3-x64.dll' -or $cryptoDll.VersionInfo.FileMajorPart -ne 3) {
        throw 'Expected OpenSSL 3 x64 libcrypto-3-x64.dll; no test binary was built.'
    }
}
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $root 'src\OpenSidecarNativeProbe\OpenSidecarNativeProbe.vcxproj'
$msbuildArgs = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", '/p:Platform=x64',
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
if ($UsbTriggerBuild) {
    $intermediate = Join-Path $root "build\obj\OpenSidecarUsbTrigger\$Configuration"
    $msbuildArgs += @("/p:OutDir=$outputDirectory\", "/p:IntDir=$intermediate\")
}
$msbuildArgs += @('/nologo', '/verbosity:minimal')
& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) { throw "Native probe build failed ($LASTEXITCODE)" }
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
