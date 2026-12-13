[CmdletBinding()]
param(
    [string]$OpenSslCryptoDll,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
if (-not $OpenSslCryptoDll) {
    $candidate = Join-Path $repo "build\x64\$Configuration\OpenSidecarCompanionSrpTest\libcrypto-3-x64.dll"
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $OpenSslCryptoDll = $candidate }
}
if (-not $OpenSslCryptoDll -or -not (Test-Path -LiteralPath $OpenSslCryptoDll -PathType Leaf)) {
    throw 'The native SRP test requires OpenSSL 3 x64 libcrypto-3-x64.dll. Pass -OpenSslCryptoDll <path>.'
}
$dllItem = Get-Item -LiteralPath $OpenSslCryptoDll
if ($dllItem.Name -ne 'libcrypto-3-x64.dll' -or $dllItem.VersionInfo.FileMajorPart -ne 3) {
    throw 'Expected an OpenSSL 3 x64 libcrypto-3-x64.dll. No live device request was sent.'
}

. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $repo 'src\OpenSidecarEncoder\OpenSidecarCompanionSrpTest.vcxproj'
& (Join-Path $PSScriptRoot 'build-libsodium.ps1')
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }
$buildArguments = @($project, '/t:Rebuild', "/p:Configuration=$Configuration", '/p:Platform=x64',
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)", '/nologo', '/verbosity:minimal')
if ($toolchain.ForceImportAfterCppTargets) {
    $buildArguments += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
}
& $msbuild @buildArguments
if ($LASTEXITCODE -ne 0) { throw "Native SRP test build failed ($LASTEXITCODE)" }

$testDirectory = Join-Path $repo "build\x64\$Configuration\OpenSidecarCompanionSrpTest"
$outputDll = Join-Path $testDirectory 'libcrypto-3-x64.dll'
if (-not [string]::Equals([System.IO.Path]::GetFullPath($dllItem.FullName),
        [System.IO.Path]::GetFullPath($outputDll), [System.StringComparison]::OrdinalIgnoreCase)) {
    Copy-Item -LiteralPath $dllItem.FullName -Destination $outputDll -Force
}
$testExe = Join-Path $testDirectory 'OpenSidecarCompanionSrpTest.exe'
& $testExe
if ($LASTEXITCODE -ne 0) { throw "Native SRP synthetic test failed ($LASTEXITCODE)" }
