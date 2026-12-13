<#
.SYNOPSIS
  Builds OpenSidecar (driver tools + pre-media session host) and stages an installable package.

.DESCRIPTION
  Output package: build\package\<Configuration>\ containing OpenSidecarDriver.inf/.dll/.cat (test-signed by the WDK
  with its per-user "WDKTestCert" certificate), OpenSidecarDriver.cer (that certificate's public part) and
  OpenSidecarCtl.exe, and OpenSidecarSessionHost.exe. Build log: build\logs\build-<Configuration>-x64.log. Does not install anything.
#>
[CmdletBinding()]
param([ValidateSet('Debug', 'Release')][string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent

# OpenSidecarSessionHost links the pinned static libsodium build. Prepare it
# before rebuilding the solution so this entry point also works from a clean checkout.
$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path $vswhere)) { throw 'Visual Studio Installer/vswhere is missing. See docs/build.md.' }
$vsPath = & $vswhere -latest -products '*' -version '[18.0,19.0)' -property installationPath
if (!$vsPath) { throw 'Visual Studio 2026 was not found. See docs/build.md.' }
# 64-bit MSBuild: WDK 10.0.28000 ships InfVerif.dll only for x64/arm64 hosts.
$msbuild = Join-Path $vsPath 'MSBuild\Current\Bin\amd64\MSBuild.exe'
if (!(Test-Path $msbuild)) { throw "MSBuild is missing: $msbuild" }

$logDir = Join-Path $repoRoot 'build\logs'
New-Item -ItemType Directory -Force $logDir | Out-Null
$log = Join-Path $logDir "build-$Configuration-x64.log"
$solution = Join-Path $repoRoot 'OpenSidecar.sln'

& $msbuild $solution /t:Rebuild "/p:Configuration=$Configuration" /p:Platform=x64 /m /nologo /fl "/flp:logfile=$log;verbosity=normal"
$buildExitCode = $LASTEXITCODE
if ($buildExitCode -ne 0) {
    Write-Output "Build FAILED, exit code $buildExitCode. Log: $log"
    exit $buildExitCode
}

$outDir = Join-Path $repoRoot "build\x64\$Configuration"
$package = Join-Path $repoRoot "build\package\$Configuration"
if (Test-Path -LiteralPath $package) {
    $resolvedPackage = (Resolve-Path -LiteralPath $package).Path
    $expectedPackage = [IO.Path]::GetFullPath((Join-Path $repoRoot "build\package\$Configuration"))
    if ($resolvedPackage -ne $expectedPackage -or (Get-Item -LiteralPath $package).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to remove a redirected package directory: $resolvedPackage"
    }
    Remove-Item -LiteralPath $resolvedPackage -Recurse -Force
}
New-Item -ItemType Directory -Force $package | Out-Null
Copy-Item (Join-Path $outDir 'OpenSidecarDriver\*') $package
Copy-Item (Join-Path $outDir 'OpenSidecarDriver.cer') $package
Copy-Item (Join-Path $outDir 'OpenSidecarCtl.exe') $package
Copy-Item (Join-Path $outDir 'OpenSidecarSessionHost.exe') $package

$required = 'OpenSidecarDriver.inf', 'OpenSidecarDriver.dll', 'OpenSidecarDriver.cat', 'OpenSidecarDriver.cer', 'OpenSidecarCtl.exe', 'OpenSidecarSessionHost.exe'
foreach ($file in $required) {
    if (!(Test-Path (Join-Path $package $file))) { throw "Package is missing $file" }
}
$catSignature = Get-AuthenticodeSignature (Join-Path $package 'OpenSidecarDriver.cat')
Write-Output "Catalog signer: $($catSignature.SignerCertificate.Subject) thumbprint $($catSignature.SignerCertificate.Thumbprint)"
Get-ChildItem $package | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    Write-Output ("{0,-24} {1}" -f $_.Name, $hash)
}
Write-Output "Build succeeded. Package: $package Log: $log"
exit 0
