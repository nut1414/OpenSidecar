<#
.SYNOPSIS
  Builds OpenSidecar (driver tools + pre-media session host) and stages an installable package.

.DESCRIPTION
  Output package: build\package\<Configuration>\ containing OpenSidecarDriver.inf/.dll/.cat (test-signed by the WDK
  with its per-user "WDKTestCert" certificate), OpenSidecarDriver.cer (that certificate's public part) and
  OpenSidecarCtl.exe, and OpenSidecarSessionHost.exe. Build log: build\logs\build-<Configuration>-<Platform>.log. Does not install anything.
#>
[CmdletBinding()]
param([ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent

# OpenSidecarSessionHost links the pinned static libsodium build. Prepare it
# before rebuilding the solution so this entry point also works from a clean checkout.
$sodiumBuild = Join-Path $PSScriptRoot 'build-libsodium.ps1'
& $sodiumBuild -Platform $Platform
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }

$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform -RequireWdk
$msbuild = $toolchain.MSBuildPath
$logDir = Join-Path $repoRoot 'build\logs'
New-Item -ItemType Directory -Force $logDir | Out-Null
$log = Join-Path $logDir "build-$Configuration-$Platform.log"
$solution = Join-Path $repoRoot 'OpenSidecar.sln'

$driverArgs = $toolchain.DriverArguments
& $msbuild $solution @driverArgs /t:Rebuild "/p:Configuration=$Configuration" "/p:Platform=$Platform" `
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)" /m /nologo /fl "/flp:logfile=$log;verbosity=normal"
$buildExitCode = $LASTEXITCODE
if ($buildExitCode -ne 0) {
    Write-Output "Build FAILED, exit code $buildExitCode. Log: $log"
    exit $buildExitCode
}

$outDir = Join-Path $repoRoot "build\$Platform\$Configuration"
$package = Join-Path (Get-OpenSidecarPackageRoot $repoRoot $Platform) "package\$Configuration"
if (Test-Path -LiteralPath $package) {
    $resolvedPackage = (Resolve-Path -LiteralPath $package).Path
    $expectedPackage = [IO.Path]::GetFullPath((Join-Path (Get-OpenSidecarPackageRoot $repoRoot $Platform) "package\$Configuration"))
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
Assert-OpenSidecarDriverPlatform -PackagePath $package -Platform $Platform
$catSignature = Get-AuthenticodeSignature (Join-Path $package 'OpenSidecarDriver.cat')
Write-Output "Catalog signer: $($catSignature.SignerCertificate.Subject) thumbprint $($catSignature.SignerCertificate.Thumbprint)"
Get-ChildItem $package | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    Write-Output ("{0,-24} {1}" -f $_.Name, $hash)
}
Write-Output "Build succeeded. Package: $package Log: $log"
exit 0
