[CmdletBinding()]
param([ValidateSet('x64', 'ARM64')][string]$Platform,
    [switch]$Synthetic)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform -RequireWdk
$sourceHashes = Get-UsbDiagnosticSourceHashes -RepoRoot $repoRoot
& (Join-Path $PSScriptRoot 'build-usb-component.ps1') -Platform $Platform -Synthetic:$Synthetic
$msbuild = $toolchain.MSBuildPath
$output = Join-Path $repoRoot "build/$Platform/usb-driver"
New-Item -ItemType Directory -Force $output | Out-Null
foreach ($name in 'OpenSidecarUsbDriver', 'OpenSidecarUsbCtl') {
    $args = @((Join-Path $repoRoot "src/OpenSidecarUsb/$name.vcxproj"), '/p:Configuration=Release',
        "/p:Platform=$Platform", "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)")
    $args += $toolchain.DriverArguments
    if ($toolchain.ForceImportAfterCppTargets) { $args += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)" }
    $args += @('/nologo', '/v:minimal', '/fl', "/flp:logfile=$output/$name.log;verbosity=normal")
    & $msbuild @args
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
$package = Join-Path (Get-OpenSidecarPackageRoot $repoRoot $Platform) 'usb-diagnostic-package'
New-Item -ItemType Directory -Force $package | Out-Null
foreach ($name in 'OpenSidecarUsbDriver.sys','OpenSidecarUsbDriver.inf','opensidecarusbdriver.cat') {
    Copy-Item -LiteralPath (Join-Path $output "OpenSidecarUsbDriver/$name") -Destination $package -Force
}
Copy-Item -LiteralPath (Join-Path $output 'OpenSidecarUsbCtl.exe') -Destination $package -Force
$sysPath = Join-Path $package 'OpenSidecarUsbDriver.sys'
$catPath = Join-Path $package 'opensidecarusbdriver.cat'
$sysSignature = Get-AuthenticodeSignature -LiteralPath $sysPath
$catSignature = Get-AuthenticodeSignature -LiteralPath $catPath
if (-not $sysSignature.SignerCertificate -or -not $catSignature.SignerCertificate -or
    $sysSignature.SignerCertificate.Thumbprint -ne $catSignature.SignerCertificate.Thumbprint -or
    -not (Test-OpenSidecarAuthenticodeFile -Path $sysPath -ExpectedSigner $sysSignature.SignerCertificate.Thumbprint) -or
    -not (Test-OpenSidecarAuthenticodeFile -Path $catPath -ExpectedSigner $sysSignature.SignerCertificate.Thumbprint)) {
    throw 'Driver and catalog must have intact signatures from the same WDK test signer'
}
Export-Certificate -Cert $sysSignature.SignerCertificate -FilePath (Join-Path $package 'OpenSidecarUsbDriver.cer') | Out-Null
$hashes = [ordered]@{}
foreach ($name in 'OpenSidecarUsbDriver.sys','OpenSidecarUsbDriver.inf','opensidecarusbdriver.cat','OpenSidecarUsbCtl.exe','OpenSidecarUsbDriver.cer') {
    $hashes[$name] = (Get-FileHash (Join-Path $package $name)).Hash
}
$currentSources = Get-UsbDiagnosticSourceHashes -RepoRoot $repoRoot
if (($sourceHashes | ConvertTo-Json -Compress) -ne ($currentSources | ConvertTo-Json -Compress)) {
    throw 'Diagnostic inputs changed during build; rebuild before using this package'
}
[ordered]@{Version=2;Signer=$sysSignature.SignerCertificate.Thumbprint;Hashes=$hashes;Sources=$sourceHashes} |
    ConvertTo-Json -Depth 4 | Set-Content (Join-Path $package 'manifest.json')
Test-UsbDiagnosticPackage -RepoRoot $repoRoot -Platform $Platform
if (!$Synthetic) {
    . (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
    Get-UsbDriverEnvironment | Format-List
}
Write-Output "USB test certificate SHA256: $((Get-FileHash -LiteralPath (Join-Path $package 'OpenSidecarUsbDriver.cer') -Algorithm SHA256).Hash)"
Write-Output "Test-signed diagnostic package prepared: $package. No driver installed; no boot settings changed."
