<#
.SYNOPSIS
  Installs OpenSidecar Virtual Display from a built package. Run elevated.

.DESCRIPTION
  1. Verifies the package (INF, DLL, catalog signed by the package's .cer).
  2. Trusts the package's test certificate: imports it into LocalMachine\Root and LocalMachine\TrustedPublisher.
     This is a machine-wide trust change; uninstall.ps1 -RemoveCertificate undoes it. Boot configuration is NOT
     changed (no test-signing mode).
  3. Creates %ProgramData%\OpenSidecar\Logs, writable by LOCAL SERVICE (the account WUDFHost runs as).
  4. Copies OpenSidecarCtl.exe to %ProgramData%\OpenSidecar\bin and runs "OpenSidecarCtl install", which creates the
     persistent root device Root\OpenSidecarVirtualDisplay if it does not exist and installs the driver on it.
  5. Waits for the device to start and records instance ID, oemNN.inf, certificate thumbprint and package hashes in
     %ProgramData%\OpenSidecar\install-state.json.

  Re-running is safe: it never creates a second device and updates the driver in place.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$PackagePath,
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"
Assert-Administrator

if (!$PackagePath) { $PackagePath = Join-Path (Get-OpenSidecarPackageRoot $RepoRoot) "package\$Configuration" }
$PackagePath = (Resolve-Path $PackagePath).Path
$inf = Join-Path $PackagePath 'OpenSidecarDriver.inf'
$cat = Join-Path $PackagePath 'OpenSidecarDriver.cat'
$cer = Join-Path $PackagePath 'OpenSidecarDriver.cer'
$ctlSource = Join-Path $PackagePath 'OpenSidecarCtl.exe'
foreach ($file in $inf, $cat, $cer, $ctlSource, (Join-Path $PackagePath 'OpenSidecarDriver.dll')) {
    if (!(Test-Path $file)) { throw "Package file missing: $file. Run scripts\build.ps1 first." }
}

Write-Output "== OpenSidecar install from $PackagePath"

Assert-OpenSidecarDriverPlatform -PackagePath $PackagePath
$infContents = Get-Content -LiteralPath $inf -Raw
if ($infContents -match '\$UMDFVERSION\$|\$UMDFCOINSTALLERVERSION\$') {
    throw 'The display INF contains unresolved UMDF version placeholders. Rebuild the package before installation.'
}

# 1. Package signature
$certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cer
$signature = Get-AuthenticodeSignature $cat
if (!$signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
    throw "Catalog $cat is not signed by $cer (signer: $($signature.SignerCertificate.Subject))."
}
Write-Output "Catalog signed by $($certificate.Subject), thumbprint $($certificate.Thumbprint)"

if (!$VerifyOnly) {
# 2. Trust the test certificate (machine-wide)
foreach ($store in 'Root', 'TrustedPublisher') {
    $path = "Cert:\LocalMachine\$store\$($certificate.Thumbprint)"
    if (Test-Path $path) {
        Write-Output "Certificate already trusted in LocalMachine\$store"
    } else {
        Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
        Write-Output "Imported test certificate into LocalMachine\$store"
    }
}

# 3. Log folder. SIDs instead of names so this works on any Windows display language.
New-Item -ItemType Directory -Force $LogRoot | Out-Null
& icacls.exe $LogRoot /grant '*S-1-5-19:(OI)(CI)M' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $LogRoot" }
Write-Output "Driver log folder: $LogRoot"

# 4. Device + driver
New-Item -ItemType Directory -Force (Split-Path $InstalledCtl) | Out-Null
Copy-Item $ctlSource $InstalledCtl -Force
$install = Invoke-OpenSidecarCtl -Ctl $InstalledCtl -Arguments 'install', $inf
$install.Output | ForEach-Object { Write-Output "  ctl: $_" }
if ($install.ExitCode -ne 0) {
    throw "OpenSidecarCtl install failed with exit code $($install.ExitCode). See C:\Windows\INF\setupapi.dev.log."
}

} else {
    # Recover a completed installation without reinstalling or changing trust.
    $install = @{ Values = @{ rebootRequired = $null } }
}

# 5. Verify and record
$status = Wait-DeviceStarted -Ctl $InstalledCtl -TimeoutSeconds 30
$status.Output | ForEach-Object { Write-Output "  status: $_" }

# A successful pnputil/SetupAPI request does not prove that the new UMDF
# payload replaced the image already present on disk. Do not write install
# state that claims this package is active unless the loaded-driver path on
# disk matches the package we just staged.
$packageDll = Join-Path $PackagePath 'OpenSidecarDriver.dll'
if ($status.ExitCode -ne 0 -or $status.Values['device[0].started'] -ne '1') {
    throw 'The display driver is not running. Install state was not updated.'
}
$installedDll = Resolve-OpenSidecarInstalledDll -PublishedInf $status.Values['device[0].infPath'] -PackageInf $inf
$expectedDllHash = (Get-FileHash -LiteralPath $packageDll -Algorithm SHA256).Hash
if (!(Test-Path -LiteralPath $installedDll -PathType Leaf)) {
    throw "Installed UMDF image is missing at $installedDll; install state was not updated."
}
$installedDllHash = (Get-FileHash -LiteralPath $installedDll -Algorithm SHA256).Hash
if ($installedDllHash -ne $expectedDllHash) {
    throw "Installed UMDF image hash $installedDllHash does not match package hash $expectedDllHash; install state was not updated."
}
Write-Output "Verified installed UMDF image SHA256: $installedDllHash"

$hashes = [ordered]@{}
Get-ChildItem $PackagePath | ForEach-Object { $hashes[$_.Name] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash }
$state = [ordered]@{
    installedAt           = (Get-Date).ToString('o')
    packagePath           = $PackagePath
    instanceId            = $status.Values['device[0].instanceId']
    publishedInf          = $status.Values['device[0].infPath']
    driverVersion         = $status.Values['device[0].driverVersion']
    certificateThumbprint = $certificate.Thumbprint
    certificateSubject    = $certificate.Subject
    rebootRequired        = $install.Values['rebootRequired']
    packageSha256         = $hashes
}
$state | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $StateFile
Write-Output "State recorded in $StateFile"

if ($status.ExitCode -ne 0) {
    Write-Output "RESULT: FAIL - device did not start (problem code $($status.Values['device[0].problemCode'])). Run scripts\collect-logs.ps1."
    exit 1
}
if ($install.Values['rebootRequired'] -eq '1') {
    Write-Output 'RESULT: installed, Windows requests a reboot to finish.'
    exit 0
}
Write-Output "RESULT: PASS - OpenSidecar Virtual Display installed and started ($($state.instanceId), $($state.publishedInf))."
exit 0
