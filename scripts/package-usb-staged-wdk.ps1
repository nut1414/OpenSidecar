[CmdletBinding()]
param(
    [string]$DriverOutput,
    [string]$WdkPackageRoot = '.task-tmp/wdk26100/extracted/c',
    [string]$WindowsSdkRoot = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$TestCertificateSubject = 'CN=OpenSidecar USB Diagnostic Test',
    [ValidateSet('x64', 'ARM64')][string]$Platform
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent
if (!$DriverOutput) { $DriverOutput = "build/$Platform/usb-driver" }
$hostPlatform = Get-OpenSidecarPlatform
$os = if ($Platform -eq 'ARM64') { '10_GE_ARM64' } else { '10_X64' }
foreach ($name in 'DriverOutput', 'WdkPackageRoot', 'WindowsSdkRoot') {
    $value = Get-Variable -Name $name -ValueOnly
    if (![IO.Path]::IsPathRooted($value)) {
        Set-Variable -Name $name -Value (Join-Path $repoRoot $value)
    }
}
$DriverOutput = [IO.Path]::GetFullPath($DriverOutput)
$WdkPackageRoot = [IO.Path]::GetFullPath($WdkPackageRoot)
$WindowsSdkRoot = [IO.Path]::GetFullPath($WindowsSdkRoot)

$inf2cat = Join-Path $WdkPackageRoot 'bin/10.0.26100.0/x86/Inf2Cat.exe'
$signtool = Join-Path $WindowsSdkRoot "bin/10.0.26100.0/$hostPlatform/signtool.exe"
foreach ($required in @($inf2cat, $signtool,
    (Join-Path $DriverOutput 'OpenSidecarUsbDriver.sys'),
    (Join-Path $DriverOutput 'OpenSidecarUsbDriver.inf'),
    (Join-Path $DriverOutput 'OpenSidecarUsbCtl.exe'))) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Staged signing/package input is missing: $required"
    }
}

. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
$sources = Get-UsbDiagnosticSourceHashes -RepoRoot $repoRoot
$destination = Join-Path (Get-OpenSidecarPackageRoot $repoRoot $Platform) 'usb-diagnostic-package'
$staging = Join-Path $repoRoot ('.task-tmp/usb-package-staging-' + [Guid]::NewGuid().ToString('N'))
$signerPath = Join-Path $repoRoot ('.task-tmp/usb-package-signer-' + [Guid]::NewGuid().ToString('N') + '.pfx')
$certificate = $null
$signingKey = $null
$passwordBytes = $null
$rng = $null
try {
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    New-Item -ItemType Directory -Path (Split-Path $signerPath) -Force | Out-Null
    foreach ($name in 'OpenSidecarUsbDriver.sys', 'OpenSidecarUsbDriver.inf', 'OpenSidecarUsbCtl.exe') {
        Copy-Item -LiteralPath (Join-Path $DriverOutput $name) -Destination $staging
    }

    Assert-OpenSidecarDriverPlatform -PackagePath $staging -Platform $Platform -Usb
    & $inf2cat /driver:$staging "/os:$os" /verbose
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed: exit $LASTEXITCODE" }

    # Create the temporary signer in memory and export it only to a short-lived
    # workspace PFX. This avoids CurrentUser\My writes and never trusts the
    # certificate. The PFX is deleted in finally; only the public CER ships.
    $signingKey = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $TestCertificateSubject, $signingKey,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
    $codeSigningOids = [System.Security.Cryptography.OidCollection]::new()
    [void]$codeSigningOids.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($codeSigningOids, $true))
    $now = [DateTimeOffset]::UtcNow
    $certificate = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(30))
    if (!$certificate.HasPrivateKey) { throw 'The temporary test certificate has no signing key.' }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $passwordBytes = [byte[]]::new(32)
    $rng.GetBytes($passwordBytes)
    $signerPassword = [BitConverter]::ToString($passwordBytes).Replace('-', '')
    [IO.File]::WriteAllBytes($signerPath,
        $certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $signerPassword))

    foreach ($name in 'OpenSidecarUsbDriver.sys', 'OpenSidecarUsbDriver.cat') {
        $file = Join-Path $staging $name
        & $signtool sign /v /fd SHA256 /f $signerPath /p $signerPassword $file
        if ($LASTEXITCODE -ne 0) { throw "SignTool failed for $name (exit $LASTEXITCODE)" }
    }
    [IO.File]::WriteAllBytes((Join-Path $staging 'OpenSidecarUsbDriver.cer'),
        $certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))

    $hashes = [ordered]@{}
    foreach ($name in 'OpenSidecarUsbDriver.sys','OpenSidecarUsbDriver.inf',
        'OpenSidecarUsbDriver.cat','OpenSidecarUsbCtl.exe','OpenSidecarUsbDriver.cer') {
        $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $staging $name) -Algorithm SHA256).Hash
    }
    $currentSources = Get-UsbDiagnosticSourceHashes -RepoRoot $repoRoot
    if (($sources | ConvertTo-Json -Compress) -ne ($currentSources | ConvertTo-Json -Compress)) {
        throw 'Diagnostic source inputs changed during package creation; rebuild and retry.'
    }
    [ordered]@{Version=2;Signer=$certificate.Thumbprint;Hashes=$hashes;Sources=$sources} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $staging 'manifest.json')
    Test-UsbDiagnosticPackage -Platform $Platform -RepoRoot $repoRoot -PackagePath $staging | Out-Null

    # Preserve the previous generated package for inspection; publish the new
    # package only after all hashes, source pins and signatures validate.
    if (Test-Path -LiteralPath $destination) {
        $backup = Join-Path $repoRoot ('.task-tmp/usb-package-previous-' + [Guid]::NewGuid().ToString('N'))
        Move-Item -LiteralPath $destination -Destination $backup
    }
    New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
    Move-Item -LiteralPath $staging -Destination $destination
    Write-Output "PASS: source-bound diagnostic test package validated at $destination"
    Write-Output "Signer=$($certificate.Thumbprint); certificate is untrusted and was not installed in a trust store."
    Write-Output 'No driver was installed or loaded; no boot policy was changed.'
}
finally {
    if ($certificate) { $certificate.Dispose() }
    if ($signingKey) { $signingKey.Dispose() }
    if ($rng) { $rng.Dispose() }
    if ($passwordBytes) { [Array]::Clear($passwordBytes, 0, $passwordBytes.Length) }
    $signerPassword = $null
    if (Test-Path -LiteralPath $signerPath) {
        Remove-Item -LiteralPath $signerPath -Force
        if (Test-Path -LiteralPath $signerPath) { throw 'Temporary package-signing PFX could not be removed.' }
    }
    if (Test-Path -LiteralPath $staging) {
        Remove-Item -LiteralPath $staging -Recurse -Force
    }
}
