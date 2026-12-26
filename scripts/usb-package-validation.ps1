. (Join-Path $PSScriptRoot 'windows-platform.ps1')

function Get-UsbDiagnosticSourceHashes {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $hashes = [ordered]@{}
    $directory = Join-Path $RepoRoot 'src/OpenSidecarUsb'
    foreach ($file in (Get-ChildItem -LiteralPath $directory -File | Where-Object Extension -In '.cpp','.h','.vcxproj','.inf' | Sort-Object Name)) {
        $hashes[('src/OpenSidecarUsb/' + $file.Name)] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    }
    foreach ($name in 'build-usb-component.ps1','build-usb-diagnostic.ps1',
        'build-usb-staged-wdk.ps1','package-usb-staged-wdk.ps1',
        'resolve-windows-build-toolchain.ps1','disable-debug-database.targets',
        'usb-package-validation.ps1','windows-platform.ps1','get-arm64-wdk.ps1','arm64-kits.props') {
        $hashes[('scripts/' + $name)] = (Get-FileHash -LiteralPath (Join-Path $RepoRoot ('scripts/' + $name)) -Algorithm SHA256).Hash
    }
    return $hashes
}

function Test-UsbDiagnosticPackage {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [string]$PackagePath,
        [ValidateSet('x64', 'ARM64')][string]$Platform = (Get-OpenSidecarPlatform)
    )
    $package = if ($PackagePath) { $PackagePath } else {
        Join-Path (Get-OpenSidecarPackageRoot $RepoRoot $Platform) 'usb-diagnostic-package'
    }
    $manifest = Get-Content -LiteralPath (Join-Path $package 'manifest.json') -Raw | ConvertFrom-Json
    if ($manifest.Version -ne 2 -or $manifest.Signer -notmatch '^[0-9A-F]{40}$') {
        throw 'Rebuild diagnostic package: expected source-bound manifest v2'
    }
    $names = @('OpenSidecarUsbDriver.sys','OpenSidecarUsbDriver.inf','opensidecarusbdriver.cat','OpenSidecarUsbCtl.exe','OpenSidecarUsbDriver.cer')
    $recorded = @($manifest.Hashes.PSObject.Properties.Name)
    if ($recorded.Count -ne $names.Count -or @(Compare-Object $names $recorded).Count) {
        throw 'Incomplete or unexpected diagnostic package inventory'
    }
    foreach ($name in $names) {
        if ($manifest.Hashes.$name -notmatch '^[0-9A-F]{64}$' -or
            (Get-FileHash -LiteralPath (Join-Path $package $name) -Algorithm SHA256).Hash -ne $manifest.Hashes.$name) {
            throw "Diagnostic package hash mismatch: $name"
        }
    }
    Assert-OpenSidecarDriverPlatform -PackagePath $package -Platform $Platform -Usb
    $current = Get-UsbDiagnosticSourceHashes -RepoRoot $RepoRoot
    $recordedSources = @($manifest.Sources.PSObject.Properties.Name)
    if ($recordedSources.Count -ne $current.Count -or @(Compare-Object @($current.Keys) $recordedSources).Count) {
        throw 'Diagnostic source inventory differs from package build; rebuild first'
    }
    foreach ($name in $current.Keys) {
        if ($manifest.Sources.$name -ne $current[$name]) {
            throw "Diagnostic source changed since package build: $name"
        }
    }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $package 'OpenSidecarUsbDriver.cer'))
    if ($cert.HasPrivateKey -or $cert.Thumbprint -ne $manifest.Signer) { throw 'Unexpected diagnostic public certificate' }
    foreach ($name in 'OpenSidecarUsbDriver.sys','opensidecarusbdriver.cat') {
        if (-not (Test-OpenSidecarAuthenticodeFile -Path (Join-Path $package $name) -ExpectedSigner $manifest.Signer)) {
            throw "Diagnostic signature or signer mismatch: $name"
        }
    }
    [pscustomobject]@{Version=2;Platform=$Platform;FileCount=$names.Count;SourceCount=$current.Count;SignaturesValid=$true;SourcesMatch=$true}
}

# Binding has a stricter policy than offline inspection. On the first install
# the lab operator must match an untrusted test certificate to a digest from
# the original build. Once installed, Windows must validate both signatures.
function Assert-UsbDiagnosticBindingSigner {
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [Parameter(Mandatory)][string]$ExpectedSigner,
        [string]$ReviewedCertificateSha256
    )
    $certificate = Join-Path $PackagePath 'OpenSidecarUsbDriver.cer'
    if ($ReviewedCertificateSha256 -and
        ($ReviewedCertificateSha256 -notmatch '^[0-9A-F]{64}$' -or
         $ReviewedCertificateSha256 -ne (Get-FileHash -LiteralPath $certificate -Algorithm SHA256).Hash)) {
        throw 'Reviewed USB certificate digest does not match this build.'
    }
    foreach ($name in 'OpenSidecarUsbDriver.sys','opensidecarusbdriver.cat') {
        $path = Join-Path $PackagePath $name
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if (!$signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $ExpectedSigner) {
            throw "Unexpected USB signer for $name."
        }
        if ($signature.Status -eq 'Valid') { continue }
        if (!$ReviewedCertificateSha256) {
            throw 'USB signer is not trusted. For a new lab package, supply -ReviewedCertificateSha256 from the verified build log.'
        }
        if (!(Test-OpenSidecarAuthenticodeFile -Path $path -ExpectedSigner $ExpectedSigner)) {
            throw "Invalid USB signature for $name."
        }
    }
}
