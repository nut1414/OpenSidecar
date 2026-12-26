# The task runner uses Windows PowerShell 5.1. Query the OS, since an emulated
# shell can report AMD64 in PROCESSOR_ARCHITECTURE on a Snapdragon computer.
function Get-OpenSidecarPlatform {
    param([ValidateSet('', 'x64', 'ARM64')][string]$Platform)

    if ($Platform) {
        if ($Platform -eq 'ARM64') { return 'ARM64' }
        return 'x64'
    }
    if ($env:OS -eq 'Windows_NT') {
        if (!('OpenSidecarNativeMachine' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OpenSidecarNativeMachine {
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);
    public static ushort Get() {
        ushort process, native;
        if (!IsWow64Process2(new IntPtr(-1), out process, out native))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return native;
    }
}
'@
        }
        switch ([OpenSidecarNativeMachine]::Get()) {
            0xAA64 { return 'ARM64' }
            0x8664 { return 'x64' }
            default { throw 'OpenSidecar requires Windows on ARM64 or x64.' }
        }
    }
    # Allow the offline PowerShell tests to run on other systems.
    return Get-OpenSidecarPlatform ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString())
}

# Keep existing x64 deployments at their historical paths. ARM64 packages and
# the scheduled task's probe live under a separate root in the same checkout.
function Get-OpenSidecarPackageRoot {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [ValidateSet('x64', 'ARM64')][string]$Platform = (Get-OpenSidecarPlatform)
    )
    if ($Platform -eq 'ARM64') { return Join-Path $RepoRoot 'build/ARM64' }
    return Join-Path $RepoRoot 'build'
}

function Assert-OpenSidecarBinaryPlatform {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('x64', 'ARM64')][string]$Platform = (Get-OpenSidecarPlatform)
    )

    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($reader.BaseStream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) {
            throw "Missing DOS header in $Path"
        }
        $reader.BaseStream.Position = 0x3C
        $offset = $reader.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt $reader.BaseStream.Length - 24) {
            throw "Invalid PE offset in $Path"
        }
        $reader.BaseStream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw "Invalid PE signature in $Path" }
        $machine = $reader.ReadUInt16()
        $expected = if ($Platform -eq 'ARM64') { 0xAA64 } else { 0x8664 }
        if ($machine -ne $expected) {
            throw ('Expected {0}, found machine 0x{1:X4} in {2}' -f $Platform, $machine, $Path)
        }
    } finally {
        $reader.Dispose()
    }
}

function Assert-OpenSidecarDriverPlatform {
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [ValidateSet('x64', 'ARM64')][string]$Platform = (Get-OpenSidecarPlatform),
        [switch]$Usb
    )
    $driver = if ($Usb) { 'OpenSidecarUsbDriver.sys' } else { 'OpenSidecarDriver.dll' }
    $control = if ($Usb) { 'OpenSidecarUsbCtl.exe' } else { 'OpenSidecarCtl.exe' }
    foreach ($file in $driver, $control) {
        Assert-OpenSidecarBinaryPlatform -Path (Join-Path $PackagePath $file) -Platform $Platform
    }
    $inf = Join-Path $PackagePath ([IO.Path]::ChangeExtension($driver, 'inf'))
    $arch = if ($Platform -eq 'ARM64') { 'arm64' } else { 'amd64' }
    if ((Get-Content -LiteralPath $inf -Raw) -notmatch "(?im)^\s*\[\w+\.NT$arch\.10\.0\.\.\.22000\]") {
        throw "Missing Windows 11 $Platform model section in $inf"
    }
}

function Test-OpenSidecarAuthenticodeFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSigner
    )
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if (!$signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $ExpectedSigner) { return $false }
    if ($signature.Status -eq 'Valid') { return $true }
    if ($signature.Status -ne 'UnknownError' -or
        $signature.SignerCertificate.Subject -ne $signature.SignerCertificate.Issuer) { return $false }

    # WDK test certificates are self-signed. Accept only the isolated
    # UntrustedRoot chain result for package integrity; never add the test root
    # to a trust store or treat the package as loadable under the current policy.
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode =
            [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $trusted = $chain.Build($signature.SignerCertificate)
        $statuses = @($chain.ChainStatus | ForEach-Object { $_.Status })
        return !$trusted -and $statuses.Count -eq 1 -and
            $statuses[0] -eq [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot
    } finally {
        $chain.Dispose()
    }
}

function Assert-OpenSidecarDisplayPackage {
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [ValidateSet('x64','ARM64')][string]$Platform = (Get-OpenSidecarPlatform)
    )
    Assert-OpenSidecarDriverPlatform -PackagePath $PackagePath -Platform $Platform
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $PackagePath 'OpenSidecarDriver.cer'))
    $catalog = Join-Path $PackagePath 'OpenSidecarDriver.cat'
    if ($cert.HasPrivateKey -or !(Test-OpenSidecarAuthenticodeFile -Path $catalog -ExpectedSigner $cert.Thumbprint)) {
        throw 'Invalid display catalog signature or unexpected signer.'
    }
}
