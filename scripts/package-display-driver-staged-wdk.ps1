[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [ValidateSet('2.25', '2.27', '2.31', '2.33', '2.35')]
    [string]$UmdfVersion = '2.25',
    [switch]$UnsignedOnly,
    [switch]$UseInMemoryTestSigner,
    [switch]$UseInstalledWdk,
    [switch]$MarkAddDeviceFailureStage,
    [switch]$SanitizedAddDeviceTrace,
    [ValidatePattern('^\d+\.\d+\.\d+\.\d+$')]
    [string]$DriverVersion = '1.0.0.0',
    [string]$WdkPackageRoot = '.task-tmp/wdk26100/extracted/c',
    [string]$BuildRoot,
    [string]$OutputRoot,
    [ValidateSet('x64', 'ARM64')][string]$Platform
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent
$sanitizedRunToken = if ($SanitizedAddDeviceTrace) {
    (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N')
}
if ($MarkAddDeviceFailureStage -and $SanitizedAddDeviceTrace) {
    throw 'Choose either status-remapping diagnostics or sanitized AddDevice ETW; they cannot be combined.'
}
if ($SanitizedAddDeviceTrace -and !$UnsignedOnly -and !$UseInMemoryTestSigner) {
    throw 'A signed sanitized diagnostic package must use -UseInMemoryTestSigner so its private key is not persisted in the user certificate store.'
}
if ([string]::IsNullOrWhiteSpace($BuildRoot)) {
    if ($SanitizedAddDeviceTrace) {
        $BuildRoot = if ($UmdfVersion -eq '2.25') { ".task-tmp/umdf-staged-build-sanitized-adddevice-trace-$sanitizedRunToken" }
            else { ".task-tmp/umdf-staged-build-$($UmdfVersion.Replace('.', ''))-sanitized-adddevice-trace-$sanitizedRunToken" }
    }
    else {
        $BuildRoot = if ($UmdfVersion -eq '2.25') { '.task-tmp/umdf-staged-build' }
            else { ".task-tmp/umdf-staged-build-$($UmdfVersion.Replace('.', ''))" }
    }
    if ($Platform -eq 'ARM64') { $BuildRoot += '-ARM64' }
}
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    if ($SanitizedAddDeviceTrace) {
        $OutputRoot = if ($UmdfVersion -eq '2.25') { ".task-tmp/display-package-sanitized-adddevice-trace-$sanitizedRunToken" }
            else { ".task-tmp/display-package-$($UmdfVersion.Replace('.', ''))-sanitized-adddevice-trace-$sanitizedRunToken" }
    }
    else {
        $OutputRoot = if ($UmdfVersion -eq '2.25') { '.task-tmp/display-package' }
            else { ".task-tmp/display-package-$($UmdfVersion.Replace('.', ''))" }
    }
    if ($Platform -eq 'ARM64') { $OutputRoot += '-ARM64' }
}
foreach ($name in 'WdkPackageRoot', 'BuildRoot', 'OutputRoot') {
    $value = Get-Variable -Name $name -ValueOnly
    if (![IO.Path]::IsPathRooted($value)) {
        Set-Variable -Name $name -Value (Join-Path $repoRoot $value)
    }
}
$WdkPackageRoot = [IO.Path]::GetFullPath($WdkPackageRoot)
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
if ($SanitizedAddDeviceTrace -and (
        (Test-Path -LiteralPath $BuildRoot) -or (Test-Path -LiteralPath $OutputRoot))) {
    throw 'Sanitized diagnostic build/output roots must be new and empty; choose unique paths. No package was built.'
}
if ($SanitizedAddDeviceTrace -and
    $BuildRoot.TrimEnd('\') -ieq $OutputRoot.TrimEnd('\')) {
    throw 'Sanitized diagnostic build and package output roots must be separate. No package was built.'
}
$packageName = if ($SanitizedAddDeviceTrace) {
    if ($UnsignedOnly) { 'package-sanitized-adddevice-trace-unsigned' }
    else { 'package-sanitized-adddevice-trace' }
}
elseif ($UnsignedOnly) { 'package-unsigned' }
else { 'package' }
$plannedPackage = Join-Path (Join-Path $OutputRoot $Configuration) $packageName
if ($SanitizedAddDeviceTrace -and (Test-Path -LiteralPath $plannedPackage)) {
    throw "Sanitized package output already exists and will not be moved or replaced: $plannedPackage"
}
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$windowsKitRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
if ($UseInstalledWdk) {
    $wdkVersion = $toolchain.WindowsTargetPlatformVersion
    $wdkRoot = $windowsKitRoot
    if ($toolchain.DriverPlatformToolsets -notcontains 'WindowsUserModeDriver10.0') {
        throw 'The selected Visual Studio installation has no UMDF driver platform toolset.'
    }
    $driverPlatformToolset = 'WindowsUserModeDriver10.0'
    $ctlPlatformToolset = $toolchain.PlatformToolset
} else {
    $wdkVersion = '10.0.26100.0'
    $wdkRoot = $WdkPackageRoot
    if ($toolchain.PlatformToolset -ne 'v143' -or
        $toolchain.WindowsTargetPlatformVersion -ne $wdkVersion) {
        throw "Expected v143 / $wdkVersion; found $($toolchain.PlatformToolset) / $($toolchain.WindowsTargetPlatformVersion). Use -UseInstalledWdk to build with the selected installed toolchain."
    }
    $driverPlatformToolset = 'WindowsUserModeDriver10.0'
    $ctlPlatformToolset = 'v143'
}

$hostPlatform = $toolchain.HostPlatform
$stampArch = if ($Platform -eq 'ARM64') { 'arm64' } else { 'amd64' }
$os = if ($Platform -eq 'ARM64') { '10_GE_ARM64' } else { '10_X64' }
$wdkBin = Join-Path $wdkRoot "bin/$wdkVersion/$hostPlatform"
$stampinf = Join-Path $wdkBin 'stampinf.exe'
$inf2cat = Join-Path $wdkRoot "bin/$wdkVersion/x86/Inf2Cat.exe"
$signtool = Join-Path $windowsKitRoot "bin/$wdkVersion/$hostPlatform/signtool.exe"
foreach ($required in @($stampinf, $inf2cat, $signtool)) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Display-package tool is missing: $required"
    }
}

$driverBuild = Join-Path $BuildRoot $Configuration
$driverOutput = Join-Path $driverBuild 'bin'
$driverIntermediate = Join-Path $driverBuild 'obj'
if ($UseInstalledWdk) {
    New-Item -ItemType Directory -Force -Path $driverOutput, $driverIntermediate | Out-Null
    $driverExtraOptions = if ($SanitizedAddDeviceTrace) {
        '/DOPENSIDECAR_SANITIZED_ADDDEVICE_TRACE'
    } elseif ($MarkAddDeviceFailureStage) {
        '/DOPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE'
    } else { '' }
    $driverArguments = @(
        (Join-Path $repoRoot 'src/OpenSidecarDriver/OpenSidecarDriver.vcxproj'),
        '/t:Rebuild', '/m', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
        "/p:PlatformToolset=$driverPlatformToolset",
        "/p:WindowsTargetPlatformVersion=$wdkVersion",
        '/p:UMDF_VERSION_MAJOR=2', "/p:UMDF_VERSION_MINOR=$($UmdfVersion.Split('.')[1])",
        "/p:OutDir=$driverOutput\", "/p:IntDir=$driverIntermediate\",
        "/p:OpenSidecarDriverExtraOptions=$driverExtraOptions",
        '/p:EnableDriverPackaging=false', '/p:EnableInf2cat=false',
        '/p:EnableTestSign=false', '/p:SignMode=Off',
        '/p:RunCodeAnalysis=false', '/p:EnablePREfast=false',
        '/p:GenerateDebugInformation=false', '/nologo', '/verbosity:minimal')
    & $toolchain.MSBuildPath @driverArguments
    if ($LASTEXITCODE -ne 0) { throw "Installed-WDK UMDF compile failed: $LASTEXITCODE" }
} else {
    & (Join-Path $PSScriptRoot 'build-display-driver-staged-wdk.ps1') `
        -Configuration $Configuration -UmdfVersion $UmdfVersion `
        -MarkAddDeviceFailureStage:$MarkAddDeviceFailureStage `
        -SanitizedAddDeviceTrace:$SanitizedAddDeviceTrace `
        -WdkPackageRoot $WdkPackageRoot -BuildRoot $BuildRoot -Platform $Platform
    if ($LASTEXITCODE -ne 0) { throw "Staged UMDF build failed: $LASTEXITCODE" }
}
$displayDll = Join-Path $driverBuild 'bin/OpenSidecarDriver.dll'
if (!(Test-Path -LiteralPath $displayDll -PathType Leaf)) { throw "UMDF build output is missing: $displayDll" }

$configurationRoot = Join-Path $OutputRoot $Configuration
$ctlOut = Join-Path $configurationRoot 'ctl'
$ctlObj = Join-Path $configurationRoot 'ctl-obj'
New-Item -ItemType Directory -Force $ctlOut, $ctlObj | Out-Null
$ctlArgs = @(
    (Join-Path $repoRoot 'src/OpenSidecarCtl/OpenSidecarCtl.vcxproj'),
    '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    "/p:PlatformToolset=$ctlPlatformToolset", "/p:WindowsTargetPlatformVersion=$wdkVersion",
    "/p:OutDir=$ctlOut\", "/p:IntDir=$ctlObj\", '/nologo', '/v:minimal')
& $toolchain.MSBuildPath @ctlArgs
if ($LASTEXITCODE -ne 0) { throw "OpenSidecarCtl build failed: $LASTEXITCODE" }
$ctlExe = Join-Path $ctlOut 'OpenSidecarCtl.exe'
if (!(Test-Path -LiteralPath $ctlExe -PathType Leaf)) { throw 'OpenSidecarCtl build output is missing.' }

$staging = Join-Path $configurationRoot ('staging-' + [Guid]::NewGuid().ToString('N'))
$package = Join-Path $configurationRoot $packageName
$certificate = $null
$signingRsa = $null
$signingPfxPath = $null
$signingPfxPassword = $null
try {
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    Copy-Item -LiteralPath $displayDll -Destination $staging
    Copy-Item -LiteralPath (Join-Path $repoRoot 'src/OpenSidecarDriver/OpenSidecarDriver.inf') -Destination $staging
    Copy-Item -LiteralPath $ctlExe -Destination $staging

    $driverInf = Join-Path $staging 'OpenSidecarDriver.inf'
    & $stampinf -f $driverInf -a $stampArch -c OpenSidecarDriver.cat `
        -d ([DateTime]::UtcNow.ToString('MM/dd/yyyy')) -v $DriverVersion -u "$UmdfVersion.0"
    if ($LASTEXITCODE -ne 0) { throw "StampInf failed: $LASTEXITCODE" }
    if ((Get-Content -LiteralPath $driverInf -Raw) -match '\$UMDFVERSION\$|\$UMDFCOINSTALLERVERSION\$') {
        throw 'StampInf left an unresolved UMDF placeholder in the display INF.'
    }
    Assert-OpenSidecarDriverPlatform -PackagePath $staging -Platform $Platform
    & $inf2cat "/driver:$staging" "/os:$os" /verbose
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed: $LASTEXITCODE" }

    if (!$UnsignedOnly) {
        if ($UseInMemoryTestSigner) {
            # CertEnroll may be blocked from writing to CurrentUser\My on
            # managed workstations. Keep the private key in memory and export
            # it only to a package-local PFX that is removed in finally.
            $signingRsa = [Security.Cryptography.RSA]::Create(2048)
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=OpenSidecar Display Diagnostic Test', $signingRsa,
                [Security.Cryptography.HashAlgorithmName]::SHA256,
                [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $request.CertificateExtensions.Add(
                [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
            $request.CertificateExtensions.Add(
                [Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
            $ekuOids = [Security.Cryptography.OidCollection]::new()
            [void]$ekuOids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
            $request.CertificateExtensions.Add(
                [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ekuOids, $true))
            $certificate = $request.CreateSelfSigned(
                [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays(30))
            $passwordBytes = New-Object byte[] 32
            $passwordRng = [Security.Cryptography.RandomNumberGenerator]::Create()
            try {
                $passwordRng.GetBytes($passwordBytes)
                $signingPfxPassword = [Convert]::ToBase64String($passwordBytes)
            }
            finally {
                $passwordRng.Dispose()
                [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
            }
            $signingPfxPath = Join-Path $staging 'OpenSidecarDriver.signing.pfx'
            [IO.File]::WriteAllBytes($signingPfxPath, $certificate.Export(
                [Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $signingPfxPassword))
        }
        else {
            $certificate = New-SelfSignedCertificate -Type CodeSigningCert `
                -Subject 'CN=OpenSidecar Display Diagnostic Test' `
                -CertStoreLocation 'Cert:\CurrentUser\My' `
                -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
                -KeyExportPolicy NonExportable -NotAfter (Get-Date).ToUniversalTime().AddDays(30)
            if (!$certificate.HasPrivateKey) { throw 'Temporary display test certificate has no private key.' }
        }
        foreach ($name in 'OpenSidecarDriver.dll', 'OpenSidecarDriver.cat') {
            if ($UseInMemoryTestSigner) {
                & $signtool sign /v /fd SHA256 /f $signingPfxPath /p $signingPfxPassword (Join-Path $staging $name)
            }
            else {
                & $signtool sign /v /fd SHA256 /s My /sha1 $certificate.Thumbprint (Join-Path $staging $name)
            }
            if ($LASTEXITCODE -ne 0) { throw "SignTool failed for ${name}: $LASTEXITCODE" }
        }
        $publicCertificatePath = Join-Path $staging 'OpenSidecarDriver.cer'
        if ($UseInMemoryTestSigner) {
            [IO.File]::WriteAllBytes($publicCertificatePath, $certificate.Export(
                [Security.Cryptography.X509Certificates.X509ContentType]::Cert))
        }
        else {
            Export-Certificate -Cert $certificate -FilePath $publicCertificatePath | Out-Null
        }
        if ($UseInMemoryTestSigner) {
            # The PFX contains the private signing key and must never be part
            # of the reviewable install package; retain only the public CER.
            Remove-Item -LiteralPath $signingPfxPath -Force
            $signingPfxPath = $null
        }
    }

    $sourcePaths = [Collections.Generic.List[string]]::new()
    foreach ($directory in 'src/OpenSidecarDriver', 'src/OpenSidecarCtl') {
        Get-ChildItem -LiteralPath (Join-Path $repoRoot $directory) -File |
            Where-Object Extension -In '.cpp','.h','.vcxproj','.inf','.rc' |
            ForEach-Object { $sourcePaths.Add($_.FullName) }
    }
    foreach ($path in @(
        'src/OpenSidecarEncoder/LiveAvcEncoder.cpp',
        'src/OpenSidecarEncoder/LiveAvcEncoder.h',
        'scripts/build-display-driver-staged-wdk.ps1',
        'scripts/capture-umdf-wdf-start-trace.ps1',
        'scripts/package-display-driver-staged-wdk.ps1',
        'scripts/resolve-windows-build-toolchain.ps1',
        'scripts/disable-debug-database.targets')) {
        $sourcePaths.Add((Join-Path $repoRoot $path))
    }
    $sourceHashes = [ordered]@{}
    foreach ($path in ($sourcePaths | Sort-Object -Unique)) {
        $relative = $path.Substring($repoRoot.TrimEnd('\').Length + 1).Replace('\','/')
        $sourceHashes[$relative] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    }
    $files = [ordered]@{}
    $packageFiles = @('OpenSidecarDriver.dll','OpenSidecarDriver.inf',
        'OpenSidecarDriver.cat','OpenSidecarCtl.exe')
    if (!$UnsignedOnly) { $packageFiles += 'OpenSidecarDriver.cer' }
    foreach ($name in $packageFiles) {
        $files[$name] = (Get-FileHash -LiteralPath (Join-Path $staging $name) -Algorithm SHA256).Hash
    }
    $diagnosticProfile = if ($SanitizedAddDeviceTrace) { 'sanitized_adddevice_trace' }
        elseif ($MarkAddDeviceFailureStage) { 'status_remapping' }
        else { 'standard' }
    $buildMode = if ($UseInstalledWdk) { 'installed-toolchain' } else { 'staged-v143-toolchain' }
    $manifest = [ordered]@{
        Version = 1
        Configuration = $Configuration
        UmdfVersion = $UmdfVersion
        DiagnosticProfile = $diagnosticProfile
        BuildMode = $buildMode
        VisualStudioPlatformToolset = $toolchain.PlatformToolset
        WindowsKitVersion = $wdkVersion
        Installable = (!$UnsignedOnly)
        Signer = $(if ($certificate) { $certificate.Thumbprint } else { $null })
        Files = $files
        Sources = $sourceHashes
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $staging 'manifest.json')

    if (!$UnsignedOnly) {
        $certPath = Join-Path $staging 'OpenSidecarDriver.cer'
        $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
        if ($publicCertificate.HasPrivateKey -or $publicCertificate.Thumbprint -ne $certificate.Thumbprint) {
            throw 'Display package public certificate validation failed.'
        }
        foreach ($name in 'OpenSidecarDriver.dll','OpenSidecarDriver.cat') {
            $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $staging $name)
            if (!$signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint -or
                $signature.Status -ne 'UnknownError' -or $signature.SignerCertificate.Subject -ne $signature.SignerCertificate.Issuer) {
                throw "Expected self-signed, untrusted test signature on $name."
            }
        }
    }
    foreach ($name in $files.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $staging $name) -Algorithm SHA256).Hash -ne $files[$name]) {
            throw "Display package hash mismatch: $name"
        }
    }
    foreach ($relative in $sourceHashes.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $repoRoot $relative) -Algorithm SHA256).Hash -ne $sourceHashes[$relative]) {
            throw "Display package source changed during build: $relative"
        }
    }

    if ($SanitizedAddDeviceTrace) {
        # Directory.Move fails if another process created the destination after
        # the early preflight; never move or replace a sanitized package target.
        [IO.Directory]::Move($staging, $package)
    }
    else {
        if (Test-Path -LiteralPath $package) {
            $backup = Join-Path $configurationRoot ('previous-package-' + [Guid]::NewGuid().ToString('N'))
            Move-Item -LiteralPath $package -Destination $backup
        }
        Move-Item -LiteralPath $staging -Destination $package
    }
    Write-Output "PASS: staged display package validated at $package"
    if ($UnsignedOnly) {
        Write-Output 'Unsigned package only: it is not installable until separately signed; no certificate was created or trusted.'
    } else {
        Write-Output "Signer=$($certificate.Thumbprint); certificate is untrusted and was not installed in a trust store."
    }
    Write-Output 'No driver package was installed or loaded; no boot policy was changed.'
    if ($SanitizedAddDeviceTrace) {
        Write-Output 'Diagnostic profile is source-pinned sanitized AddDevice ETW; no broad UMDF/WPP trace or runtime capture was started.'
    }
}
finally {
    if ($certificate -and !$UseInMemoryTestSigner) {
        Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $certificate.Thumbprint) `
            -Force -ErrorAction SilentlyContinue
        if (Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
            Where-Object Thumbprint -EQ $certificate.Thumbprint) {
            throw 'Temporary display test-certificate private key could not be removed.'
        }
    }
    if ($certificate -and $UseInMemoryTestSigner) { $certificate.Dispose() }
    if ($signingRsa) { $signingRsa.Dispose() }
    if ($signingPfxPath -and (Test-Path -LiteralPath $signingPfxPath)) {
        Remove-Item -LiteralPath $signingPfxPath -Force
    }
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
}
