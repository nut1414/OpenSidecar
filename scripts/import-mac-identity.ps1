#Requires -Version 7.0
<#
.SYNOPSIS
  Import the macOS identity capture into the local DPAPI layout used by the probe.

.DESCRIPTION
  Reads the capture produced by tools/macos-lab/capture-mac-identity.sh on your
  own Mac and writes:

    .phase-a-private/pairing-export/identity-rapport-self-clone.dpapi
    .phase-a-private/windows-import/host-irk-clone.dpapi   (when the Mac supplied an IRK)
    .phase-a-private/windows-import/host-profile.json      (when a profile was captured)
    .phase-a-private/windows-import/target.json

  The identity file contains a private key protected with the current Windows
  user's DPAPI. It cannot be decrypted by another account or machine.

  -TransferBundle accepts the transfer folder or the archive the Mac script
  produced (OpenSidecar-Transfer-<stamp>.zip). The archive is extracted to a
  temporary directory, its SHA256SUMS.txt is verified when present, and the
  temporary directory is removed afterwards.

.PARAMETER IdentityPath
  Path to mac-identity-<timestamp>.json copied from the Mac.
.PARAMETER TransferBundle
  Path to the transfer folder or archive from the Mac capture.
.PARAMETER MacHostProfilePath
  Optional host-profile-<timestamp>.json copied from the Mac.
.PARAMETER TargetPath
  credential-target.json measured on this Windows host (default artifacts/usb-debug).

.EXAMPLE
  .\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-20261213-101500.zip

.EXAMPLE
  .\scripts\import-mac-identity.ps1 -IdentityPath .\mac-identity-20261213-101500.json `
      -MacHostProfilePath .\host-profile-20261213-101500.json
#>
[CmdletBinding(DefaultParameterSetName = 'Paths')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Paths')][string]$IdentityPath,
    [Parameter(Mandatory, ParameterSetName = 'Bundle')][string]$TransferBundle,
    [Parameter(ParameterSetName = 'Paths')][string]$MacHostProfilePath,
    [string]$TargetPath = (Join-Path $PSScriptRoot '..\artifacts\usb-debug\credential-target.json'),
    [string]$OutputRoot = (Join-Path $PSScriptRoot '..\.phase-a-private'),
    [string]$PythonExe
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'python-runtime.ps1')

function Set-PrivatePath {
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = if ($Directory) {
        [Security.AccessControl.DirectorySecurity]::new()
    } else {
        [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($user)
    if ($Directory) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $user, [Security.AccessControl.FileSystemRights]::FullControl,
            ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                [Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
    } else {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $user, [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow)
    }
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Test-TransferChecksums {
    param([Parameter(Mandatory)][string]$Directory)
    $manifest = Join-Path $Directory 'SHA256SUMS.txt'
    if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) {
        Write-Warning 'No SHA256SUMS.txt in the bundle; integrity was not verified.'
        return
    }
    foreach ($line in Get-Content -LiteralPath $manifest) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') { continue }
        $expected = $Matches[1].ToLowerInvariant()
        $name = $Matches[2].Trim()
        $file = Join-Path $Directory $name
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "The bundle is incomplete: $name is listed in SHA256SUMS.txt but missing."
        }
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Checksum mismatch for $name. Transfer the bundle again; do not import it."
        }
    }
    Write-Output 'Checksums verified.'
}

function Expand-TransferBundle {
    param([Parameter(Mandatory)][string]$Bundle)
    $resolved = (Resolve-Path -LiteralPath $Bundle).Path
    $work = Join-Path ([IO.Path]::GetTempPath()) ("opensidecar-import-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        if (Test-Path -LiteralPath $resolved -PathType Container) {
            Copy-Item -LiteralPath $resolved -Destination $work -Recurse -Force
        } elseif ($resolved -match '\.zip$') {
            Expand-Archive -LiteralPath $resolved -DestinationPath $work -Force
        } elseif ($resolved -match '\.(tar\.gz|tgz|tar)$') {
            & tar -xf $resolved -C $work
            if ($LASTEXITCODE -ne 0) { throw "Could not extract $resolved (tar exit $LASTEXITCODE)." }
        } else {
            throw 'TransferBundle must be a folder, a .zip, or a .tar.gz archive.'
        }

        $identities = @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'mac-identity-*.json')
        if ($identities.Count -ne 1) {
            throw "Expected exactly one mac-identity-*.json in the bundle, found $($identities.Count)."
        }
        $profiles = @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'host-profile-*.json')
        if ($profiles.Count -gt 1) {
            throw "Expected at most one host-profile-*.json in the bundle, found $($profiles.Count)."
        }
        Test-TransferChecksums -Directory $identities[0].DirectoryName
        return [pscustomobject]@{
            Identity = $identities[0].FullName
            Profile = if ($profiles.Count) { $profiles[0].FullName } else { $null }
            Work = $work
        }
    } catch {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

$extracted = $null
try {
    if ($PSCmdlet.ParameterSetName -eq 'Bundle') {
        $extracted = Expand-TransferBundle -Bundle $TransferBundle
        $identity = $extracted.Identity
        $profile = $extracted.Profile
    } else {
        $identity = (Resolve-Path -LiteralPath $IdentityPath).Path
        $profile = if ($MacHostProfilePath) { (Resolve-Path -LiteralPath $MacHostProfilePath).Path } else { $null }
    }

    if (!(Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
        Write-Host ''
        Write-Host 'The USB target for this host has not been measured yet.' -ForegroundColor Yellow
        Write-Host 'Connect the iPad with the normal Apple USB driver active (not the OpenSidecar'
        Write-Host 'diagnostic driver), then run:'
        Write-Host ''
        Write-Host '  .\scripts\refresh-native-credential-target.ps1'
        Write-Host ''
        Write-Host 'and run this import again.'
        throw 'USB target not measured.'
    }
    $target = (Resolve-Path -LiteralPath $TargetPath).Path
    $root = [IO.Path]::GetFullPath($OutputRoot)
    $python = Resolve-OpenSidecarPythonExe -RequestedPath $PythonExe

    & $python -c 'import cryptography' 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw 'The Python cryptography package is required. Run .\scripts\bootstrap.ps1, or create .venv-native-identity and run: python -m pip install cryptography'
    }

    New-Item -ItemType Directory -Force -Path $root, (Join-Path $root 'pairing-export'),
        (Join-Path $root 'windows-import') | Out-Null
    Set-PrivatePath -Path $root -Directory
    Set-PrivatePath -Path (Join-Path $root 'pairing-export') -Directory
    Set-PrivatePath -Path (Join-Path $root 'windows-import') -Directory

    $importer = Join-Path $PSScriptRoot '..\tools\native-sidecar\import_mac_capture.py'
    $arguments = @($importer, '--capture', $identity, '--target', $target, '--output-root', $root)
    if ($profile) { $arguments += @('--host-profile', $profile) }
    & $python @arguments
    if ($LASTEXITCODE -ne 0) { throw "Identity import failed (exit $LASTEXITCODE). No key values were printed." }

    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root 'pairing-export'),
            (Join-Path $root 'windows-import') -File) {
        Set-PrivatePath -Path $file.FullName
    }

    Write-Output "Imported DPAPI identity under: $root"
    Write-Output 'Next: .\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300'
    Write-Output 'Never commit .phase-a-private or copy the DPAPI files to another account/machine.'
} finally {
    if ($extracted -and $extracted.Work) {
        Remove-Item -LiteralPath $extracted.Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
