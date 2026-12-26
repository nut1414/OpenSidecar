#Requires -Version 5.1
# Ask the connected iPad for a new pairing once. Never collect a code in
# PowerShell, redirect the native console or change the installed USB driver.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ReviewedCertificateSha256,
    [switch]$PrepareOnly,
    [switch]$PrepareUsbMode,
    [ValidatePattern('\A[a-f0-9]{32}\z')][string]$AttemptId,
    [ValidatePattern('\AS-[0-9-]+\z')][string]$OwnerSid
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
. (Join-Path $PSScriptRoot 'surface-pairing.ps1')
. (Join-Path $PSScriptRoot 'sidecar-connection.ps1')
$root = Split-Path $PSScriptRoot -Parent
if ($env:OS -ne 'Windows_NT' -or (Get-OpenSidecarPlatform) -ne 'ARM64') {
    throw 'This launcher requires Windows ARM64.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($AttemptId) {
    if ($PrepareOnly -or !$admin -or $OwnerSid -ne $identity.User.Value) {
        throw 'Approve the administrator request with the same Windows account.'
    }
} elseif ($admin -or $OwnerSid) {
    throw 'Start pairing as the normal Windows user. The launcher requests elevation when ready.'
}
if ($PrepareOnly -and $PrepareUsbMode) { throw 'PrepareOnly cannot request a USB mode change.' }
$matchedInstance = $null
$usb = & (Join-Path $PSScriptRoot 'test-surface-usb.ps1') -Action Check -ReviewedCertificateSha256 $ReviewedCertificateSha256 -MatchedInstance ([ref]$matchedInstance)
if (!$usb.TargetMatched -or !$usb.InterfaceReady -or $usb.Service -ne 'OpenSidecarUsbDriver') {
    throw 'Connect the measured iPad to its active OpenSidecar USB driver.'
}
$inputs = Get-SidecarSessionInputs $root
if ($inputs.ImportedMacIdentityPresent -or $inputs.NativePairingPresent) {
    throw 'This installation already has a pairing. Keep it and check Connect first.'
}
$debug = Get-SurfacePairingDirectory $root 'artifacts/usb-debug'
$directory = Get-SurfacePairingDirectory $root 'artifacts/native-credentials'
$active = Join-Path $directory 'paired-ipad.result.dpapi'
if (Test-Path -LiteralPath $active) { throw 'An existing pairing record cannot be replaced.' }
$build = Get-OpenSidecarPackageRoot $root
$probe = Join-Path $build 'Release/OpenSidecarNativeProbe.exe'
$dll = Join-Path $build 'Release/libcrypto-3-arm64.dll'
Assert-OpenSidecarBinaryPlatform -Path $probe -Platform ARM64
if (!$admin -and !(Test-Path -LiteralPath $dll)) {
    # The offline Surface kit includes this exact OpenSSL 3 DLL in CPython.
    $source = Join-Path $build 'support/python-3.13.17/tools/DLLs/libcrypto-3-arm64.dll'
    $pin = 'e054acfc9dbd1ce16a005901bd32374036eaaf02789e32e07239d0e8ba226b7e'
    if (!(Test-Path -LiteralPath $source -PathType Leaf) -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $pin) {
        throw 'Supply the ARM64 OpenSSL 3 library beside the Release probe. See docs/build.md.'
    }
    [IO.File]::Copy($source, $dll, $false)
    if ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -ne $pin) { throw 'OpenSSL copy failed verification.' }
}
Assert-OpenSidecarBinaryPlatform -Path $dll -Platform ARM64
$runtime = & $probe --check-pairing-runtime | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$runtime.pairing_runtime_ready -or $runtime.device_accessed -ne $false) {
    throw 'The ARM64 pairing runtime did not pass its offline check.'
}
if (!$AttemptId) {
    $id = [guid]::NewGuid().ToString('N')
    $selfInfo = Join-Path $debug "self-$id.json"
    $python = Join-Path $root '.venv-native-identity/Scripts/python.exe'
    if (!(Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Run bootstrap.ps1 to set up Python first.' }
    try {
        & $python -I -B (Join-Path $root 'tools/native-sidecar/windows_pairing_identity.py') --write-native-self-info --output $selfInfo | Out-Null
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $selfInfo -PathType Leaf)) {
            throw 'Could not measure the Surface network adapter.'
        }
        if ($PrepareOnly) {
            [pscustomobject]@{ TargetMatched=$true; InterfaceReady=$true; PairingRuntimeReady=$true; HostInfoReady=$true; PairingAttempted=$false }
            return
        }
        Write-Host 'Keep the iPad unlocked. Approve Windows elevation for one pairing request.'
        $shell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
        $arguments = '-NoProfile -File "{0}" -ReviewedCertificateSha256 {1} -AttemptId {2} -OwnerSid {3}' -f $PSCommandPath,$ReviewedCertificateSha256,$id,$identity.User.Value
        if ($PrepareUsbMode) {
            Write-Host 'After a replug, USB may briefly reconnect once to restore the display interfaces.'
            $arguments += ' -PrepareUsbMode'
        }
        $child = Start-Process -FilePath $shell -WorkingDirectory $root -ArgumentList $arguments -Verb RunAs -PassThru -Wait
        $report = Join-Path $debug "surface-pairing-$id.json"
        if (!(Test-Path -LiteralPath $report -PathType Leaf)) { throw 'The elevated pairing check did not finish.' }
        $summary = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        $summary
        if ($child.ExitCode -ne 0 -or !$summary.Activated) { exit 1 }
    } finally {
        if ([IO.File]::Exists($selfInfo)) { [IO.File]::Delete($selfInfo) }
    }
    return
}

$target = Join-Path $debug 'credential-target.json'
$selfInfo = Join-Path $debug "self-$AttemptId.json"
$pending = Join-Path $directory "$AttemptId.pending.dpapi"
$result = Join-Path $directory "$AttemptId.result.dpapi"
$report = Join-Path $debug "surface-pairing-$AttemptId.json"
$runner = Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1'
$status = [ordered]@{ Stage='binding'; PairingExitCode=$null; Outcome='Pairing did not start.'; Activated=$false }
$session = @{ PairingExitCode=$null; PairingMilliseconds=$null; ReleaseExitCode=$null }
$modeRequested = $false
$lock = [IO.File]::Open((Join-Path $debug 'session.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try {
    $item = Get-Item -LiteralPath $selfInfo -Force
    if ($item.PSIsContainer -or !$item.Length -or $item.Length -gt 4096 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The measured Surface information is unavailable.'
    }
    $inf = & $runner -ValidateBindingOnly
    if ($inf -isnot [string] -or $inf -notmatch '^oem[0-9]+\.inf$') { throw 'The diagnostic driver could not be verified.' }
    $ready = & (Join-Path $PSScriptRoot 'check-pairverify-usb-readiness.ps1') | ConvertFrom-Json
    if (!$ready.BindingSnapshotExists -or !$ready.DiagnosticDriverGatePassed -or !$ready.DriverQuery.Ready) {
        throw 'Check the protected driver recovery file and USB readiness first.'
    }
    $status.Stage = 'mode'
    if (!$matchedInstance) { throw 'The measured iPad parent is unavailable.' }
    $allowMode = $PrepareUsbMode -and $ready.DriverQuery.ModeReadback -eq '03030300'
    & (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1') -ExpectedInstance $matchedInstance -ExpectedInf $inf `
        -ModeRequested ([ref]$modeRequested) -CurrentModeOnly:(!$allowMode) | Out-Null
    if ($modeRequested) {
        $returned = $null
        $check = & (Join-Path $PSScriptRoot 'test-surface-usb.ps1') -Action Check -ReviewedCertificateSha256 $ReviewedCertificateSha256 -MatchedInstance ([ref]$returned)
        if (!$check.TargetMatched -or !$check.InterfaceReady -or $check.Service -ne 'OpenSidecarUsbDriver' -or $returned -ne $matchedInstance) {
            throw 'The same iPad and driver must return before pairing.'
        }
    }
    $status.Stage = 'pairing'
    Write-Host 'Keep the unlocked iPad connected. Allow up to 30 seconds for its first reply after discovery.'
    Write-Host 'Wait for the Windows code prompt. Enter only a NEW pairing code shown on the iPad.'
    Write-Host 'Never enter an unlock passcode. If prompted without a new pairing code, press Enter to cancel.'
    $options = @{
        UseCurrentMode=$true; StartNcm=$true; Ncm4Only=$true; NativeCompanionPairing=$true; DetailedPairingResult=$true
        CredentialTargetPath=$target; NativeSelfInfoPath=$selfInfo; PendingCredentialPath=$pending
        ResultCredentialPath=$result; SessionState=$session
    }
    & $runner @options
    $status.Stage = 'activate'
    Confirm-SurfacePairing -Session $session -Result $result -Destination $active
    $status.Activated = $true
    $status.Stage = 'complete'
} finally {
    $lock.Dispose()
    $status.ModeRequested = $modeRequested
    $status.PairingMilliseconds = $session.PairingMilliseconds
    $status.ReleaseExitCode = $session.ReleaseExitCode
    if ($null -ne $session.PairingExitCode) {
        $status.PairingExitCode = $session.PairingExitCode
        $status.Outcome = Get-SurfacePairingOutcome $session.PairingExitCode
        if ($session.PairingExitCode -eq 0 -and !$status.Activated) {
            $status.Outcome = 'Pairing verified, but USB cleanup or local activation failed. Check the saved result before pairing again.'
        }
    }
    $json = $status | ConvertTo-Json -Compress
    $file = [IO.File]::Open($report, 'CreateNew', 'Write', 'None')
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $file.Write($bytes, 0, $bytes.Length)
    } finally { $file.Dispose() }
}
