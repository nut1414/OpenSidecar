#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$runParameters = @{
    UseCurrentMode = $true
    StartNcm = $true
    NativeImportedVerify = $true
    ImportedVerifySeconds = 20
    ImportedTargetPath = Join-Path $repoRoot '.phase-a-private\windows-import\target.json'
    ImportedCredentialPath = Join-Path $repoRoot '.phase-a-private\pairing-export\identity-rapport-self-clone.dpapi'
    ImportedM3Profile = 'signature-only'
    ImportedAuthField = 'omit'
    ImportedCallbackFlags1 = $true
    ImportedSessionStart = $true
}

# One attempt only. The existing runner performs package/device/boot checks
# before USB requests and releases the configured pipes in its finally block.
# No driver installation, binding change, credential export or automatic retry.
Write-Output 'SESSION_START_TEST: encrypted _sessionStart on the same connection after PairVerify; Sidecar admission untested.'
Write-Output 'PAIRVERIFY_PROFILE: callback-flags1; M1 TLV25=1; auth field omitted; M2/M3 two-ephemeral signatures; one attempt.'
& (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1')
Push-Location -LiteralPath $repoRoot
try {
    & (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') @runParameters
} finally {
    Pop-Location
}
