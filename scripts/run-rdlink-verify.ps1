#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateRange(5,30)][int]$Seconds = 20)

# One-shot RDLink client Pair-Verify over the already-bound config5 NCM, reusing
# the imported Mac clone identity. The source (Windows) connects OUT to the iPad:
# Companion-client Pair-Verify (callback-flags1, known-working) then a second
# RDLink-client Pair-Verify. No Pair-Setup, no driver rebind. This tests the
# never-before-run RDLink authentication gate. It does NOT start media/video:
# RTP still needs the Network.framework nwClientID media UUID.
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$runParameters = @{
    UseCurrentMode = $true
    StartNcm = $true
    NativeRdlinkVerify = $true
    ImportedVerifySeconds = $Seconds
    ImportedTargetPath = Join-Path $repoRoot '.phase-a-private\windows-import\target.json'
    ImportedCredentialPath = Join-Path $repoRoot '.phase-a-private\pairing-export\identity-rapport-self-clone.dpapi'
}

Write-Output 'RDLINK_VERIFY_TEST: Companion-client then RDLink-client Pair-Verify with the imported clone over config5. Source connects out to the iPad. No media/video (nwClientID still required for RTP).'
Write-Output 'Interpret: companion_auth:verified then an RDLink Pair-Verify result. NATIVE_RDLINK_VERIFY_EXIT=0 with an authenticated RDLink flow is the untested gate we are checking.'
Write-Output 'POST_AUTH_RECEIVE: during RDLink discovery, decrypt unsolicited Companion control messages; report counts and a fixed request category only. No application response is fabricated.'

# Same package/device/boot checks and USB finally cleanup as the companion path.
& (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1')
Push-Location -LiteralPath $repoRoot
try {
    & (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') @runParameters
} finally {
    Pop-Location
}
