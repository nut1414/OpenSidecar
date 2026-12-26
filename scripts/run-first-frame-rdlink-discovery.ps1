#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [hashtable]$SessionState,
    [switch]$RelayDisplay,
    [switch]$WifiTogglePrompt,
    [switch]$IncludeNcm2,
    [switch]$ActivateBothNcm,
    [switch]$HoldLockdownSession,
    [switch]$StartNotificationProxy,
    [switch]$StartAfc,
    [switch]$SkipPreTrigger,
    [switch]$SkipHostAdvertise
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-connection.ps1')
$inputs = Get-SidecarSessionInputs -RepoRoot $repoRoot
$target = $inputs.TargetPath
$credential = $inputs.CredentialPath
if (!$target -or !$credential) { throw 'iPad pairing needed. No USB request was sent.' }
$hostProfile = Join-Path $repoRoot '.phase-a-private\windows-import\host-profile.json'
$hostIrk = Join-Path $repoRoot '.phase-a-private\windows-import\host-irk-clone.dpapi'
$relayOptions = @{}
if ($inputs.UseEnrolledPairing) {
    if (!$RelayDisplay) { throw 'Direct iPad pairing requires the display session command.' }
    $relayOptions.EnrolledDisplay = $true
    $SkipHostAdvertise = $true
}
if ($SessionState) { $relayOptions.SessionState = $SessionState }
if ($StartNotificationProxy -or $StartAfc) {
    $HoldLockdownSession = $true
    $relayOptions.StartNotificationProxy = $StartNotificationProxy
    $relayOptions.StartAfc = $StartAfc
}
if ($HoldLockdownSession) {
    if ($SkipPreTrigger) { throw 'HoldLockdownSession requires the lockdown pre-trigger.' }
    $relayOptions.HoldLockdownSession = $true
}
if ($RelayDisplay) {
    $relayOptions.NativeRdlinkSystemInfoProbe = $true
    $relayOptions.NativeRdlinkRelayDisplay = $true
    $relayOptions.CaptureIpadOsTrace = $true
}
if ($IncludeNcm2) {
    $relayOptions.CompareBeforeRdlinkVerify = $true
} elseif (!$ActivateBothNcm) {
    $relayOptions.Ncm4Only = $true
}
if (!$SkipPreTrigger) {
    $relayOptions.PreTriggerUsbHostStack = $true
    $relayOptions.PreTriggerLockdownSession = $true
}
if (!$SkipHostAdvertise -and (Test-Path -LiteralPath $hostProfile -PathType Leaf) -and (Test-Path -LiteralPath $hostIrk -PathType Leaf)) {
    $relayOptions.HostProfilePath = $hostProfile
    $relayOptions.HostIrkPath = $hostIrk
}
$relayOptions.CheckWifiMdns = $true
if ($WifiTogglePrompt) {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host '[STEP 1 / IPAD PREREQUISITE]' -ForegroundColor Cyan
    Write-Host '  - iPad SBLOCCATO, Continuity CHIUSO.' -ForegroundColor Yellow
    Write-Host '  - Wi-Fi SPENTO e Dati Cellulare SPENTI (Modalita Aereo ON con Bluetooth ON).' -ForegroundColor Yellow
    Write-Host '  - Quando sei pronto premi INVIO: attiveremo USB NCM4 e pre-trigger usbmux/remoted.' -ForegroundColor Yellow
    Write-Host '============================================================' -ForegroundColor Cyan
    $null = Read-Host 'Press Enter to start USB NCM4'
    $relayOptions.PromptWifiToggleAfterNcmStart = $true
}
& (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') @relayOptions `
    -UseCurrentMode -StartNcm -NativeRdlinkVerify -NativeRdlinkDiscover `
    -ImportedVerifySeconds 20 -ImportedTargetPath $target `
    -ImportedCredentialPath $credential `
    -ReportPath (Join-Path $repoRoot 'artifacts\usb-debug\first-frame-current-usb.log')
