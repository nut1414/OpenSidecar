#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateRange(0,65535)][int]$RdLinkPort=0,
      [switch]$DiscoverEndpoint,
      [ValidateRange(5,30)][int]$Seconds=20)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
if (($DiscoverEndpoint -and $RdLinkPort -ne 0) -or (!$DiscoverEndpoint -and $RdLinkPort -eq 0)) {
    throw 'Choose -DiscoverEndpoint or an explicit -RdLinkPort, never both.'
}
$root = Split-Path $PSScriptRoot -Parent
$probe = Join-Path (Get-OpenSidecarPackageRoot $root) 'usb-trigger\Release\OpenSidecarNativeProbe.exe'
if (-not (Test-Path -LiteralPath $probe -PathType Leaf)) {
    throw 'Build the isolated USB probe with scripts/build-native-probe.ps1 -UsbTriggerBuild first.'
}
Write-Output ('PROBE_SHA256=' + (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash)
if ($DiscoverEndpoint) {
    Write-Output 'USB_SYSTEMINFO_PROBE: direct-peer unicast DNS-SD with Companion/remoted controls; use only a freshly discovered RDLink endpoint. No TCP port scan or historical port.'
} else {
    Write-Output 'USB_SYSTEMINFO_PROBE: iPad on Windows USB, unlocked. Explicit current RDLink port; same USB peer address as Companion, pinned-key RDLink Pair-Verify required.'
}
Write-Output 'Then one encrypted _systemInfo with local PC name and RDLink service type; no auth8 proof or account identity is claimed. Compatibility and ContinuityDisplay launch are untested.'
Write-Output 'Observe the iPad for ContinuityDisplay/PIN or any visible change. An accepted response alone does not prove display launch.'
& (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1')
$parameters = @{
    UseCurrentMode=$true; StartNcm=$true; NativeRdlinkVerify=$true
    NativeRdlinkSystemInfoProbe=$true; NativeRdlinkPort=$RdLinkPort
    NativeRdlinkDiscover=[bool]$DiscoverEndpoint
    ImportedVerifySeconds=$Seconds
    ImportedTargetPath=(Join-Path $root '.phase-a-private\windows-import\target.json')
    ImportedCredentialPath=(Join-Path $root '.phase-a-private\pairing-export\identity-rapport-self-clone.dpapi')
}
& (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') @parameters
