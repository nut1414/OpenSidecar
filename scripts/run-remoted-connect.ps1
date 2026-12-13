#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateRange(5,30)][int]$Seconds = 20)

# One-shot _remoted._tcp connect probe over the already-bound config5 NCM.
# _remoted is Apple's RemoteServiceDiscovery / RemoteXPC transport. This probe
# discovers the service and opens a TCP connection to it (handshake only) -- it
# does NOT perform the RSD/RemoteXPC handshake, service enumeration, or any
# authentication. It needs no credential. Purpose: confirm whether _remoted is
# reachable at the transport level over config5, as the foundation for a later
# RSD service-enumeration step (to test whether RemoteDisplay/RDLink is behind
# the RSD tunnel). It starts no media and proves no Sidecar admission or video.
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$runParameters = @{
    UseCurrentMode = $true
    StartNcm = $true
    NativeRemotedConnect = $true
    ImportedVerifySeconds = $Seconds
}

Write-Output 'REMOTED_CONNECT_TEST: discover _remoted._tcp and open TCP to it (handshake only). No RSD/auth, no media. Transport reachability check only.'
Write-Output 'Interpret: remote_display_tcp:connected means _remoted is reachable over config5; _remoted TXT keys (lcid/rcid/eval/rift) in the discovery output describe its RSD parameters.'

& (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1')
Push-Location -LiteralPath $repoRoot
try {
    & (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') @runParameters
} finally {
    Pop-Location
}
