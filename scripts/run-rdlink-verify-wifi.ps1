#Requires -Version 5.1
<#
.SYNOPSIS
  Client RDLink Pair-Verify over Wi-Fi (plain TCP), against the iPad's RDLink
  listener reached by IP:port -- no config-5 NCM, no USB rebind. Reuses the same
  imported Mac clone identity and the same Pair-Verify crypto/driver as
  scripts/run-rdlink-verify.ps1, only over the socket transport
  (OpenSidecarNativeProbe --rdlink-verify-wifi).

  It sends M1 and reads the iPad's M2; it does NOT start media/video (nwClientID
  gates RTP only, not Pair-Verify). A first run is expected to reach M3 and fail
  (session-bound verify / clone identity); the JSON reports final_state,
  link_stage and any rapport_error_code -- the data the identity work needs.

  Reachability must already be confirmed (scripts/test-rdlink-reachability.ps1).
  Get the current endpoint from the Mac with scripts/get-rdlink-endpoint-mac.ps1.

.PARAMETER EndpointHost  iPad RDLink address (e.g. its Wi-Fi IP).
.PARAMETER Port          iPad RDLink TCP port (from discovery; changes per boot).
.PARAMETER Seconds       Pair-Verify budget, 5..30 (default 20).
.EXAMPLE
  & '.\scripts\run-rdlink-verify-wifi.ps1' -EndpointHost <measured-ipad-ip> -Port <measured-port>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$EndpointHost,
    [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$Port,
    [ValidateRange(5, 30)][int]$Seconds = 20,
    [string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$cryptoName = "libcrypto-3-$($platform.ToLowerInvariant()).dll"
$repoRoot = Split-Path $PSScriptRoot -Parent

$probe = Join-Path $repoRoot "build\$platform\$Configuration\OpenSidecarNativeProbe.exe"
if (-not (Test-Path -LiteralPath $probe)) {
    throw "Probe not built: $probe`nBuild it first: scripts\build-native-probe.ps1 -Configuration $Configuration -OpenSslCryptoDll <path to $cryptoName>"
}
# Auth-8 Pair-Verify needs the OpenSSL 3 runtime beside the probe.
$crypto = Join-Path (Split-Path $probe -Parent) $cryptoName
if (-not (Test-Path -LiteralPath $crypto)) {
    Write-Warning "$cryptoName not found beside the probe; auth-8 crypto will fail closed. Rebuild with -OpenSslCryptoDll."
}

$target = Join-Path $repoRoot '.phase-a-private\windows-import\target.json'
$credential = Join-Path $repoRoot '.phase-a-private\pairing-export\identity-rapport-self-clone.dpapi'
foreach ($p in @($target, $credential)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing credential input: $p" }
}

Write-Output "RDLINK_VERIFY_WIFI: client Pair-Verify to $EndpointHost`:$Port (budget ${Seconds}s), imported clone, callback-flags1 signature-only."
Write-Output 'No media/RTP (nwClientID not required for Pair-Verify). Interpret final_state/link_stage/rapport_error_code in the JSON.'

& $probe '--rdlink-verify-wifi' $EndpointHost "$Port" "$Seconds" $target $credential
$exit = $LASTEXITCODE
Write-Output "NATIVE_RDLINK_WIFI_VERIFY_EXIT=$exit"
# exit 0 = verified (unexpected on a first clone run); 5 = ran but not verified
# (the expected, informative outcome); 2/4 = bad args / setup error.
exit $exit
