#Requires -Version 5.1
<#
.SYNOPSIS
  One explicit endpoint TCP reachability measurement. It does not authenticate
  the peer, identify the service, test Pair-Verify, or prove USB reachability.
  Supply the current port; historical port defaults are deliberately rejected.
#>
[CmdletBinding()]
param(
    [string]$EndpointHost,
    [ValidateRange(0,65535)][int]$Port = 0,
    [switch]$Discover,
    [string]$SourceIp,
    [ValidateRange(500, 30000)][int]$TimeoutMs = 5000,
    [ValidateRange(0, 10000)][int]$ReadMs = 1500,
    [switch]$ShowAddress,
    [ValidateRange(3, 30)][int]$DiscoverSeconds = 6
)
$ErrorActionPreference = 'Stop'

function Get-Sha12([string]$s) {
    if (-not $s) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($s)) } finally { $sha.Dispose() }
    -join ($h[0..5] | ForEach-Object { $_.ToString('x2') })
}

# Selecting the first SRV could target another lab device (observed in review).
if ($Discover) {
    throw 'Automatic first-SRV selection is disabled: supply the explicitly selected peer endpoint and its current port.'
}
if ($Port -eq 0) { throw 'Supply -Port from the current selected endpoint; there is no historical default.' }

if (-not $EndpointHost) {
    throw 'No endpoint: supply -EndpointHost and its current -Port.'
}

# ---- resolve target to an IPAddress ----------------------------------------
$target = $null
if ([System.Net.IPAddress]::TryParse($EndpointHost, [ref]$target)) {
    # literal IP (TryParse handles IPv6 incl. %scope)
}
else {
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($EndpointHost)
    }
    catch { throw 'Endpoint resolution failed; no network identity authenticated.' }
    if ($SourceIp) {
        $srcFam = ([System.Net.IPAddress]::Parse($SourceIp)).AddressFamily
        $target = ($addrs | Where-Object { $_.AddressFamily -eq $srcFam } | Select-Object -First 1)
    }
    if (-not $target) { $target = ($addrs | Select-Object -First 1) }
    if (-not $target) { throw 'No address resolved for the selected endpoint.' }
}

$hostShown = if ($ShowAddress) { $EndpointHost } else { "sha12=$(Get-Sha12 $EndpointHost)" }
Write-Output "RDLink reachability | target=$hostShown port=$Port family=$($target.AddressFamily) source=$(if($SourceIp){Get-Sha12 $SourceIp}else{'(default route)'})"
Write-Output '(bare TCP connect only; no data sent, no Pair-Verify attempted)'

# ---- bare TCP connect ------------------------------------------------------
$sock = New-Object System.Net.Sockets.Socket($target.AddressFamily, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
$iar = $null
$connected = $false
$connectMs = $null
$unsolicited = 0
$errText = ''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
try {
    if ($SourceIp) {
        $sock.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($SourceIp), 0)))
    }
    $iar = $sock.BeginConnect($target, $Port, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
        $sock.EndConnect($iar)
        $connected = $true
        $connectMs = [int]$sw.ElapsedMilliseconds
        # listen briefly for any UNSOLICITED bytes (expected: none)
        $sock.ReceiveTimeout = [Math]::Max(1, $ReadMs)
        if ($ReadMs -gt 0) {
            $buf = New-Object byte[] 256
            try { $unsolicited = $sock.Receive($buf) } catch { $unsolicited = 0 }
        }
    }
    else {
        $errText = 'connect timeout / not connected'
    }
}
catch {
    $errText = 'socket_operation_failed'
    $se = $_.Exception.InnerException
    if ($se -is [System.Net.Sockets.SocketException]) { $errText = "$($se.SocketErrorCode)" }
    elseif ($_.Exception -is [System.Net.Sockets.SocketException]) { $errText = "$($_.Exception.SocketErrorCode)" }
}
finally {
    $sw.Stop()
    if ($iar) { $iar.AsyncWaitHandle.Close() }
    try { $sock.Close() } catch { }
}

# ---- sanitized result + save -----------------------------------------------
$result = [ordered]@{
    service                 = '_rdlink._tcp'
    target_sha12            = (Get-Sha12 $EndpointHost)
    port                    = $Port
    source_ip               = if ($SourceIp) { if ($ShowAddress) { $SourceIp } else { Get-Sha12 $SourceIp } } else { '' }
    address_family          = "$($target.AddressFamily)"
    tcp_connected           = $connected
    connect_ms              = $connectMs
    unsolicited_bytes       = $unsolicited
    error                   = $errText
    reachability_verified   = $connected
    peer_authenticated      = $false
    service_authenticated   = $false
    pair_verify_attempted   = $false
    usb_path_verified       = $false
    native_session_verified = $false
    utc                     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
if ($ShowAddress) { $result.target = $EndpointHost }

$reportDir = Join-Path $PSScriptRoot '..\artifacts\macos-lab'
try {
    $full = [System.IO.Path]::GetFullPath($reportDir)
    if (-not (Test-Path $full)) { New-Item -ItemType Directory -Path $full -Force | Out-Null }
    $file = Join-Path $full ("windows-rdlink-reachability-{0}.json" -f ((Get-Date).ToString('yyyyMMdd-HHmmss')))
    ($result | ConvertTo-Json) | Set-Content -LiteralPath $file -Encoding UTF8
    Write-Output "saved: $file"
}
catch { Write-Output "note: could not save report ($($_.Exception.Message))" }

Write-Output '----- result -----'
$result.GetEnumerator() | ForEach-Object { Write-Output ('  {0} = {1}' -f $_.Key, $_.Value) }
Write-Output '------------------'
if ($connected) {
    Write-Output 'VERDICT: selected endpoint accepted TCP on this route. Peer/service identity and Pair-Verify remain untested.'
}
else {
    Write-Output 'VERDICT: selected endpoint did not connect on this route. Cause is undetermined; check endpoint freshness and route.'
}
