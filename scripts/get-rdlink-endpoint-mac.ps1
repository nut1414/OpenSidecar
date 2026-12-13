#Requires -Version 5.1
<#
.SYNOPSIS
  Resolve the current `_rdlink._tcp` endpoint(s) from the Mac lab (which has
  dns-sd) so the Windows reachability test has a real ip:port to target. Windows
  here has no Apple Bonjour, so it cannot browse mDNS itself.

  For each advertiser the Mac sees, this returns the routable IPv4 address, the
  advertised TCP port, and is_mac_self (1 = the Mac's own rapportd, 0 = a remote
  device, i.e. the iPad). Pick the is_mac_self=0 line whose IP matches the iPad's
  Wi-Fi/LAN address (check it in iPad Settings) and feed ip/port to
  scripts/test-rdlink-reachability.ps1.

  READ-ONLY. dns-sd browse + resolve only; no sudo, no iPad/security change. Uses
  the SSH authorization configured in OPENSIDECAR_MAC_SSH_TARGET and
  OPENSIDECAR_MAC_SSH_KEY. The link is intermittent, so it retries once.

  NOTE ON OUTPUT: this intentionally prints the LAN IPv4 and port, because they are
  the operational input the Windows test must target (the operator's own lab device
  on their own LAN). Hostnames and instance names stay on the Mac (not printed).

.PARAMETER Seconds
  Browse window length (default 6).
.PARAMETER Mac
  SSH target. Defaults to OPENSIDECAR_MAC_SSH_TARGET.
.EXAMPLE
  $env:OPENSIDECAR_MAC_SSH_TARGET = 'user@mac-host'
  $env:OPENSIDECAR_MAC_SSH_KEY = "$HOME\.ssh\id_ed25519"
  & '.\scripts\get-rdlink-endpoint-mac.ps1'
#>
[CmdletBinding()]
param(
    [ValidateRange(3, 30)][int]$Seconds = 6,
    [string]$Mac = $env:OPENSIDECAR_MAC_SSH_TARGET,
    [string]$Key = $env:OPENSIDECAR_MAC_SSH_KEY
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $Mac -KeyPath $Key
$ssh = $macSsh.Ssh
$key = $macSsh.KeyPath
$Mac = $macSsh.Target

$remoteTemplate = @'
set -u
W=__SECONDS__
SELF=$(scutil --get LocalHostName 2>/dev/null | tr 'A-Z' 'a-z')
TMP=$(mktemp)
/usr/bin/dns-sd -B _rdlink._tcp >"$TMP" 2>&1 &
BPID=$!
sleep "$W"
kill "$BPID" 2>/dev/null
wait "$BPID" 2>/dev/null
awk '$2=="Add"{n=""; for(i=7;i<=NF;i++) n=n (i>7?" ":"") $i; print n}' "$TMP" | sort -u | while IFS= read -r NAME; do
  [ -n "$NAME" ] || continue
  RT=$(mktemp)
  /usr/bin/dns-sd -L "$NAME" _rdlink._tcp local. >"$RT" 2>&1 &
  RP=$!
  sleep 3
  kill "$RP" 2>/dev/null
  wait "$RP" 2>/dev/null
  PORT=$(sed -n 's/.* can be reached at [^ :]*:\([0-9][0-9]*\).*/\1/p' "$RT" | head -n1)
  HOST=$(sed -n 's/.* can be reached at \([^ :]*\):[0-9].*/\1/p' "$RT" | head -n1)
  IFACE=$(sed -n 's/.*(interface \([0-9][0-9]*\)).*/\1/p' "$RT" | head -n1)
  rm -f "$RT"
  [ -n "$HOST" ] || continue
  GHOST=${HOST%.}
  HOSTLC=$(printf '%s' "$GHOST" | sed 's/\.local$//' | tr 'A-Z' 'a-z')
  if [ -n "$SELF" ] && [ "$HOSTLC" = "$SELF" ]; then SELFHIT=1; else SELFHIT=0; fi
  NSHA=$(printf '%s' "$NAME" | shasum -a 256 | cut -c1-12)
  GT=$(mktemp)
  /usr/bin/dns-sd -G v4 "$GHOST" >"$GT" 2>&1 &
  GP=$!
  sleep 2
  kill "$GP" 2>/dev/null
  wait "$GP" 2>/dev/null
  IP4=$(awk '$2=="Add"{print $6}' "$GT" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -vE '^(169\.254\.|127\.|0\.0\.0\.0)$' | head -n1)
  rm -f "$GT"
  if [ -n "$IP4" ]; then
    echo "rdlink_endpoint ip=$IP4 port=$PORT if=$IFACE is_mac_self=$SELFHIT name_sha=$NSHA  (LAN-routable: target this from Windows)"
  else
    V6=$(mktemp)
    /usr/bin/dns-sd -G v6 "$GHOST" >"$V6" 2>&1 &
    VP=$!
    sleep 2
    kill "$VP" 2>/dev/null
    wait "$VP" 2>/dev/null
    IP6=$(awk '$2=="Add"{print $6}' "$V6" | grep -iE '^fe80:' | head -n1)
    rm -f "$V6"
    echo "rdlink_endpoint ip4=none ip6=${IP6:-none} port=$PORT if=$IFACE is_mac_self=$SELFHIT name_sha=$NSHA  (link-local only -> direct link, NOT reachable over LAN from Windows)"
  fi
done
rm -f "$TMP"
'@

$remote = $remoteTemplate.Replace('__SECONDS__', "$Seconds")
$remote = $remote -replace "`r", ''
# base64 delivery (PowerShell mangles embedded quotes passed as a native .exe arg)
$b64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($remote))
$remoteCmd = "echo $b64 | openssl base64 -d -A | /bin/sh"

$sshArgs = @('-i', $key, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', $Mac, $remoteCmd)

Write-Output "Resolving _rdlink._tcp endpoints from $Mac (browse ${Seconds}s + resolve)..."
$output = $null
foreach ($attempt in 1, 2) {
    try {
        $output = & $ssh @sshArgs 2>&1
        if ($LASTEXITCODE -eq 0) { break }
        Write-Output "SSH attempt $attempt exited $LASTEXITCODE; link is intermittent, retrying once..."
    }
    catch { Write-Output "SSH attempt $attempt failed: $($_.Exception.Message)" }
    Start-Sleep -Seconds 2
}
if ($LASTEXITCODE -ne 0) {
    throw "Resolution did not complete (SSH exit $LASTEXITCODE). The Mac link is intermittent; rerun. No state was changed."
}

Write-Output '----- endpoints -----'
$any = $false
$output | ForEach-Object {
    Write-Output $_
    if ($_ -match 'is_mac_self=0') { $any = $true }
}
Write-Output '---------------------'
if ($any) {
    Write-Output 'Pick the is_mac_self=0 line whose ip matches the iPad (Settings > Wi-Fi), then run:'
    Write-Output "  & '.\scripts\test-rdlink-reachability.ps1' -EndpointHost <ip> -Port <port>"
}
else {
    Write-Output 'No non-Mac (iPad) _rdlink endpoint with a routable IPv4 was found on the LAN.'
    Write-Output 'Ensure the iPad is on Wi-Fi and (per T1) a Sidecar session is live, then rerun.'
}
