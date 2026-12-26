[CmdletBinding()]
param(
    [ValidateRange(10, 300)][int]$Seconds = 30,
    [Parameter(Mandatory)][string]$CredentialTargetPath,
    [Parameter(Mandatory)][string]$CredentialResultPath,
    [Parameter(Mandatory)][string]$HostProfilePath,
    [Parameter(Mandatory)][string]$NativeSelfInfoPath,
    [string]$NwPathStreamProfilePath,
    [string]$DiagnosticUnverifiedMediaUuid,
    [switch]$RouteWatch,
    [switch]$RelayOpenDiagnostic,
    [switch]$PointerInput,
    [switch]$PrepareOnly
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$repoRoot = Split-Path $PSScriptRoot -Parent
$probe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
if (!(Test-Path -LiteralPath $probe -PathType Leaf)) {
    throw 'Build OpenSidecarNativeProbe Release before launching the WinUSB host.'
}

$requiredFiles = @($CredentialTargetPath, $CredentialResultPath,
    $HostProfilePath, $NativeSelfInfoPath)
if ($NwPathStreamProfilePath) { $requiredFiles += $NwPathStreamProfilePath }
foreach ($path in $requiredFiles) {
    $item = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Host input must be a regular non-reparse file: $path"
    }
}
if ($NwPathStreamProfilePath -and $Seconds -lt 15) {
    throw 'NWPath-enabled host mode requires at least 15 seconds (5 seconds for route discovery and 10 seconds for the host session).'
}
if (($RouteWatch -or $RelayOpenDiagnostic) -and !$NwPathStreamProfilePath) {
    throw 'Route and Relay-open diagnostic modes require -NwPathStreamProfilePath.'
}
if (($RouteWatch -and $RelayOpenDiagnostic) -or
    (($RouteWatch -or $RelayOpenDiagnostic) -and $PointerInput)) {
    throw 'Route, Relay-open diagnostic, and PointerInput select different host operations and cannot be combined.'
}
if ($DiagnosticUnverifiedMediaUuid) {
    if (!$NwPathStreamProfilePath -or $RouteWatch -or $RelayOpenDiagnostic) {
        throw '-DiagnosticUnverifiedMediaUuid requires host mode and -NwPathStreamProfilePath; it cannot be used with route-watch modes.'
    }
    if ($DiagnosticUnverifiedMediaUuid -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        throw 'DiagnosticUnverifiedMediaUuid must be a canonical UUID (8-4-4-4-12 hex digits).'
    }
}

$arguments = @()
if ($RelayOpenDiagnostic) {
    Write-Warning 'Relay-open diagnostic sends one SidecarRelay type-3 event after route verification. A packet or timeout does not prove admission; it does not send SidecarCore init or start video.'
    $arguments += '--winusb-ncm-watch-relay-open'
} elseif ($RouteWatch) {
    Write-Warning 'Route watch forwards the caller-supplied streamID for route diagnostics only. The profile is not proof that this ID belongs to the authenticated peer/session; no media is started.'
    $arguments += '--winusb-ncm-watch-route'
} else {
    $hostMode = if ($PointerInput) {
        '--winusb-companion-host-pointer-ncm4'
    } else {
        '--winusb-companion-host-ncm4'
    }
    if ($PointerInput) {
        Write-Warning 'PointerInput opts into case-4 pointer injection on the uniquely resolved OpenSidecar display after authenticated HIDRelay acceptance.'
    }
    $arguments += @($hostMode, [string]$Seconds)
}
$arguments += @((Get-Item -LiteralPath $CredentialTargetPath).FullName,
    (Get-Item -LiteralPath $CredentialResultPath).FullName,
    (Get-Item -LiteralPath $HostProfilePath).FullName,
    (Get-Item -LiteralPath $NativeSelfInfoPath).FullName)
if ($NwPathStreamProfilePath) {
    $arguments += (Get-Item -LiteralPath $NwPathStreamProfilePath).FullName
}
if ($DiagnosticUnverifiedMediaUuid) {
    Write-Warning 'Diagnostic AVC media mode uses an explicitly supplied, unverified session UUID. It does not prove Sidecar admission or displayed video.'
    $arguments += "--diagnostic-unverified-media-uuid=$DiagnosticUnverifiedMediaUuid"
}

if ($PrepareOnly) {
    [ordered]@{ executable = $probe; arguments = @($arguments) } | ConvertTo-Json -Depth 3
    exit 0
}

# The native watcher only sees interfaces already bound to WinUSB with the
# OpenSidecar interface GUID. MI ordinals alone cannot establish active USB
# configuration, CDC Union membership, or which interfaces carry NCM. This
# read-only advisory keeps the watcher usable when the device is plugged in
# after launch, or when PnpDevice isn't available.
try {
    $pnputil = Join-Path $env:SystemRoot 'System32\pnputil.exe'
    if (!(Test-Path -LiteralPath $pnputil -PathType Leaf)) { throw 'pnputil is unavailable.' }
    $pnpText = (& $pnputil /enum-devices /connected /deviceids 2>$null | Out-String)
    if ($LASTEXITCODE -ne 0) { throw 'pnputil could not enumerate connected devices.' }
    $appleIds = [regex]::Matches($pnpText,
        '(?im)USB\\VID_05AC&PID_12AB(?:&MI_[0-9A-F]{2})?\\[^\s"'']+')
    if ($appleIds.Count -gt 0) {
        $presentInterfaces = @($appleIds | ForEach-Object {
            if ($_.Value -match '&MI_([0-9A-F]{2})\\') { "MI_$($Matches[1])" }
        } | Sort-Object -Unique)
        if ($presentInterfaces.Count -eq 0) {
            Write-Warning 'An Apple USB parent is present, but no MI interface nodes were found in this snapshot. This does not identify the active configuration; the host will continue watching for registered NCM interface paths.'
        } else {
            Write-Verbose ("Apple USB interface-number shapes observed: " +
                ($presentInterfaces -join ', ') +
                '. They do not prove NCM/Union membership or WinUSB GUID registration.')
        }
    }
} catch {
    Write-Warning 'Could not inspect current Apple USB PnP interfaces; the native watcher will still run.'
}

& $probe @arguments
exit $LASTEXITCODE
