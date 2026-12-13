# Fixed action for the on-demand task. Run from its installed directory.
#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$ctl = Join-Path $PSScriptRoot 'OpenSidecarUsbCtl.exe'
$probe = Join-Path $PSScriptRoot 'OpenSidecarNativeProbe.exe'
$report = [ordered]@{ started_utc = [DateTime]::UtcNow.ToString('o'); stage = 'status'; released = $false }
$releaseNeeded = $false
$code = 1
function Read-ReadyUsbMode {
    # Windows PowerShell can surface redirected native stderr during re-enumeration.
    $ErrorActionPreference = 'Continue'
    $rows = @(& $ctl status 2>$null)
    $report.status_exit = $LASTEXITCODE
    if ($report.status_exit -ne 0) { return }
    $modes = @($rows -match '^GET_MODE=[0-9a-fA-F]{8}$')
    if ($modes.Count -ne 1) { return }
    $report.mode_readback = $modes[0].Substring(9)
    if (@($rows -match '^phase=1 configurations=[1-9]\d* selected=0 status=0x00000000$').Count -eq 1) {
        return $report.mode_readback
    }
}
try {
    $mode = Read-ReadyUsbMode
    $report.initial_mode = $mode
    if ($mode -eq '03030300') {
        $report.stage = 'mode3'
        # A re-enumeration can cancel the request. Only fresh readback establishes success.
        & $ctl mode3 | Out-Null
        $report.mode_request_exit = $LASTEXITCODE
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 500
            $mode = Read-ReadyUsbMode
        } while ($mode -ne '05030300' -and [DateTime]::UtcNow -lt $deadline)
    }
    if ($mode -ne '05030300') { throw 'Prepared USB mode was not observed.' }
    $releaseNeeded = $true
    foreach ($step in 'select5','ncm4','start4') {
        $report.stage = $step
        $rows = @(& $ctl $step)
        if ($LASTEXITCODE -ne 0) { throw 'NCM setup failed.' }
        if ($step -eq 'select5' -and !($rows -match ' selected=5 status=0x00000000$')) { throw 'Configuration mismatch.' }
        if ($step -eq 'start4' -and !($rows -match '^NCM4 alt=1 ')) { throw 'NCM4 is inactive.' }
    }
    $report.stage = 'route'
    $rows = @(& $probe --rdlink-route-ncm4 10)
    $report.probe_exit = $LASTEXITCODE
    $lines = @($rows -match '^\{"result":')
    if ($lines.Count -ne 1) { throw 'No unique route result.' }
    $result = $lines[0] | ConvertFrom-Json
    $countRows = @($rows -match '^\{"usb_dns_record_counts":true,')
    if ($countRows.Count -eq 1) {
        $report.dns_records = $countRows[0] | ConvertFrom-Json |
            Select-Object rdlink_ptr,rdlink_srv,companion_ptr,companion_srv,remoted_ptr,remoted_srv
    }
    $report.input_frames = $result.input_frames
    $report.output_ntbs = $result.output_ntbs
    $report.rdlink_port = $result.rdlink_port
    $report.rdlink_neighbor_resolved = $result.rdlink_neighbor_resolved
    $report.win32_error = $result.win32_error
    if ($report.probe_exit -eq 0) {
        $report.stage = 'remote_xpc_rsd'
        $rows = @(& $probe --remoted-rsd-ncm4 10)
        $report.rsd_exit = $LASTEXITCODE
        $lines = @($rows -match '^\{"remote_xpc_rsd":')
        if ($lines.Count -ne 1) { throw 'No unique RemoteXPC RSD result.' }
        $report.rsd = $lines[0] | ConvertFrom-Json |
            Select-Object remote_xpc_rsd, tcp_connected, handshake_received,
                service_count, has_remote_display, protocol_error, win32_error
        $code = if ($report.rsd_exit -eq 0 -and
            $report.rsd.remote_xpc_rsd -eq 'handshake_complete') { 0 } else { 5 }
    }
} catch {
    $code = 1
} finally {
    if ($releaseNeeded) {
        $rows = @(& $ctl release)
        $report.released = $LASTEXITCODE -eq 0 -and [bool]($rows -match ' selected=0 status=0x00000000$')
        if (!$report.released) { $code = 1 }
    }
    $report.exit_code = $code
    $report.finished_utc = [DateTime]::UtcNow.ToString('o')
    $report | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'latest.json')
}
exit $code
