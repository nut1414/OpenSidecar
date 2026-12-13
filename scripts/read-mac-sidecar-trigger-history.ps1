#Requires -Version 5.1
[CmdletBinding()]
param([string]$SourceReport='',
      [string]$LogDirectory='',
      [string]$MacSshTarget=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacSshTarget -KeyPath $MacSshKey
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
if ([IO.Path]::GetFileName($SourceReport) -ne $SourceReport -or $SourceReport -notlike 'mac-usb-sidecar-lifecycle-*.log') {
    throw 'SourceReport must be a lifecycle report filename, not a path.'
}
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory -Kind mac-sidecar-trigger-history
$captureExit = $null; $runnerErrorType = ''
try {
    $events = @(Get-Content -LiteralPath (Join-Path $root ('run-logs\'+$SourceReport)) | ForEach-Object {
        try { $_ | ConvertFrom-Json -ErrorAction Stop } catch { }
    })
    $timestamp = $events | Where-Object { $_.event -eq 'mac_log' -and $_.log_timestamp } | Select-Object -First 1
    $startEvent = $events | Where-Object { $_.event -eq 'capture_start' } | Select-Object -First 1
    $endEvent = $events | Where-Object { $_.event -eq 'lifecycle_complete' } | Select-Object -Last 1
    if (!$timestamp -or !$startEvent -or !$endEvent) { throw 'Exact lifecycle time window unavailable.' }
    $anchor = [DateTimeOffset]::Parse($timestamp.log_timestamp, [Globalization.CultureInfo]::InvariantCulture)
    $start = $anchor.AddSeconds(-[double]$timestamp.observed_after_seconds - 5).ToString('yyyy-MM-dd HH:mm:ss')
    $end = $anchor.AddSeconds([double]$endEvent.elapsed_seconds - [double]$timestamp.observed_after_seconds + 5).ToString('yyyy-MM-dd HH:mm:ss')
    $common = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_usb_activation_capture.py') -Raw
    $reader = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_trigger_history.py') -Raw
    $remote = ('COMMON_SOURCE='+(ConvertTo-Json -InputObject $common -Compress)) + "`n" +
              ('START_TIME='+(ConvertTo-Json -InputObject $start -Compress)) + "`n" +
              ('END_TIME='+(ConvertTo-Json -InputObject $end -Compress)) + "`n" + $reader
    Write-SidecarCaptureStatus $captureLog (@{event='source_capture';report_file=$SourceReport;start_mac_local=$start;end_mac_local=$end} | ConvertTo-Json -Compress)
    Write-SidecarCaptureStatus $captureLog 'Read-only analysis of the already captured interval. No Sidecar start, USB action or setting change.'
    $ssh = $macSsh.Ssh
    $remote.Replace("`r", '') | & $ssh -i $macSsh.KeyPath -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 $macSsh.Target 'python3 -u -' 2>&1 | ForEach-Object {
        $line = [string]$_
        $parsed = $null
        try { $parsed = $line | ConvertFrom-Json -ErrorAction Stop } catch { }
        if ($null -ne $parsed -and $parsed.event -in @('history_start','history_observation','history_summary','history_failed')) {
            Add-Content -LiteralPath $captureLog.ReportPath -Value $line -Encoding utf8
            Write-Output $line
        } else {
            $category = if ($line -match '(?i)permission denied|access is denied|operation not permitted') { 'access_denied' }
                        elseif ($line -match '(?i)timed out|timeout') { 'timeout' }
                        elseif ($line -match '(?i)refused') { 'connection_refused' }
                        elseif ($line -match '(?i)host key verification') { 'host_key_verification' }
                        elseif ($line -match '(?i)no route|network is unreachable') { 'network_unreachable' }
                        else { 'unclassified_stderr_or_nonjson' }
            $safe = @{event='ssh_diagnostic';category=$category;raw_text_saved=$false} | ConvertTo-Json -Compress
            Add-Content -LiteralPath $captureLog.ReportPath -Value $safe -Encoding utf8
            Write-Output $safe
        }
    }
    $captureExit = $LASTEXITCODE
} catch { $runnerErrorType = $_.Exception.GetType().Name }
finally {
    Complete-SidecarCaptureLog -Record $captureLog -ExitCode $captureExit -RunnerErrorType $runnerErrorType
    Write-Host "Sanitized report: $($captureLog.ReportPath)"
    Write-Host "Latest capture: $($captureLog.LatestPath)"
}
if ($runnerErrorType -or $null -eq $captureExit -or $captureExit -ne 0) {
    throw 'Historical analysis failed or incomplete; see the saved sanitized log.'
}
