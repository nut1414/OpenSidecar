# Logging for sanitized operator captures. Never use a transcript or log SSH stderr.
function New-SidecarCaptureLog {
    param([Parameter(Mandatory)][string]$Directory,
          [ValidateSet('mac-sidecar-activation','mac-sidecar-lifecycle','mac-sidecar-trigger-history','mac-sidecar-trigger-route','sidecar-relay-payload','sidecar-relay-bytes','windows-sidecar-warm-reconnect','windows-sidecar-network-systeminfo','windows-sidecar-network-display')][string]$Kind='mac-sidecar-activation')
    $null = New-Item -ItemType Directory -Path $Directory -Force
    $prefix = $Kind.Replace('mac-sidecar-', 'mac-usb-sidecar-') + '-'
    $filename = $prefix + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.log'
    $record = [pscustomobject]@{
        ReportPath = Join-Path $Directory $filename
        LatestPath = Join-Path $Directory 'latest-sidecar-capture.json'
        Metadata = [ordered]@{
            schema = 1; kind = $Kind; report_file = $filename
            started_utc = [DateTime]::UtcNow.ToString('o'); status = 'running'
            exit_code = $null; runner_error_type = $null
        }
    }
    $record.Metadata | ConvertTo-Json -Compress | Set-Content -LiteralPath $record.ReportPath -Encoding utf8
    $record.Metadata | ConvertTo-Json -Compress | Set-Content -LiteralPath $record.LatestPath -Encoding utf8
    return $record
}

function Write-SidecarCaptureStatus {
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$Message)
    Add-Content -LiteralPath $Record.ReportPath -Value $Message -Encoding utf8
    Write-Host $Message
}

function Complete-SidecarCaptureLog {
    param([Parameter(Mandatory)]$Record, [Nullable[int]]$ExitCode,
          [string]$RunnerErrorType = '')
    $Record.Metadata.status = if ($RunnerErrorType -or $null -eq $ExitCode -or $ExitCode -ne 0) { 'failed' } else { 'completed' }
    $Record.Metadata.exit_code = $ExitCode
    $Record.Metadata.runner_error_type = if ($RunnerErrorType) { $RunnerErrorType } else { $null }
    $Record.Metadata['finished_utc'] = [DateTime]::UtcNow.ToString('o')
    $Record.Metadata | ConvertTo-Json -Compress | Add-Content -LiteralPath $Record.ReportPath -Encoding utf8
    $Record.Metadata | ConvertTo-Json -Compress | Set-Content -LiteralPath $Record.LatestPath -Encoding utf8
}
