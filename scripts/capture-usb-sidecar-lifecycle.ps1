#Requires -Version 7.0
[CmdletBinding()]
param([ValidateRange(60,300)][int]$ActionTimeoutSeconds=180,
      [ValidateRange(15,90)][int]$ActiveSeconds=30,
      [ValidateRange(10,60)][int]$StoppedSeconds=25,
      [switch]$IncludeReconnect,
      [string]$LogDirectory='',
      [string]$MacSshTarget=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacSshTarget -KeyPath $MacSshKey
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory -Kind mac-sidecar-lifecycle
$captureExit = $null
$runnerErrorType = ''
$process = $null
$stderrDrain = $null
$completed = $false
try {
    $inspector = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'inspect-active-sidecar-services.ps1') -Raw
    $match = [regex]::Match($inspector, "(?s)python3 -u - <<'PY'\r?\n(.*?)\r?\nPY")
    if (!$match.Success) { throw 'USB mapper unavailable.' }
    $mapper = ($match.Groups[1].Value -split '(?m)^services=\{\}', 2)[0]
    if (!$mapper.Contains('interface_usb') -or !$mapper.Contains('def canonical(')) { throw 'USB mapper incomplete.' }
    $common = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_usb_activation_capture.py') -Raw
    $collector = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_usb_lifecycle_capture.py') -Raw
    $reconnectFlag = if ($IncludeReconnect) { 'True' } else { 'False' }
    $remote = ('COMMON_SOURCE=' + (ConvertTo-Json -InputObject $common -Compress)) + "`n" +
              ('MAPPER_SOURCE=' + (ConvertTo-Json -InputObject $mapper -Compress)) + "`n" +
              "ACTION_TIMEOUT=$ActionTimeoutSeconds`nACTIVE_SECONDS=$ActiveSeconds`nSTOP_SECONDS=$StoppedSeconds`nINCLUDE_RECONNECT=$reconnectFlag`n" + $collector
    $remote = $remote.Replace("`r", '')
    $bootstrap = 'python3 -u -c ''import sys; n=int(sys.stdin.buffer.readline()); source=sys.stdin.buffer.read(n); exec(compile(source, "<sidecar-lifecycle>", "exec"))'''
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $macSsh.Ssh
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardInputEncoding = [System.Text.UTF8Encoding]::new($false)
    $startInfo.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    foreach ($argument in @('-i', $macSsh.KeyPath, '-o', 'IdentitiesOnly=yes',
                            '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
                            '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3',
                            $macSsh.Target, $bootstrap)) {
        $startInfo.ArgumentList.Add($argument)
    }
    Write-SidecarCaptureStatus $captureLog 'FULL_LIFECYCLE: stop Sidecar and disconnect iPad USB from the Mac before running.'
    Write-SidecarCaptureStatus $captureLog 'Follow the prompts. ENTER confirms an action; F reports failure. Keep the current iPad lock state.'
    Write-SidecarCaptureStatus $captureLog 'Sanitized logs, DNS-SD Add/Rmv, USB mapping, TCP/UDP sockets and process changes; no sudo or packet bodies.'
    if ($IncludeReconnect) {
        Write-SidecarCaptureStatus $captureLog 'Reconnect test included: unplug while Sidecar is active, then reconnect USB without clicking Sidecar or entering a new PIN.'
    }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (!$process.Start()) { throw 'SSH process did not start.' }
    $stderrDrain = $process.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
    $process.StandardInput.WriteLine([System.Text.Encoding]::UTF8.GetByteCount($remote))
    $process.StandardInput.Write($remote)
    $process.StandardInput.Flush()
    $pendingAction = $null
    $ignoredLines = 0
    $readLineTask = $process.StandardOutput.ReadLineAsync()
    while ($true) {
        if ($readLineTask.Wait(100)) {
            $line = $readLineTask.GetAwaiter().GetResult()
            if ($null -eq $line) { break }
            $entry = $null
            try { $entry = $line | ConvertFrom-Json -ErrorAction Stop } catch { $ignoredLines++ }
            if ($null -ne $entry -and $entry.event -is [string]) {
                Add-Content -LiteralPath $captureLog.ReportPath -Value $line -Encoding utf8
                if ($entry.event -eq 'operator_action') {
                    # Discard earlier keystrokes: every acknowledgement belongs to this prompt.
                    while ([Console]::KeyAvailable) { $null = [Console]::ReadKey($true) }
                    $pendingAction = $entry.action
                    Write-Host $entry.prompt -ForegroundColor Yellow
                    Write-Host 'Complete the action, then press ENTER (or F for failure).'
                } elseif ($entry.event -eq 'phase_begin') {
                    Write-Host ("Recording phase: " + $entry.phase)
                } elseif ($entry.event -eq 'lifecycle_complete') {
                    $completed = $true
                }
            }
            $readLineTask = $process.StandardOutput.ReadLineAsync()
        }
        if ($pendingAction -and [Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            if ($key.Key -eq [ConsoleKey]::Enter -or $key.Key -eq [ConsoleKey]::F) {
                $result = if ($key.Key -eq [ConsoleKey]::Enter) { 'done' } else { 'failed' }
                $ack = @{ack=$pendingAction;result=$result} | ConvertTo-Json -Compress
                $process.StandardInput.WriteLine($ack)
                $process.StandardInput.Flush()
                $pendingAction = $null
            }
        }
    }
    if (!$process.WaitForExit(5000)) { throw 'SSH did not exit after capture.' }
    $captureExit = $process.ExitCode
    if ($captureExit -eq 0 -and !$completed) { $runnerErrorType = 'IncompleteLifecycle' }
    Write-SidecarCaptureStatus $captureLog (@{event='runner_summary';ignored_nonjson_lines=$ignoredLines;ssh_stderr_saved=$false} | ConvertTo-Json -Compress)
} catch {
    $runnerErrorType = $_.Exception.GetType().Name
} finally {
    if ($null -ne $process) {
        try {
            if (!$process.HasExited) {
                $process.StandardInput.Close()
                if (!$process.WaitForExit(8000)) { $process.Kill(); $null = $process.WaitForExit(3000) }
            }
        } catch { if (!$runnerErrorType) { $runnerErrorType = 'RunnerCleanupFailed' } }
        $process.Dispose()
    }
    Complete-SidecarCaptureLog -Record $captureLog -ExitCode $captureExit -RunnerErrorType $runnerErrorType
    Write-Host "Sanitized report: $($captureLog.ReportPath)"
    Write-Host "Latest capture: $($captureLog.LatestPath)"
}
if ($runnerErrorType -or $null -eq $captureExit -or $captureExit -ne 0) {
    throw 'Lifecycle capture incomplete or failed; the saved log contains sanitized status and partial observations.'
}
