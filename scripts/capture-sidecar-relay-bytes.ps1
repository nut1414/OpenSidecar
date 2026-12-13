#Requires -Version 7.0
[CmdletBinding()]
param([string]$LogDirectory='', [string]$MacAddress=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY, [switch]$Unattended)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacAddress -KeyPath $MacSshKey
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory -Kind 'sidecar-relay-bytes'
$captureExit = $null; $runnerErrorType = ''
try {
    $source = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_relay_bytes_capture.py') -Raw
    Write-SidecarCaptureStatus $captureLog 'SIDECAR_RELAY_BYTES: iPad on Mac USB. Stop Sidecar and close ContinuityDisplay first so the relay agent spawns fresh.'
    Write-SidecarCaptureStatus $captureLog 'Gentle capture: hooks only event sends, dumps the first few com.apple.sidecar event NSData payloads as hex, then detaches to minimise session disruption.'
    Write-SidecarCaptureStatus $captureLog 'At bytes_capture_ready connect Sidecar ONCE. The capture ends on its own after a few control events.'
    $null = if ($Unattended) { '' } else { Read-Host 'Get the iPad on the Mac over USB with Sidecar stopped, then press Enter to arm the capture' }
    $launcher = @'
import json, os, subprocess, tempfile
def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)
try:
    directory = tempfile.mkdtemp(prefix='opensidecar-bytes-')
    path = os.path.join(directory, 'sidecar_relay_bytes_capture.py')
    with open(path, 'w') as stream: stream.write(OBSERVER_SOURCE)
    command = 'command script import ' + path
    process = subprocess.Popen(['/usr/bin/lldb', '--no-lldbinit', '--batch', '-o', command, '-o', 'quit'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    failed, ready, complete, omitted = False, False, False, 0
    ALLOW = ('bytes_capture_ready', 'bytes_capture_failed', 'bytes_capture_complete',
             'bytes_symbol_coverage', 'bytes_message', 'bytes_wait_for_process')
    for line in process.stdout:
        if not line.startswith('OS2_BYTES '):
            omitted += 1
            continue
        try: entry = json.loads(line[len('OS2_BYTES '):])
        except ValueError:
            omitted += 1
            continue
        event = entry.get('event')
        if event not in ALLOW:
            omitted += 1
            continue
        failed |= event == 'bytes_capture_failed'
        ready |= event == 'bytes_capture_ready'
        if event == 'bytes_capture_complete':
            complete = True
            failed |= not entry.get('detached', False)
        print(json.dumps(entry), flush=True)
    code = process.wait()
    emit('bytes_runner_summary', lldb_exit=code, ready=ready, complete=complete,
         ignored_output_lines=omitted, raw_output_saved=False)
    raise SystemExit(0 if code == 0 and ready and complete and not failed else 2)
except Exception as error:
    emit('bytes_runner_failed', error_type=type(error).__name__, details_omitted=True)
    raise SystemExit(2)
'@
    $remote = ('OBSERVER_SOURCE=' + (ConvertTo-Json -InputObject $source -Compress)) + "`n" + $launcher
    $remote.Replace("`r", '') | & $macSsh.Ssh -i $macSsh.KeyPath -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 $macSsh.Target 'python3 -u -' 2>&1 | ForEach-Object {
        $line = [string]$_; $entry = $null
        try { $entry = $line | ConvertFrom-Json -ErrorAction Stop } catch { }
        if ($entry -and $entry.event -in @('bytes_capture_ready','bytes_capture_failed','bytes_capture_complete','bytes_symbol_coverage','bytes_message','bytes_wait_for_process','bytes_runner_summary','bytes_runner_failed')) {
            Write-SidecarCaptureStatus $captureLog $line
            if ($entry.event -eq 'bytes_wait_for_process') { Write-Host 'Start Sidecar once from the Mac now: the relay is awaited at launch.' }
            if ($entry.event -eq 'bytes_capture_ready') { Write-Host 'CAPTURE READY: connect Sidecar once now (desktop visible). It detaches on its own after a few events.' }
        } else {
            $category = if ($line -match '(?i)permission denied|access is denied|operation not permitted') { 'access_denied' } else { 'ssh_stderr_or_nonjson' }
            Write-SidecarCaptureStatus $captureLog (@{event='ssh_diagnostic';category=$category;raw_text_saved=$false} | ConvertTo-Json -Compress)
        }
    }
    $captureExit = $LASTEXITCODE
    if ($captureExit -eq 0) {
        if ($Unattended) {
            Write-SidecarCaptureStatus $captureLog (@{event='operator_mac_trigger_result';mac_desktop_visible=$null;windows_trigger_proven=$false} | ConvertTo-Json -Compress)
        } else {
            $choices = @(
                [Management.Automation.Host.ChoiceDescription]::new('&Works', 'Sidecar showed the Mac desktop.'),
                [Management.Automation.Host.ChoiceDescription]::new('&Does not work', 'Sidecar did not show the desktop.')
            )
            $visual = $Host.UI.PromptForChoice('Mac confirmation', 'Did Sidecar start or reconnect and show the desktop?', $choices, 1)
            Write-SidecarCaptureStatus $captureLog (@{event='operator_mac_trigger_result';mac_desktop_visible=($visual -eq 0);windows_trigger_proven=$false} | ConvertTo-Json -Compress)
        }
    } else {
        Write-SidecarCaptureStatus $captureLog 'Capture unavailable or incomplete. Do not change security settings or repeat with sudo; the saved metadata identifies the failed stage.'
    }
} catch { $runnerErrorType = $_.Exception.GetType().Name }
finally {
    Complete-SidecarCaptureLog -Record $captureLog -ExitCode $captureExit -RunnerErrorType $runnerErrorType
    Write-Host "Sanitized report: $($captureLog.ReportPath)"
    Write-Host "Latest capture: $($captureLog.LatestPath)"
}
if ($runnerErrorType -or $null -eq $captureExit -or $captureExit -ne 0) {
    throw 'Sidecar relay bytes capture failed or is incomplete; read the saved sanitized log.'
}
