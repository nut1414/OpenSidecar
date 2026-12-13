#Requires -Version 7.0
[CmdletBinding()]
param([string]$LogDirectory='',
      [string]$MacSshTarget=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacSshTarget -KeyPath $MacSshKey
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory -Kind 'mac-sidecar-trigger-route'
$captureExit = $null; $runnerErrorType = ''
try {
    $source = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_trigger_route_capture.py') -Raw
    Write-SidecarCaptureStatus $captureLog 'MAC_TRIGGER_ROUTE: iPad on Mac USB. Stop Sidecar and close ContinuityDisplay first.'
    Write-SidecarCaptureStatus $captureLog 'Observes rapportd for 60 seconds with LLDB, without sudo or security changes. Target getters can briefly pause the process. Saves scalar metadata only.'
    Write-SidecarCaptureStatus $captureLog 'Start Sidecar ONCE on the Mac only after route_capture_ready appears. Observe the iPad and complete any approval there.'
    $null = Read-Host 'Get the iPad on the Mac over USB with Sidecar stopped, then press Enter to arm the capture'
    $launcher = @'
import json, os, subprocess, tempfile
def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)
try:
    # Public observer source only. No raw LLDB log or target memory dump.
    directory = tempfile.mkdtemp(prefix='opensidecar-route-')
    path = os.path.join(directory, 'sidecar_trigger_route_capture.py')
    with open(path, 'w') as stream: stream.write(OBSERVER_SOURCE)
    command = 'command script import ' + path
    process = subprocess.Popen(['/usr/bin/lldb', '--no-lldbinit', '--batch', '-o', command, '-o', 'quit'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    failed, ready, complete, omitted = False, False, False, 0
    for line in process.stdout:
        if not line.startswith('OS2_ROUTE '):
            omitted += 1
            continue
        try: entry = json.loads(line[len('OS2_ROUTE '):])
        except ValueError:
            omitted += 1
            continue
        event = entry.get('event')
        if event not in ('route_capture_ready', 'route_capture_failed', 'route_capture_complete',
                         'route_symbol_coverage', 'route_message', 'route_selector_discovery',
                         'route_connection_properties'):
            omitted += 1
            continue
        failed |= event == 'route_capture_failed'
        ready |= event == 'route_capture_ready'
        if event == 'route_capture_complete':
            complete = True
            failed |= not entry.get('detached', False) or entry.get('evaluation_errors', 0) > 0
        print(json.dumps(entry), flush=True)
    code = process.wait()
    emit('route_runner_summary', lldb_exit=code, ready=ready, complete=complete,
         ignored_output_lines=omitted, raw_output_saved=False)
    raise SystemExit(0 if code == 0 and ready and complete and not failed else 2)
except Exception as error:
    emit('route_runner_failed', error_type=type(error).__name__, details_omitted=True)
    raise SystemExit(2)
'@
    $remote = ('OBSERVER_SOURCE=' + (ConvertTo-Json -InputObject $source -Compress)) + "`n" + $launcher
    $remote.Replace("`r", '') | & $macSsh.Ssh -i $macSsh.KeyPath -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 $macSsh.Target 'python3 -u -' 2>&1 | ForEach-Object {
        $line = [string]$_; $entry = $null
        try { $entry = $line | ConvertFrom-Json -ErrorAction Stop } catch { }
        if ($entry -and $entry.event -in @('route_capture_ready','route_capture_failed','route_capture_complete','route_symbol_coverage','route_message','route_selector_discovery','route_connection_properties','route_runner_summary','route_runner_failed')) {
            Write-SidecarCaptureStatus $captureLog $line
            if ($entry.event -eq 'route_capture_ready') { Write-Host 'Start Sidecar once from the Mac now. Wait for the capture to finish.' }
        } else {
            $category = if ($line -match '(?i)permission denied|access is denied|operation not permitted') { 'access_denied' } else { 'ssh_stderr_or_nonjson' }
            Write-SidecarCaptureStatus $captureLog (@{event='ssh_diagnostic';category=$category;raw_text_saved=$false} | ConvertTo-Json -Compress)
        }
    }
    $captureExit = $LASTEXITCODE
    if ($captureExit -eq 0) {
        $choices = @(
            [Management.Automation.Host.ChoiceDescription]::new('&Works', 'Sidecar showed the Mac desktop.'),
            [Management.Automation.Host.ChoiceDescription]::new('&Does not work', 'The normal start from the Mac did not show the desktop.')
        )
        $visual = $Host.UI.PromptForChoice('Mac confirmation', 'Did Sidecar start from the Mac during the capture?', $choices, 1)
        Write-SidecarCaptureStatus $captureLog (@{event='operator_mac_trigger_result';mac_desktop_visible=($visual -eq 0);windows_trigger_proven=$false} | ConvertTo-Json -Compress)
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
    throw 'Mac trigger route capture failed or is incomplete; read the saved sanitized log.'
}
