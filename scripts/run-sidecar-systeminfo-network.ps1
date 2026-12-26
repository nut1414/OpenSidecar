#Requires -Version 7.0
[CmdletBinding()]
param([string]$EndpointHost,
      [ValidateRange(5,60)][int]$Seconds=45,
      [switch]$RelayDisplay,
      [string]$LogDirectory='',
      [string]$MacSshTarget=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacSshTarget -KeyPath $MacSshKey
if (!$EndpointHost) { throw 'Pass -EndpointHost with the iPad Wi-Fi/link-local address measured for this run.' }
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
$logKind = if ($RelayDisplay) { 'windows-sidecar-network-display' } else { 'windows-sidecar-network-systeminfo' }
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory -Kind $logKind
$captureExit = $null; $runnerErrorType = ''
try {
    $address = $null
    if (![Net.IPAddress]::TryParse($EndpointHost, [ref]$address) -or
        $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'A current IPv4 address is required.' }
    $probe = Join-Path (Get-OpenSidecarPackageRoot $root) 'usb-trigger\Release\OpenSidecarNativeProbe.exe'
    $target = Join-Path $root '.phase-a-private\windows-import\target.json'
    $credential = Join-Path $root '.phase-a-private\pairing-export\identity-rapport-self-clone.dpapi'
    foreach ($path in @($probe,$target,$credential)) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Required probe or protected input is unavailable.' }
    }
    Write-SidecarCaptureStatus $captureLog 'NETWORK_SYSTEMINFO_CONTROL: keep iPad on Mac USB. Stop Sidecar on the Mac; close ContinuityDisplay on iPad if it is still open.'
    Write-SidecarCaptureStatus $captureLog 'Do not start Sidecar during this test. Windows sends one authenticated _systemInfo using a freshly discovered port; no _streamStart or video.'
    if ($RelayDisplay) {
        Write-SidecarCaptureStatus $captureLog 'APPLICATION_OPEN_PROBE: after _systemInfo, send one documented Relay display-open and one Display service request on the same connection. No init or video; sender identity/event-route compatibility remains unproven.'
    }
    Write-SidecarCaptureStatus $captureLog 'Observe the iPad. Handle any PIN/approval there, then choose the visual result at the end.'
    $null = Read-Host 'Get the iPad on the Mac over USB with Sidecar stopped and ContinuityDisplay closed. Press Enter when ready'
    Write-SidecarCaptureStatus $captureLog '{"event":"operator_initial_state_confirmed","mac_usb_attached":true,"sidecar_stopped":true,"continuitydisplay_closed":true}'
    $inspector = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'inspect-active-sidecar-services.ps1') -Raw
    $match = [regex]::Match($inspector, "(?s)python3 -u - <<'PY'\r?\n(.*?)\r?\nPY")
    if (!$match.Success) { throw 'USB mapper unavailable.' }
    $mapper = ($match.Groups[1].Value -split '(?m)^services=\{\}', 2)[0]
    if (!$mapper.Contains('interface_usb') -or !$mapper.Contains('def canonical(')) { throw 'USB mapper incomplete.' }
    $common = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_usb_activation_capture.py') -Raw
    $discovery = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\discover_usb_rdlink_endpoint.py') -Raw
    $remote = ('COMMON_SOURCE='+(ConvertTo-Json -InputObject $common -Compress)) + "`n" +
              ('MAPPER_SOURCE='+(ConvertTo-Json -InputObject $mapper -Compress)) + "`n" + $discovery
    $portCandidates = @()
    $ssh = $macSsh.Ssh
    $remote.Replace("`r", '') | & $ssh -i $macSsh.KeyPath -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 $macSsh.Target 'python3 -u -' 2>&1 | ForEach-Object {
        $line = [string]$_; $entry = $null
        try { $entry = $line | ConvertFrom-Json -ErrorAction Stop } catch { }
        if ($entry -and $entry.event -in @('endpoint_discovery_summary','rdlink_endpoint','endpoint_discovery_failed')) {
            Add-Content -LiteralPath $captureLog.ReportPath -Value $line -Encoding utf8
            Write-Output $line
            if ($entry.event -eq 'rdlink_endpoint' -and $entry.candidates -eq 1 -and
                $entry.port -ge 1 -and $entry.port -le 65535) { $portCandidates += [int]$entry.port }
        } else {
            $category = if ($line -match '(?i)permission denied|access is denied|operation not permitted') { 'access_denied' } else { 'ssh_stderr_or_nonjson' }
            Write-SidecarCaptureStatus $captureLog (@{event='ssh_diagnostic';category=$category;raw_text_saved=$false} | ConvertTo-Json -Compress)
        }
    }
    $discoveryExit = $LASTEXITCODE
    if ($discoveryExit -ne 0 -or $portCandidates.Count -ne 1) {
        $captureExit = $discoveryExit
        throw 'A unique fresh RDLink endpoint was not discovered; no native connection attempted.'
    }
    Write-SidecarCaptureStatus $captureLog (@{event='native_probe_start';endpoint_source='fresh_mac_usb5_dns';port=$portCandidates[0];probe_sha256=(Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash;usb_transport_proven=$false} | ConvertTo-Json -Compress)
    $nativeMode = if ($RelayDisplay) { '--rdlink-relay-display-network' } else { '--rdlink-systeminfo-network' }
    & $probe $nativeMode $EndpointHost "$($portCandidates[0])" "$Seconds" $target $credential 2>&1 | ForEach-Object {
        $line = [string]$_; $entry = $null
        try { $entry = $line | ConvertFrom-Json -ErrorAction Stop } catch { }
        if ($entry -and $entry.mode -in @('rdlink-systeminfo-network','rdlink-verify-wifi','rdlink-relay-display-network')) {
            Add-Content -LiteralPath $captureLog.ReportPath -Value $line -Encoding utf8
            Write-Output $line
        } else {
            if ($line -match '"error":"(usage|bad_arguments|winrt_init|target_usb_binding|credential_load|wsastartup)"') {
                Write-SidecarCaptureStatus $captureLog (@{event='native_error';stage=$Matches[1];raw_text_saved=$false} | ConvertTo-Json -Compress)
            } else {
                Write-SidecarCaptureStatus $captureLog '{"event":"native_nonjson_output","raw_text_saved":false}'
            }
        }
    }
    $captureExit = $LASTEXITCODE
    $visualChoices = @(
        [Management.Automation.Host.ChoiceDescription]::new('&Nessun cambiamento', 'Nessuna nuova UI osservata.'),
        [Management.Automation.Host.ChoiceDescription]::new('&PIN o consenso', 'E comparsa una richiesta sull iPad.'),
        [Management.Automation.Host.ChoiceDescription]::new('&ContinuityDisplay aperta', 'L app si e aperta durante la prova, ma nessun video Windows e stato inviato.')
    )
    $visual = $Host.UI.PromptForChoice('Esito visivo iPad', 'Non avviare Sidecar dal Mac. Cosa e apparso durante il probe Windows?', $visualChoices, 0)
    $visualNames = @('no_change','pin_or_consent','continuitydisplay_opened')
    Write-SidecarCaptureStatus $captureLog (@{event='operator_visual_result';result=$visualNames[$visual];video_sent=$false;usb_transport_proven=$false;sidecar_admitted=$false} | ConvertTo-Json -Compress)
    $pinChoices = @(
        [Management.Automation.Host.ChoiceDescription]::new('&Non richiesto', 'Non e stato richiesto un PIN o uno sblocco.'),
        [Management.Automation.Host.ChoiceDescription]::new('&Richiesto e completato', 'PIN/sblocco/autorizzazione completati sul dispositivo durante il test.'),
        [Management.Automation.Host.ChoiceDescription]::new('&Incompleto', 'La richiesta e comparsa ma non e stata completata entro il test.')
    )
    $pin = $Host.UI.PromptForChoice('PIN / sblocco iPad', 'Indica soltanto lo stato, non il valore del PIN.', $pinChoices, 0)
    $pinNames = @('not_requested','requested_and_completed','requested_not_completed')
    Write-SidecarCaptureStatus $captureLog (@{event='operator_authorization_result';result=$pinNames[$pin];pin_value_collected=$false} | ConvertTo-Json -Compress)
} catch { $runnerErrorType = $_.Exception.GetType().Name }
finally {
    Complete-SidecarCaptureLog -Record $captureLog -ExitCode $captureExit -RunnerErrorType $runnerErrorType
    Write-Host "Sanitized report: $($captureLog.ReportPath)"
    Write-Host "Latest capture: $($captureLog.LatestPath)"
}
if ($runnerErrorType -or $null -eq $captureExit -or $captureExit -ne 0) {
    throw 'Network control probe failed or was rejected; the saved log includes the sanitized result.'
}
