#Requires -Version 7.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateRange(30,600)][int]$WaitSeconds=300,
      [ValidateRange(5,30)][int]$ProbeSeconds=30,
      [string]$LogDirectory='')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory -Kind windows-sidecar-warm-reconnect
$captureExit = $null; $runnerErrorType = ''
function Get-ConnectedIPadParent {
    @(Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$'
    })
}
try {
    $probe = Join-Path (Get-OpenSidecarPackageRoot $root) 'usb-trigger\Release\OpenSidecarNativeProbe.exe'
    if (!(Test-Path -LiteralPath $probe -PathType Leaf)) { throw 'Probe binary missing.' }
    Write-SidecarCaptureStatus $captureLog (@{event='experiment';kind='warm_receiver_host_change';cold_start_proven=$false;video_sent=$false} | ConvertTo-Json -Compress)
    if (@(Get-ConnectedIPadParent).Count -ne 0) { throw 'Start with iPad disconnected from Windows USB.' }
    Write-SidecarCaptureStatus $captureLog 'WAITING_FOR_IPAD_ON_WINDOWS: connect iPad to Mac, start Sidecar and confirm the desktop.'
    Write-SidecarCaptureStatus $captureLog 'Keep Sidecar open. Unplug from Mac and connect directly to Windows USB while ContinuityDisplay remains open.'
    Write-SidecarCaptureStatus $captureLog 'This waits for the device and runs one current-endpoint USB probe. It installs or loads no driver and sends no video.'
    Write-SidecarCaptureStatus $captureLog 'Watch the iPad during the probe; handle any system PIN/approval there. A short visual-result choice follows.'
    $deadline = [Environment]::TickCount64 + $WaitSeconds*1000L
    $target = $null
    while ([Environment]::TickCount64 -lt $deadline) {
        $parents = @(Get-ConnectedIPadParent)
        if ($parents.Count -gt 1) { throw 'Multiple iPad parents.' }
        if ($parents.Count -eq 1) { $target = $parents[0]; break }
        Start-Sleep -Milliseconds 500
    }
    if ($null -eq $target) { throw 'iPad connection wait expired.' }
    $ready = $false
    $readyDeadline = [Environment]::TickCount64 + 15000
    $lastState = ''
    do {
        $parents = @(Get-ConnectedIPadParent)
        if ($parents.Count -ne 1) { throw 'iPad disappeared or became ambiguous during enumeration.' }
        $target = $parents[0]
        $service = $null; $problem = $null
        try {
            $service = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
            $problem = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
        } catch { }
        $state = @{event='windows_usb_detected';parent_count=1;diagnostic_binding=($service -eq 'OpenSidecarUsbDriver');problem_free=($null -ne $problem -and $problem -eq 0);status_ok=($target.Status -eq 'OK')} | ConvertTo-Json -Compress
        if ($state -ne $lastState) { Write-SidecarCaptureStatus $captureLog $state; $lastState = $state }
        $ready = $service -eq 'OpenSidecarUsbDriver' -and $null -ne $problem -and $problem -eq 0 -and $target.Status -eq 'OK'
        if ($ready) { break }
        if ($service -and $service -ne 'OpenSidecarUsbDriver') { break }
        Start-Sleep -Milliseconds 500
    } while ([Environment]::TickCount64 -lt $readyDeadline)
    if (!$ready) {
        throw 'Existing USB binding is not ready; no automatic driver change performed.'
    }
    & (Join-Path $PSScriptRoot 'run-usb-sidecar-systeminfo-probe.ps1') -DiscoverEndpoint -Seconds $ProbeSeconds 6>&1 | ForEach-Object {
        $line = [string]$_
        Add-Content -LiteralPath $captureLog.ReportPath -Value $line -Encoding utf8
        Write-Output $line
    }
    $visualChoices = @(
        [System.Management.Automation.Host.ChoiceDescription]::new('&Nessuna nuova richiesta', 'Nessun cambiamento significativo osservato.'),
        [System.Management.Automation.Host.ChoiceDescription]::new('&PIN o autorizzazione', 'E comparsa una richiesta sul dispositivo; non inserire il PIN nel terminale.'),
        [System.Management.Automation.Host.ChoiceDescription]::new('&Desktop visibile', 'E apparso un desktop; il probe non invia video e non ne prova la sorgente.'),
        [System.Management.Automation.Host.ChoiceDescription]::new('&Chiusura app', 'ContinuityDisplay si e chiusa durante il cambio host.')
    )
    $visual = $Host.UI.PromptForChoice('Esito visivo iPad', 'Scegli il risultato osservato durante la prova.', $visualChoices, 0)
    $visualNames = @('no_new_prompt','pin_or_approval','desktop_visible_source_unproven','app_closed')
    Write-SidecarCaptureStatus $captureLog (@{event='operator_visual_result';result=$visualNames[$visual];windows_video_proven=$false} | ConvertTo-Json -Compress)
    Write-SidecarCaptureStatus $captureLog (@{event='experiment_finished';native_result_must_be_read=$true;cold_start_proven=$false;sidecar_admitted=$false;video_sent=$false} | ConvertTo-Json -Compress)
    $captureExit = 0
} catch {
    $runnerErrorType = $_.Exception.GetType().Name
} finally {
    Complete-SidecarCaptureLog -Record $captureLog -ExitCode $captureExit -RunnerErrorType $runnerErrorType
    Write-Host "Sanitized report: $($captureLog.ReportPath)"
    Write-Host "Latest capture: $($captureLog.LatestPath)"
}
if ($runnerErrorType -or $null -eq $captureExit -or $captureExit -ne 0) {
    throw 'Warm reconnect probe failed or its prerequisites were not met; read the saved sanitized log.'
}
