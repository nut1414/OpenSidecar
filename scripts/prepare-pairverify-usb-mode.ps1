#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ref]$ModeRequested, [string]$ExpectedInstance, [string]$ExpectedInf)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$repoRoot = Split-Path $PSScriptRoot -Parent
$ctl = Join-Path (Get-OpenSidecarPackageRoot $repoRoot) 'usb-diagnostic-package\OpenSidecarUsbCtl.exe'
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
Test-UsbDiagnosticPackage -RepoRoot $repoRoot | Out-Null
$targets = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$'
})
if ($targets.Count -ne 1) { throw 'Expected exactly one connected iPad parent' }
if ($ExpectedInstance -and ($targets[0].InstanceId -ne $ExpectedInstance -or
    !$ExpectedInf -or (Get-PnpDeviceProperty -InstanceId $targets[0].InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data -ne $ExpectedInf)) {
    throw 'Reattached parent or driver changed.'
}
$service = (Get-PnpDeviceProperty -InstanceId $targets[0].InstanceId -KeyName 'DEVPKEY_Device_Service').Data
if ($service -ne 'OpenSidecarUsbDriver') { throw 'Expected diagnostic binding' }

function Invoke-ModeControl([string]$Command) {
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $lines = @(& $ctl $Command 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    $rows = @($lines | ForEach-Object {
        if ([string]$_ -match '^phase=(\d+) configurations=(\d+) selected=(\d+) status=(0x[0-9a-fA-F]+)$') {
            [pscustomobject]@{Phase=[int]$Matches[1]; Configurations=[int]$Matches[2]; Selected=[int]$Matches[3]; Status=$Matches[4]}
        }
    })
    if ($rows.Count -ne 1) { throw 'Missing or ambiguous driver state' }
    $modes = @($lines | ForEach-Object {
        if ([string]$_ -match '^GET_MODE=([0-9a-fA-F]{8})$') { $Matches[1].ToLowerInvariant() }
    })
    if ($modes.Count -ne 1) { throw 'Missing or ambiguous USB mode readback' }
    [pscustomobject]@{Command=$Command; ExitCode=$code; State=$rows[0]; ModeReadback=$modes[0]}
}

function Get-PairVerifyModeAction([string]$ModeReadback) {
    # Exact measured readbacks, not inferred USB configuration numbers.
    if ($ModeReadback -eq '05030300') { return 'preserve' }
    if ($ModeReadback -eq '03030300') { return 'request_once' }
    return 'stop'
}

$before = Invoke-ModeControl 'status'
if ($before.ExitCode -eq 0 -and $before.State.Selected -ne 0) {
    # A previous probe was ended mid-run and left the diagnostic configuration
    # selected. Deconfigure it before checking readiness.
    Write-Output 'USB_MODE_PREPARATION: releasing the previous configuration.'
    $released = Invoke-ModeControl 'release'
    if ($released.ExitCode -ne 0) { throw 'Failed to release the previous USB configuration' }
    Start-Sleep -Seconds 2
    $before = Invoke-ModeControl 'status'
}
if ($before.ExitCode -ne 0 -or $before.State.Phase -ne 1 -or $before.State.Selected -ne 0) {
    throw 'Mode preparation requires Ready and no selected configuration'
}
$before | ConvertTo-Json -Depth 4
$action = Get-PairVerifyModeAction $before.ModeReadback
if ($action -eq 'preserve') {
    Write-Output 'USB_MODE_PREPARATION: measured mode already active; SET_MODE skipped.'
    return
}
if ($action -ne 'request_once') { throw 'Unrecognized mode readback; no mode request sent' }
if ($ModeRequested) {
    if ($ModeRequested.Value) { throw 'Mode change already requested. Waiting for USB reattachment.' }
    $ModeRequested.Value = $true
}
Write-Output 'USB_MODE_PREPARATION: one SET_MODE3 request; no auth.'
$mode = Invoke-ModeControl 'mode3'
$mode | ConvertTo-Json -Depth 4
# SET_MODE can cancel its own control request; only subsequent fresh state
# establishes readiness. Never send another SET_MODE automatically.
if ($ExpectedInstance) { Start-Sleep -Milliseconds 250 }
else { Start-Sleep -Seconds 2 }
& (Join-Path $PSScriptRoot 'recover-pairverify-usb-device.ps1')
# The resume caller already rechecks the exact parent and INF before
# selecting configuration 5. Avoid another full inventory during the gap.
if (!$ExpectedInstance) { & (Join-Path $PSScriptRoot 'check-pairverify-usb-readiness.ps1') }
$after = Invoke-ModeControl 'status'
$after | ConvertTo-Json -Depth 4
if ($after.ExitCode -ne 0 -or $after.State.Phase -ne 1 -or
    $after.State.Selected -ne 0 -or (Get-PairVerifyModeAction $after.ModeReadback) -ne 'preserve') {
    throw 'Mode preparation did not reach the measured ready mode; auth not started'
}
