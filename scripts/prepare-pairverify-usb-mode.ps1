#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ref]$ModeRequested, [string]$ExpectedInstance, [string]$ExpectedInf, [switch]$CurrentModeOnly)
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
$originalInstance = $targets[0].InstanceId
$originalInf = (Get-PnpDeviceProperty -InstanceId $originalInstance -KeyName 'DEVPKEY_Device_DriverInfPath').Data
if (!$originalInf -or ($ExpectedInstance -and ($originalInstance -ne $ExpectedInstance -or
    !$ExpectedInf -or $originalInf -ne $ExpectedInf))) {
    throw 'Reattached parent or driver changed.'
}
$service = (Get-PnpDeviceProperty -InstanceId $targets[0].InstanceId -KeyName 'DEVPKEY_Device_Service').Data
if ($service -ne 'OpenSidecarUsbDriver') { throw 'Expected diagnostic binding' }

function Invoke-ModeControl([string]$Command, [switch]$Reattaching) {
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $lines = @(& $ctl $Command 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    # The iPad can disappear before DeviceIoControl completes. A mode3 reply
    # is never evidence of the new mode, even when the command succeeds.
    if ($Command -eq 'mode3') { return [pscustomobject]@{Command=$Command; ExitCode=$code} }
    $rows = @($lines | ForEach-Object {
        if ([string]$_ -match '^phase=(\d+) configurations=(\d+) selected=(\d+) status=(0x[0-9a-fA-F]+)$') {
            [pscustomobject]@{Phase=[int]$Matches[1]; Configurations=[int]$Matches[2]; Selected=[int]$Matches[3]; Status=$Matches[4]}
        }
    })
    if ($Reattaching -and $rows.Count -eq 0 -and $code -ne 0) { return }
    if ($rows.Count -ne 1) { throw 'Missing or ambiguous driver state' }
    if ($Reattaching -and $rows[0].Phase -eq 2 -and $rows[0].Status -eq '0xc00000a3') {
        return [pscustomobject]@{Command=$Command; ExitCode=$code; State=$rows[0]; ModeReadback=$null}
    }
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
    if ($CurrentModeOnly) { throw 'Cannot resume while a USB configuration is active.' }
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
if ($CurrentModeOnly) { throw 'Expected an existing mode 5 connection. No new mode request was sent.' }
if ($ModeRequested) {
    if ($ModeRequested.Value) { throw 'Mode change already requested. Waiting for USB reattachment.' }
    $ModeRequested.Value = $true
}
Write-Output 'USB_MODE_PREPARATION: one SET_MODE3 request; no auth.'
$mode = Invoke-ModeControl 'mode3'
$mode | ConvertTo-Json -Depth 4
# Only query status while Windows rebuilds the device stack. Reject a
# different parent or driver before issuing any further USB control request.
$timer = [Diagnostics.Stopwatch]::StartNew()
$recovered = $false
for ($poll = 0; $poll -lt 40 -and $timer.Elapsed.TotalSeconds -lt 15; $poll++) {
    Start-Sleep -Milliseconds 300
    $parents = @(Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$'
    })
    if (!$parents.Count) { continue }
    if ($parents.Count -ne 1 -or $parents[0].InstanceId -ne $originalInstance) { throw 'Reattached iPad changed.' }
    if ($parents[0].Status -ne 'OK') { continue }
    $inf = (Get-PnpDeviceProperty -InstanceId $originalInstance -KeyName DEVPKEY_Device_DriverInfPath -ErrorAction SilentlyContinue).Data
    $service = (Get-PnpDeviceProperty -InstanceId $originalInstance -KeyName DEVPKEY_Device_Service -ErrorAction SilentlyContinue).Data
    if (!$inf -or !$service) { continue }
    if ($inf -ne $originalInf -or $service -ne 'OpenSidecarUsbDriver') { throw 'Reattached driver changed.' }
    $after = Invoke-ModeControl 'status' -Reattaching
    if (!$after) { continue }
    if ($after.State.Phase -eq 2 -and $after.State.Status -eq '0xc00000a3') {
        # Allow time for ordinary removal before the one targeted recovery.
        if (!$recovered -and $poll -ge 4) {
            $recovered = $true
            & (Join-Path $PSScriptRoot 'recover-pairverify-usb-device.ps1') -ExpectedInstance $originalInstance -ExpectedInf $originalInf
        }
        continue
    }
    if ($after.ExitCode -ne 0 -or $after.State.Phase -ne 1 -or $after.State.Status -ne '0x00000000' -or
        $after.State.Selected -ne 0 -or $after.State.Configurations -notin 1..255) { break }
    $action = Get-PairVerifyModeAction $after.ModeReadback
    if ($action -eq 'preserve') {
        $after | ConvertTo-Json -Depth 4
        return
    }
    if ($action -eq 'stop') { break }
}
throw 'The measured iPad did not return in the requested USB mode. No second request was sent.'
