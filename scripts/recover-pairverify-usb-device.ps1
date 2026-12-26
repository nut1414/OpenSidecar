#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$ExpectedInstance, [string]$ExpectedInf)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$repoRoot = Split-Path $PSScriptRoot -Parent
$ctl = Join-Path (Get-OpenSidecarPackageRoot $repoRoot) 'usb-diagnostic-package\OpenSidecarUsbCtl.exe'

function Read-DriverPhase {
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $lines = @(& $ctl status 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    $states = @($lines | ForEach-Object {
        if ([string]$_ -match '^phase=(\d+) configurations=\d+ selected=\d+ status=(0x[0-9a-fA-F]+)$') {
            [pscustomobject]@{Phase=[int]$Matches[1]; Status=$Matches[2]; ExitCode=$code}
        }
    })
    if ($states.Count -eq 1) { return $states[0] }
    return [pscustomobject]@{Phase=$null; Status=$null; ExitCode=$code}
}

try {
    if (!(Test-Path -LiteralPath $ctl -PathType Leaf)) { throw 'missing_ctl' }
    $targets = @(Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$'
    })
    if ($targets.Count -ne 1) { throw 'ambiguous_target' }
    $target = $targets[0]
    if ($ExpectedInstance -and ($target.InstanceId -ne $ExpectedInstance -or !$ExpectedInf -or
        (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName DEVPKEY_Device_DriverInfPath).Data -ne $ExpectedInf)) {
        throw 'changed_target'
    }
    $service = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
    if ($service -ne 'OpenSidecarUsbDriver') { throw 'wrong_service' }
    $before = Read-DriverPhase
    if ($before.Phase -ne 2 -or $before.Status -ne '0xc00000a3') {
        [pscustomobject]@{Result='restart_not_needed_or_state_unexpected'; Before=$before; RestartAttempted=$false; AuthAttempted=$false} | ConvertTo-Json -Depth 4
        return
    }
    # One targeted PnP restart; never remove/install/rebind the driver or reboot.
    # Suppress pnputil output because it includes the device instance identifier.
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $null = & (Join-Path $env:windir 'System32\pnputil.exe') '/restart-device' $target.InstanceId 2>&1
        $restartCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    $after = $null
    if ($restartCode -eq 0) {
        $deadline = (Get-Date).AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 750
            $after = Read-DriverPhase
            if ($after.ExitCode -eq 0 -and $after.Phase -eq 1) { break }
        } while ((Get-Date) -lt $deadline)
    }
    [pscustomobject]@{
        Result='targeted_device_restart_completed'
        RestartAttempted=$true
        RestartExitCode=$restartCode
        WindowsRebootRequested=($restartCode -eq 3010)
        Before=$before
        After=$after
        DriverQueryReady=($null -ne $after -and $after.ExitCode -eq 0 -and $after.Phase -eq 1)
        ModeRequestSent=$false
        AuthAttempted=$false
    } | ConvertTo-Json -Depth 4
} catch {
    [pscustomobject]@{Result='recovery_stopped'; ErrorType=$_.Exception.GetType().Name; AuthAttempted=$false} | ConvertTo-Json
    exit 1
}
