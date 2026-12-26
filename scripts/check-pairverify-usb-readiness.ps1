#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param()

# Read-only and sanitized: never emit device instance IDs or snapshot contents.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
try {
    $presentDevices = @(Get-PnpDevice -PresentOnly)
    $ipads = @($presentDevices | Where-Object {
        $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\'
    })
    $devices = @(foreach ($ipad in $ipads) {
        $service = [string](Get-PnpDeviceProperty -InstanceId $ipad.InstanceId `
            -KeyName 'DEVPKEY_Device_Service').Data
        [pscustomobject]@{ Status = [string]$ipad.Status; Service = $service }
    })
    $appleDevices = @(foreach ($device in $presentDevices) {
        if ($device.InstanceId -match '^USB\\VID_05AC&PID_([0-9A-F]{4})(?:&MI_([0-9A-F]{2}))?\\') {
            $productId = $Matches[1]
            $interfaceNumber = $Matches[2]
            $service = [string](Get-PnpDeviceProperty -InstanceId $device.InstanceId `
                -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
            $problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId `
                -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
            [pscustomobject]@{
                ProductId = $productId
                InterfaceNumber = $interfaceNumber
                Status = [string]$device.Status
                Service = $service
                ProblemCode = $problem
            }
        }
    })
    $snapshot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) `
        'OpenSidecarUsbDiagnostic\diagnostic-binding.json'
    $driverGatePassed = $devices.Count -eq 1 -and
        $devices[0].Service -eq 'OpenSidecarUsbDriver' -and
        $devices[0].Status -eq 'OK'
    $driverQuery = [ordered]@{ Attempted = $false; ExitCode = $null; Phase = $null; OperationStatus = $null; Ready = $false }
    $ctl = Join-Path (Get-OpenSidecarPackageRoot (Split-Path $PSScriptRoot -Parent)) 'usb-diagnostic-package\OpenSidecarUsbCtl.exe'
    if ($driverGatePassed -and (Test-Path -LiteralPath $ctl -PathType Leaf)) {
        # status is a GET_MODE query, never SET_MODE/configure/release.
        # Only the numeric state line is returned; suppress all raw tool output.
        $driverQuery.Attempted = $true
        $queryLines = @(& $ctl status 2>&1)
        $driverQuery.ExitCode = $LASTEXITCODE
        foreach ($line in $queryLines) {
            if ([string]$line -match '^phase=(\d+) configurations=\d+ selected=\d+ status=(0x[0-9a-fA-F]+)$') {
                $driverQuery.Phase = [int]$Matches[1]
                $driverQuery.OperationStatus = $Matches[2]
            }
        }
        $driverQuery.Ready = $driverQuery.ExitCode -eq 0 -and $driverQuery.Phase -eq 1
    }
    [pscustomobject]@{
        ReadOnly = $true
        IPadCount = $ipads.Count
        Devices = $devices
        PresentAppleUsbDevices = $appleDevices
        BindingSnapshotExists = Test-Path -LiteralPath $snapshot -PathType Leaf
        DiagnosticDriverGatePassed = $driverGatePassed
        DriverQuery = [pscustomobject]$driverQuery
        FullHardwareReadinessVerified = $false
        AuthAttempted = $false
    } | ConvertTo-Json -Depth 4
} catch {
    [pscustomobject]@{
        ReadOnly = $true
        Result = 'device_status_query_failed'
        ErrorType = $_.Exception.GetType().Name
        AuthAttempted = $false
    } | ConvertTo-Json
    exit 1
}
