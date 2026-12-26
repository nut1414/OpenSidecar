#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param()

# Read-only and sanitized: never emit device instance IDs or snapshot contents.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$snapshotExists = $null
$stage = 'snapshot'
try {
    $snapshot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) `
        'OpenSidecarUsbDiagnostic\diagnostic-binding.json'
    $snapshotExists = Test-Path -LiteralPath $snapshot -PathType Leaf -ErrorAction Stop
    $stage = 'inventory'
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
    $stage = 'driver_query'
    $driverGatePassed = $devices.Count -eq 1 -and
        $devices[0].Service -eq 'OpenSidecarUsbDriver' -and
        $devices[0].Status -eq 'OK'
    $driverQuery = [ordered]@{
        Attempted = $false; ExitCode = $null; Phase = $null; OperationStatus = $null
        Failure = $null; Win32Error = $null; Selected = $null; Configurations = $null
        ControlStatus = $null; UsbStatus = $null; InterfaceCount = $null; ModeReadback = $null; Ready = $false
    }
    $ctl = Join-Path (Get-OpenSidecarPackageRoot (Split-Path $PSScriptRoot -Parent)) 'usb-diagnostic-package\OpenSidecarUsbCtl.exe'
    if ($driverGatePassed -and (Test-Path -LiteralPath $ctl -PathType Leaf)) {
        # status is a GET_MODE query, never SET_MODE/configure/release.
        # Only the numeric state line is returned; suppress all raw tool output.
        $driverQuery.Attempted = $true
        # Windows PowerShell 5.1 can turn redirected native stderr into a
        # terminating error. Keep the exit code and snapshot in that case.
        $previous = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $queryLines = @(& $ctl status 2>&1)
            $driverQuery.ExitCode = $LASTEXITCODE
        } finally { $ErrorActionPreference = $previous }
        $states = 0
        foreach ($line in $queryLines) {
            if ([string]$line -match '^phase=(\d+) configurations=(\d+) selected=(\d+) status=(0x[0-9a-fA-F]+)$') {
                $states++
                $driverQuery.Phase = [int]$Matches[1]
                $driverQuery.Configurations = [int]$Matches[2]
                $driverQuery.Selected = [int]$Matches[3]
                $driverQuery.OperationStatus = $Matches[4]
            } elseif ([string]$line -match '^GET_MODE=([0-9a-f]{8})$') {
                $driverQuery.ModeReadback = $Matches[1].ToLowerInvariant()
            } elseif ([string]$line -match '^(?:Need exactly one diagnostic iPad; found (\d{1,10}), )?(open|IOCTL|enumeration) error (\d{1,10})$') {
                if ($Matches.ContainsKey(1)) { $driverQuery.InterfaceCount = [long]$Matches[1] }
                $driverQuery.Failure = $Matches[2]
                $driverQuery.Win32Error = [long]$Matches[3]
            } elseif ([string]$line -match '^last_control request=0x45 function=0x17 value=0x0 status=(0x[0-9a-f]{1,8}) usb_status=(0x[0-9a-f]{1,8}) ') {
                $driverQuery.ControlStatus = $Matches[1]
                $driverQuery.UsbStatus = $Matches[2]
            }
        }
        $driverQuery.Ready = $states -eq 1 -and $driverQuery.ExitCode -eq 0 -and
            $driverQuery.Phase -eq 1 -and $driverQuery.Selected -eq 0 -and
            $driverQuery.Configurations -in 1..255 -and $driverQuery.OperationStatus -eq '0x00000000' -and
            !$driverQuery.Failure -and !$driverQuery.ControlStatus
    }
    [pscustomobject]@{
        ReadOnly = $true
        IPadCount = $ipads.Count
        Devices = $devices
        PresentAppleUsbDevices = $appleDevices
        BindingSnapshotExists = $snapshotExists
        DiagnosticDriverGatePassed = $driverGatePassed
        DriverQuery = [pscustomobject]$driverQuery
        FullHardwareReadinessVerified = $false
        AuthAttempted = $false
    } | ConvertTo-Json -Depth 4
} catch {
    [pscustomobject]@{
        ReadOnly = $true
        Result = 'device_status_query_failed'
        FailedStage = $stage
        BindingSnapshotExists = $snapshotExists
        ErrorType = $_.Exception.GetType().Name
        AuthAttempted = $false
    } | ConvertTo-Json
    exit 1
}
