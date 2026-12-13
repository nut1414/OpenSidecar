# Register OpenSidecar's WinUSB device-interface GUID on the already-bound
# mode-3 NCM function nodes MI_04 and MI_05, or remove only our GUID with -Restore.
# This changes PnP registry metadata; unplug/reconnect the iPad before discovery.
# It does not bind a driver, change the USB configuration, or send USB requests.
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Restore)

$ErrorActionPreference = 'Stop'
$interfaceGuid = '{06D2E94A-7A17-4F62-A6E5-9732D5B94A80}'
$targets = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -match '^USB\\VID_05AC&PID_12AB&MI_0[45]\\'
})
if ($targets.Count -ne 2) {
    throw "Expected the two present mode-3 NCM function nodes MI_04 and MI_05; found $($targets.Count)."
}

$changes = [System.Collections.Generic.List[object]]::new()
try {
    foreach ($target in $targets) {
        $subkeyPath = "SYSTEM\CurrentControlSet\Enum\$($target.InstanceId)\Device Parameters"
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subkeyPath, $true)
        if ($null -eq $key) { throw "Cannot open device parameters for $($target.InstanceId)." }
        try {
            $valueName = 'DeviceInterfaceGUIDs'
            $hadValue = @($key.GetValueNames() | Where-Object { $_ -ieq $valueName }).Count -gt 0
            $oldKind = if ($hadValue) { $key.GetValueKind($valueName) } else {
                [Microsoft.Win32.RegistryValueKind]::MultiString
            }
            $oldValues = if ($hadValue) {
                $key.GetValue($valueName, $null,
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            } else { $null }
            if ($hadValue -and $oldKind -ne [Microsoft.Win32.RegistryValueKind]::MultiString) {
                throw "Refusing to rewrite unexpected $valueName value type on $($target.InstanceId)."
            }
            $values = @()
            if ($hadValue) { $values = @($oldValues | ForEach-Object { [string]$_ }) }

            if ($Restore) {
                $next = @($values | Where-Object { $_ -ine $interfaceGuid })
                if ($next.Count -eq $values.Count) { continue }
                if ($next.Count -eq 0) {
                    $key.DeleteValue($valueName, $false)
                } else {
                    $key.SetValue($valueName, [string[]]$next,
                        [Microsoft.Win32.RegistryValueKind]::MultiString)
                }
                $changes.Add([pscustomobject]@{
                    Key = $subkeyPath; Old = $oldValues; Kind = $oldKind; Had = $true
                })
            } else {
                if ($values | Where-Object { $_ -ieq $interfaceGuid }) { continue }
                $next = @($values) + $interfaceGuid
                $key.SetValue($valueName, [string[]]$next,
                    [Microsoft.Win32.RegistryValueKind]::MultiString)
                $changes.Add([pscustomobject]@{
                    Key = $subkeyPath; Old = $oldValues; Kind = $oldKind; Had = $hadValue
                })
            }
        } finally {
            $key.Dispose()
        }
    }
} catch {
    foreach ($change in $changes) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($change.Key, $true)
        if ($null -eq $key) { continue }
        try {
            if ($change.Had) {
                $key.SetValue('DeviceInterfaceGUIDs', $change.Old, $change.Kind)
            } else {
                $key.DeleteValue('DeviceInterfaceGUIDs', $false)
            }
        } finally {
            $key.Dispose()
        }
    }
    throw
}

if ($Restore) {
    Write-Output 'Removed only the OpenSidecar interface GUID. Reconnect the iPad to refresh registered interfaces.'
} else {
    Write-Output "Registered $interfaceGuid on MI_04 and MI_05. Reconnect the iPad before calling WinUSB discovery."
}
