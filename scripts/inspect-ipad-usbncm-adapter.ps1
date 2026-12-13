# Inventory only. Instance IDs, adapter GUIDs and interface indexes stay in memory.
$ErrorActionPreference = 'Stop'
$script:inventoryStage = 'pnp_enumeration'

function Get-ScopedIpv6AddressCount([guid]$AdapterGuid, [int]$InterfaceIndex) {
    $interfaces = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {
            $id = [guid]::Empty
            [guid]::TryParse($_.Id, [ref]$id) -and $id -eq $AdapterGuid
        })
    if ($interfaces.Count -ne 1 -or $interfaces[0].OperationalStatus -ne 'Up') {
        return 0
    }

    $properties = $interfaces[0].GetIPProperties()
    $ipv6 = $properties.GetIPv6Properties()
    if ($null -eq $ipv6 -or $ipv6.Index -ne $InterfaceIndex) {
        return 0
    }

    @($properties.UnicastAddresses | Where-Object {
        $_.Address.IsIPv6LinkLocal -and $_.Address.ScopeId -eq $InterfaceIndex
    }).Count
}

function Get-IpadNcmSnapshot {
    $script:inventoryStage = 'pnp_enumeration'
    $devices = @(Get-PnpDevice -PresentOnly)
    $script:inventoryStage = 'parent_selection'
    $parents = @($devices | Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^&\\]+$' })
    if ($parents.Count -ne 1) {
        return @{ Status = 'ipad_parent_not_unique'; ParentCount = $parents.Count }
    }

    $parentId = $parents[0].InstanceId
    $script:inventoryStage = 'function_selection'
    $functions = @(foreach ($device in $devices) {
        if ($device.Class -ne 'Net' -or $device.Status -ne 'OK') {
            continue
        }
        $miMatch = [regex]::Match([string]$device.InstanceId,
            '^USB\\VID_05AC&PID_12AB&(?:[^\\]*&)?MI_(02|04)\\',
            [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if (!$miMatch.Success) { continue }
        $functionInterfaceNumber = [Convert]::ToInt32($miMatch.Groups[1].Value, 16)
        $script:inventoryStage = 'function_parent_service_properties'
        $properties = @(Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName @(
            'DEVPKEY_Device_Parent', 'DEVPKEY_Device_Service', 'DEVPKEY_Device_ProblemCode'
        ))
        $owner = ($properties | Where-Object KeyName -eq 'DEVPKEY_Device_Parent').Data
        $service = ($properties | Where-Object KeyName -eq 'DEVPKEY_Device_Service').Data
        $problem = @($properties | Where-Object KeyName -eq 'DEVPKEY_Device_ProblemCode')
        if ($owner -eq $parentId -and $service -eq 'UsbNcm' -and
            $problem.Count -eq 1 -and $null -ne $problem[0].Data -and
            $problem[0].Data -eq 0) {
            [pscustomobject]@{ Device=$device; InterfaceNumber=$functionInterfaceNumber }
        }
    })
    if ($functions.Count -ne 1) {
        return @{ Status = 'healthy_ncm_function_not_unique'; ParentId = $parentId; ParentCount = 1; FunctionCount = $functions.Count }
    }

    $functionId = $functions[0].Device.InstanceId
    $functionInterfaceNumber = $functions[0].InterfaceNumber
    $script:inventoryStage = 'network_adapter_cim'
    $adapters = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.PNPDeviceID -eq $functionId })
    if ($adapters.Count -ne 1) {
        return @{ Status = 'adapter_not_unique'; ParentId = $parentId; FunctionId = $functionId; FunctionInterfaceNumber=$functionInterfaceNumber; ParentCount = 1; FunctionCount = 1; AdapterCount = $adapters.Count }
    }

    $adapter = $adapters[0]
    $guid = [guid]::Empty
    if (-not $adapter.NetEnabled -or $adapter.NetConnectionStatus -ne 2 -or
        $adapter.InterfaceIndex -le 0 -or -not [guid]::TryParse($adapter.GUID, [ref]$guid) -or
        $guid -eq [guid]::Empty) {
        return @{ Status = 'adapter_not_connected'; ParentId = $parentId; FunctionId = $functionId; FunctionInterfaceNumber=$functionInterfaceNumber; ParentCount = 1; FunctionCount = 1; AdapterCount = 1 }
    }

    $script:inventoryStage = 'scoped_ipv6_inventory'
    $linkLocalCount = Get-ScopedIpv6AddressCount $guid $adapter.InterfaceIndex
    if ($linkLocalCount -eq 0) {
        return @{ Status = 'adapter_ipv6_not_ready'; ParentId = $parentId; FunctionId = $functionId; FunctionInterfaceNumber=$functionInterfaceNumber; ParentCount = 1; FunctionCount = 1; AdapterCount = 1 }
    }
    return @{
        Status = 'connected_adapter_matched'
        ParentId = $parentId
        FunctionId = $functionId
        FunctionInterfaceNumber = $functionInterfaceNumber
        AdapterGuid = $guid
        InterfaceIndex = $adapter.InterfaceIndex
        ParentCount = 1
        FunctionCount = 1
        AdapterCount = 1
        ScopedLinkLocalCount = $linkLocalCount
    }
}

try {
    $snapshot = Get-IpadNcmSnapshot
    if ($snapshot.Status -eq 'connected_adapter_matched') {
        $after = Get-IpadNcmSnapshot
        foreach ($key in @('Status', 'ParentId', 'FunctionId', 'FunctionInterfaceNumber', 'AdapterGuid', 'InterfaceIndex', 'ScopedLinkLocalCount')) {
            if ($snapshot[$key] -ne $after[$key]) {
                $snapshot.Status = 'attachment_changed'
                break
            }
        }
    }
    [pscustomobject]@{
        Status = $snapshot.Status
        AppleParentCount = $snapshot.ParentCount
        HealthyFunctionCount = $snapshot.FunctionCount
        UsbNcmInterfaceNumber = $(if ($snapshot.FunctionCount -eq 1) { $snapshot.FunctionInterfaceNumber } else { $null })
        AdapterCount = $snapshot.AdapterCount
        InterfaceIndex = $(if ($snapshot.Status -eq 'connected_adapter_matched') { $snapshot.InterfaceIndex } else { $null })
        ScopedLinkLocalIpv6Count = $(if ($snapshot.Status -eq 'connected_adapter_matched') { $snapshot.ScopedLinkLocalCount } else { $null })
    } | ConvertTo-Json -Compress
} catch {
    # Native error text may contain device identifiers.
    $errorType = $_.Exception.GetType().Name
    if ($errorType -notmatch '^[A-Za-z][A-Za-z0-9]{0,63}$') { $errorType = 'other' }
    [pscustomobject]@{
        Status = 'inventory_unavailable'
        ErrorStage = $script:inventoryStage
        ErrorType = $errorType
    } | ConvertTo-Json -Compress
    exit 1
}
