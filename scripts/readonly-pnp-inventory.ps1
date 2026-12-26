function ConvertFrom-OpenSidecarPnPUtilUsbInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines,[string]$SnapshotInstanceId)

    # PnPUtil keeps the DEVPKEY names stable across Windows display languages.
    # Parse only the three fields needed for this inventory and never return an
    # instance ID, which may contain a device serial number.
    $records = [Collections.Generic.List[object]]::new()
    $current = [ordered]@{InstanceId=$null;Service=$null;ProblemCode=$null}
    $pending = $null
    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            if ($current.InstanceId) {
                $record = New-OpenSidecarRedactedUsbRecord -Current $current -SnapshotInstanceId $SnapshotInstanceId
                if ($record) { $records.Add($record) }
                $current = [ordered]@{InstanceId=$null;Service=$null;ProblemCode=$null}
            }
            $pending = $null
            continue
        }
        if ($line -match '^\s*DEVPKEY_Device_(InstanceId|Service|ProblemCode)\s+\[') {
            $propertyName = $Matches[1]
            if ($propertyName -eq 'InstanceId' -and $current.InstanceId) {
                $record = New-OpenSidecarRedactedUsbRecord -Current $current -SnapshotInstanceId $SnapshotInstanceId
                if ($record) { $records.Add($record) }
                $current = [ordered]@{InstanceId=$null;Service=$null;ProblemCode=$null}
            }
            $pending = $propertyName
            continue
        }
        if ($pending -and $line -match '^\s{8,}(.+?)\s*$') {
            $value = $Matches[1].Trim()
            if ($pending -eq 'ProblemCode') {
                if ($value -match '\((\d+)\)\s*$') { $current.ProblemCode = [int]$Matches[1] }
                elseif ($value -match '^\d+$') { $current.ProblemCode = [int]$value }
            } else { $current[$pending] = $value }
            $pending = $null
        }
    }
    $record = New-OpenSidecarRedactedUsbRecord -Current $current -SnapshotInstanceId $SnapshotInstanceId
    if ($record) { $records.Add($record) }
    return @($records.ToArray())
}

function New-OpenSidecarRedactedUsbRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Current,[string]$SnapshotInstanceId)
    if ($Current.InstanceId -notmatch '^USB\\VID_05AC&PID_([0-9A-F]{4})\\[^&\\]+$') { return $null }
    $productId = $Matches[1].ToUpperInvariant()
    [pscustomobject]@{ProductId=$productId;MatchesCurrentDiagnosticProduct=($productId -eq '12AB');
        Service=$Current.Service;ProblemCode=$Current.ProblemCode;
        MatchesRestoreSnapshot=($SnapshotInstanceId -and $Current.InstanceId -ieq $SnapshotInstanceId)}
}

function Get-OpenSidecarPnPUtilUsbInventory {
    [CmdletBinding()]
    param([string]$SnapshotInstanceId)
    $output = @(& pnputil.exe /enum-devices /connected /class USBDevice /properties 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) { throw 'PnPUtil read-only USB inventory failed' }
    $candidates = @(ConvertFrom-OpenSidecarPnPUtilUsbInventory -Lines @($output | ForEach-Object { [string]$_ }) -SnapshotInstanceId $SnapshotInstanceId)
    [pscustomobject]@{Candidates=$candidates;Complete=$true;Source='pnputil'}
}

function ConvertFrom-OpenSidecarPnPUtilNcmInterfaceInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines)

    # PnPUtil's full connected-device listing is the read-only fallback when
    # Get-PnpDevice is unavailable. Keep InstanceId transient and only pass it
    # to the redacting converter below.
    $devices = [Collections.Generic.List[object]]::new()
    $current = [ordered]@{InstanceId=$null;Service=$null;ProblemCode=$null}
    $pending = $null
    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*DEVPKEY_Device_(InstanceId|Service|ProblemCode)\s+\[') {
            $propertyName = $Matches[1]
            if ($propertyName -eq 'InstanceId' -and $current.InstanceId) {
                $devices.Add([pscustomobject]$current)
                $current = [ordered]@{InstanceId=$null;Service=$null;ProblemCode=$null}
            }
            $pending = $propertyName
            continue
        }
        if ($pending -and $line -match '^\s{8,}(.+?)\s*$') {
            $value = $Matches[1].Trim()
            if ($pending -eq 'ProblemCode') {
                if ($value -match '\((\d+)\)\s*$') { $current.ProblemCode = [int]$Matches[1] }
                elseif ($value -match '^\d+$') { $current.ProblemCode = [int]$value }
            } else { $current[$pending] = $value }
            $pending = $null
        }
    }
    if ($current.InstanceId) { $devices.Add([pscustomobject]$current) }
    $inventory = ConvertFrom-OpenSidecarNcmInterfaceInventory -Devices @($devices.ToArray())
    # This fallback has no selected-parent join. Keep observed aggregate node
    # states, but never expose a device-level function pair or health result.
    $inventory.State = 'parent_correlation_unavailable'
    $inventory.Scope = 'all_matching_product_nodes_unverified_parent'
    $inventory.ParentCorrelationComplete = $false
    $inventory.EnumerationCompletenessVerified = $false
    $inventory.NcmNegotiationVerified = $false
    $inventory.Function2ControlAndDataPresent = $null
    $inventory.Function4ControlAndDataPresent = $null
    $inventory.Function2ControlAndDataProblemFree = $null
    $inventory.Function4ControlAndDataProblemFree = $null
    return $inventory
}

function ConvertFrom-OpenSidecarNcmInterfaceInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Devices)

    # Report only the interface number and ordinary PnP state. Instance IDs
    # contain device serials, so they are parsed for MI_02..MI_05 and discarded.
    $found = @{}
    foreach ($device in $Devices) {
        if (!$device -or [string]$device.InstanceId -notmatch '^USB\\VID_05AC&PID_12AB&MI_(0[2345])\\') { continue }
        $interface = 'MI_' + $Matches[1]
        $problemCode = $null
        if ($null -ne $device.ProblemCode -and "$($device.ProblemCode)" -match '^\d+$') {
            $problemCode = [int]$device.ProblemCode
        }
        $service = if ($device.Service -is [string] -and $device.Service.Length -le 128) { $device.Service } else { $null }
        $status = if ($device.Status -is [string] -and $device.Status.Length -le 64) { $device.Status } else { $null }
        if ($found.ContainsKey($interface)) {
            # Duplicate devnodes for one MI function are combined
            # conservatively: one healthy node must not hide a problem or
            # unknown state on another node.
            $prior = $found[$interface]
            if ($prior.Status -cne 'OK' -or $status -cne 'OK') { $prior.Status = 'ProblemOrUnknown' }
            if ($prior.Service -cne $service) { $prior.Service = $null }
            if ($null -eq $prior.ProblemCode -or $null -eq $problemCode) {
                $prior.ProblemCode = $null
            } elseif ($prior.ProblemCode -ne 0 -or $problemCode -ne 0) {
                if ($prior.ProblemCode -eq 0) { $prior.ProblemCode = $problemCode }
            }
            $prior.DuplicateNodeCount++
        } else {
            $found[$interface] = [pscustomobject]@{
                Interface=$interface;Present=$true;Status=$status;Service=$service;ProblemCode=$problemCode;DuplicateNodeCount=1
            }
        }
    }

    $interfaceNames = @('MI_02','MI_03','MI_04','MI_05')
    $interfaces = @($interfaceNames | ForEach-Object {
        if ($found.ContainsKey($_)) { $found[$_] }
        else { [pscustomobject]@{Interface=$_;Present=$false;Status=$null;Service=$null;ProblemCode=$null;DuplicateNodeCount=0} }
    })
    $function2ProblemFree = ($found.ContainsKey('MI_02') -and $found.ContainsKey('MI_03') -and
        $found['MI_02'].Status -ceq 'OK' -and $found['MI_03'].Status -ceq 'OK' -and
        $null -ne $found['MI_02'].ProblemCode -and $found['MI_02'].ProblemCode -eq 0 -and
        $null -ne $found['MI_03'].ProblemCode -and $found['MI_03'].ProblemCode -eq 0)
    $function4ProblemFree = ($found.ContainsKey('MI_04') -and $found.ContainsKey('MI_05') -and
        $found['MI_04'].Status -ceq 'OK' -and $found['MI_05'].Status -ceq 'OK' -and
        $null -ne $found['MI_04'].ProblemCode -and $found['MI_04'].ProblemCode -eq 0 -and
        $null -ne $found['MI_05'].ProblemCode -and $found['MI_05'].ProblemCode -eq 0)
    [pscustomobject]@{
        State='enumerated_read_only'
        Scope='unverified'
        ParentCorrelationComplete=$false
        EnumerationCompletenessVerified=$false
        NcmNegotiationVerified=$false
        PresentInterfaceCount=@($interfaces | Where-Object Present).Count
        DuplicateNodeCount=(@($interfaces | Measure-Object -Property DuplicateNodeCount -Sum).Sum)
        Function2ControlAndDataPresent=($found.ContainsKey('MI_02') -and $found.ContainsKey('MI_03'))
        Function4ControlAndDataPresent=($found.ContainsKey('MI_04') -and $found.ContainsKey('MI_05'))
        # PnP presence alone can include problem devices. Keep this separate
        # from pair presence; callers decide when config switching makes a
        # missing pair a blocker.
        Function2ControlAndDataProblemFree=$function2ProblemFree
        Function4ControlAndDataProblemFree=$function4ProblemFree
        Interfaces=$interfaces
    }
}
