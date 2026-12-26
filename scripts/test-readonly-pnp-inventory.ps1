[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'readonly-pnp-inventory.ps1')

$fixture = @(
    '    DEVPKEY_Device_Service [Stringa]:'
    '        usbccgp'
    '    DEVPKEY_Device_InstanceId [Stringa]:'
    '        USB\VID_05AC&PID_12AB\SERIAL_MUST_NOT_ESCAPE'
    '    DEVPKEY_Device_ProblemCode [UINT32]:'
    '        0x00000000 (0)'
    ''
    '    DEVPKEY_Device_Service [Stringa]:'
    '        usbhub3'
    '    DEVPKEY_Device_InstanceId [Stringa]:'
    '        USB\VID_05AC&PID_9999\OTHER_PRIVATE_ID'
    '    DEVPKEY_Device_ProblemCode [UINT32]:'
    '        0x0000000A (10)'
    ''
    '    DEVPKEY_Device_Service [Stringa]:'
    '        AppleUsbMux'
    '    DEVPKEY_Device_InstanceId [Stringa]:'
    '        USB\VID_05AC&PID_12AB&MI_00\CHILD_INTERFACE'
    '    DEVPKEY_Device_ProblemCode [UINT32]:'
    '        0x00000000 (0)'
)
$rows = @(ConvertFrom-OpenSidecarPnPUtilUsbInventory -Lines $fixture -SnapshotInstanceId 'USB\VID_05AC&PID_12AB\SERIAL_MUST_NOT_ESCAPE')
if ($rows.Count -ne 2) { throw "Expected 2 Apple whole-device rows; found $($rows.Count)" }
$ipad = $rows | Where-Object ProductId -eq '12AB'
if (!$ipad.MatchesCurrentDiagnosticProduct -or !$ipad.MatchesRestoreSnapshot -or
    $ipad.Service -ne 'usbccgp' -or $ipad.ProblemCode -ne 0) { throw 'iPad fields or snapshot match parsed incorrectly' }
$other = $rows | Where-Object ProductId -eq '9999'
if ($other.MatchesCurrentDiagnosticProduct -or $other.Service -ne 'usbhub3' -or $other.ProblemCode -ne 10) {
    throw 'Other Apple whole-device fields parsed incorrectly'
}
$reorderedFixture = @(
    '    DEVPKEY_Device_InstanceId [String]:'
    '        USB\VID_05AC&PID_12AB\REORDERED_PRIVATE_SERIAL'
    '    DEVPKEY_Device_ProblemCode [UINT32]:'
    '        0x00000000 (0)'
    '    DEVPKEY_Device_Service [String]:'
    '        usbccgp'
)
$reordered = @(ConvertFrom-OpenSidecarPnPUtilUsbInventory -Lines $reorderedFixture)
if ($reordered.Count -ne 1 -or $reordered[0].Service -ne 'usbccgp' -or
    $reordered[0].ProblemCode -ne 0 -or
    ($reordered | ConvertTo-Json -Depth 4) -match 'REORDERED_PRIVATE_SERIAL|InstanceId') {
    throw 'PnPUtil whole-device parser lost fields when properties arrived in a different order'
}
$json = $rows | ConvertTo-Json -Depth 4
if ($json -match 'SERIAL_MUST_NOT_ESCAPE|OTHER_PRIVATE_ID|CHILD_INTERFACE|InstanceId') {
    throw 'Fallback output exposed an instance ID or child identity'
}

$ncmDevices = @(
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_01\MUX_PRIVATE_SERIAL';Status='OK';Service='AppleUsbMux';ProblemCode=0}
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_04\NCM_PRIVATE_SERIAL';Status='Error';Service='UsbNcm';ProblemCode=10}
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_05\DATA_PRIVATE_SERIAL';Status='Error';Service=$null;ProblemCode=28}
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_9999&MI_04\OTHER_PRIVATE_SERIAL';Status='OK';Service='other';ProblemCode=0}
)
$ncm = ConvertFrom-OpenSidecarNcmInterfaceInventory -Devices $ncmDevices
if ($ncm.State -ne 'enumerated_read_only' -or $ncm.PresentInterfaceCount -ne 2 -or
    $ncm.Function2ControlAndDataPresent -or !$ncm.Function4ControlAndDataPresent -or
    $ncm.Function4ControlAndDataProblemFree) {
    throw 'NCM interface presence/pair summary was incorrect'
}
if (($ncm.Interfaces | Where-Object Interface -eq 'MI_04').ProblemCode -ne 10 -or
    ($ncm.Interfaces | Where-Object Interface -eq 'MI_05').ProblemCode -ne 28 -or
    ($ncm.Interfaces | Where-Object Interface -eq 'MI_02').Present) {
    throw 'NCM interface child PnP state was not preserved correctly'
}
$ncmJson = $ncm | ConvertTo-Json -Depth 4
if ($ncmJson -match 'PRIVATE_SERIAL|InstanceId|VID_05AC') {
    throw 'NCM child inventory exposed a raw device identity'
}
$function2 = ConvertFrom-OpenSidecarNcmInterfaceInventory -Devices @(
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_02\CTRL_PRIVATE_SERIAL';Status='OK';Service='UsbNcm';ProblemCode=0}
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_03\DATA_PRIVATE_SERIAL';Status='OK';Service='WinUSB';ProblemCode=0}
)
if ($function2.PresentInterfaceCount -ne 2 -or !$function2.Function2ControlAndDataPresent -or
    $function2.Function4ControlAndDataPresent -or !$function2.Function2ControlAndDataProblemFree -or
    ($function2 | ConvertTo-Json -Depth 4) -match 'PRIVATE_SERIAL|InstanceId|VID_05AC') {
    throw 'Function 2 control/data pair was not correctly redacted and recognized'
}
$healthyNcm = ConvertFrom-OpenSidecarNcmInterfaceInventory -Devices @(
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_04\NCM_PRIVATE_SERIAL';Status='OK';Service='UsbNcm';ProblemCode=0}
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_05\DATA_PRIVATE_SERIAL';Status='OK';Service='UsbNcm';ProblemCode=0}
)
if (!$healthyNcm.Function4ControlAndDataPresent -or !$healthyNcm.Function4ControlAndDataProblemFree) {
    throw 'Healthy Function 4 control/data pair was not recognized as problem-free'
}
$unknownProblemNcm = ConvertFrom-OpenSidecarNcmInterfaceInventory -Devices @(
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_04\NCM_PRIVATE_SERIAL';Status='OK';Service='UsbNcm';ProblemCode=$null}
    [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB&MI_05\DATA_PRIVATE_SERIAL';Status='OK';Service='UsbNcm';ProblemCode=0}
)
if (!$unknownProblemNcm.Function4ControlAndDataPresent -or $unknownProblemNcm.Function4ControlAndDataProblemFree) {
    throw 'Unknown PnP problem code was incorrectly treated as healthy'
}
$pnputilNcmFixture = @(
    '    DEVPKEY_Device_InstanceId [String]:'
    '        USB\VID_05AC&PID_12AB&MI_04\NCM_PRIVATE_SERIAL'
    '    DEVPKEY_Device_ProblemCode [UINT32]:'
    '        0x0000000A (10)'
    '    DEVPKEY_Device_Service [String]:'
    '        UsbNcm'
    '    DEVPKEY_Device_InstanceId [String]:'
    '        USB\VID_05AC&PID_12AB&MI_05\DATA_PRIVATE_SERIAL'
    '    DEVPKEY_Device_ProblemCode [UINT32]:'
    '        0x0000001C (28)'
)
$pnputilNcm = ConvertFrom-OpenSidecarPnPUtilNcmInterfaceInventory -Lines $pnputilNcmFixture
if ($pnputilNcm.PresentInterfaceCount -ne 2 -or
    $pnputilNcm.State -ne 'parent_correlation_unavailable' -or $pnputilNcm.ParentCorrelationComplete -or
    $null -ne $pnputilNcm.Function4ControlAndDataPresent -or
    $null -ne $pnputilNcm.Function4ControlAndDataProblemFree -or
    ($pnputilNcm.Interfaces | Where-Object Interface -eq 'MI_04').ProblemCode -ne 10 -or
    ($pnputilNcm.Interfaces | Where-Object Interface -eq 'MI_05').ProblemCode -ne 28) {
    throw 'PnPUtil fallback did not produce the expected redacted NCM pair state'
}
if (($pnputilNcm | ConvertTo-Json -Depth 4) -match 'PRIVATE_SERIAL|InstanceId|VID_05AC') {
    throw 'PnPUtil fallback exposed a raw NCM interface identifier'
}
'PASS pnputil inventory parser returns redacted whole-device product/service/problem fields only.'
'PASS read-only NCM child inventory and PnPUtil fallback report MI_02..MI_05 without device identifiers.'
