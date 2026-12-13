[CmdletBinding()]
param([string]$PythonExe)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$artifactDirectory = Join-Path $repoRoot 'artifacts/usb-debug'
$targetProbe = Join-Path $repoRoot 'tools/native-sidecar/credential_target_probe.py'

. (Join-Path $PSScriptRoot 'python-runtime.ps1')
$PythonExe = Resolve-OpenSidecarPythonExe -RequestedPath $PythonExe
if (!(Test-Path -LiteralPath $targetProbe -PathType Leaf)) { throw 'Credential target probe is missing.' }

$devices = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[0-9a-f-]{16,40}$'
})
if ($devices.Count -ne 1) { throw 'Target measurement requires exactly one present Apple iPad USB device.' }
$device = $devices[0]
$service = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
$problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
if ($service -ne 'usbccgp' -or $problem -ne 0) {
    throw 'Measure the target before diagnostic binding, while the healthy Apple composite driver is active.'
}

New-Item -ItemType Directory -Force -Path $artifactDirectory | Out-Null
$instanceFile = Join-Path $artifactDirectory ('credential-instance-' + [guid]::NewGuid().ToString('N') + '.json')
try {
    ConvertTo-Json -InputObject $device.InstanceId -Compress | Set-Content -LiteralPath $instanceFile -Encoding UTF8
    & $PythonExe -E -s $targetProbe --instance-file $instanceFile
    if ($LASTEXITCODE -ne 0) { throw 'PnP/usbmux target cross-check failed; no usable target record was written.' }
    Write-Output 'Credential target refreshed from one healthy Apple PnP device and its matching usbmux USB record.'
    Write-Output 'The saved target contains only the serial-derived USB binding hash and PnP instance hash.'
}
finally {
    if (Test-Path -LiteralPath $instanceFile) { Remove-Item -LiteralPath $instanceFile -Force }
}
