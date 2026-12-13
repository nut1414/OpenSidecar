#Requires -Version 5.1
[CmdletBinding()]
param([ValidateRange(5,20)][int]$BaselineSeconds=8,
      [ValidateRange(20,90)][int]$ActiveSeconds=45,
      [switch]$FreshUsbBaseline,
      [switch]$TraceTrigger,
      [ValidateRange(30,180)][int]$UsbWaitSeconds=90,
      [string]$LogDirectory='',
      [string]$MacSshTarget=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'sidecar-capture-log.ps1')
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacSshTarget -KeyPath $MacSshKey
if (!$LogDirectory) { $LogDirectory = Join-Path $root 'run-logs' }
$captureLog = New-SidecarCaptureLog -Directory $LogDirectory
$captureExit = $null
$runnerErrorType = ''
try {
$inspector = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'inspect-active-sidecar-services.ps1') -Raw
$match = [regex]::Match($inspector, "(?s)python3 -u - <<'PY'\r?\n(.*?)\r?\nPY")
if (!$match.Success) { throw 'Reviewed USB interface mapper not found.' }
$prefix = ($match.Groups[1].Value -split '(?m)^services=\{\}', 2)[0]
if (!$prefix.Contains('interface_usb') -or !$prefix.Contains('def canonical(')) {
    throw 'Reviewed mapper is incomplete.'
}
$collector = Get-Content -LiteralPath (Join-Path $root 'tools\macos-lab\sidecar_usb_activation_capture.py') -Raw
$traceFlag = if ($TraceTrigger) { 'True' } else { 'False' }
$collector = "TRACE_TRIGGER=$traceFlag`n" + $collector
if ($FreshUsbBaseline) {
    $mapperJson = ConvertTo-Json -InputObject $prefix -Compress
    $remote = "MAPPER_SOURCE=$mapperJson`nFRESH_USB_BASELINE=True`nUSB_WAIT_SECONDS=$UsbWaitSeconds`nBASELINE_SECONDS=$BaselineSeconds`nACTIVE_SECONDS=0`n" + $collector
} else {
    $remote = $prefix + "`nBASELINE_SECONDS=$BaselineSeconds`nACTIVE_SECONDS=$ActiveSeconds`n" + $collector
}
$ssh = $macSsh.Ssh
if ($FreshUsbBaseline) {
    Write-SidecarCaptureStatus $captureLog 'Stop Sidecar and disconnect iPad from Mac USB before running. Keep Sidecar stopped throughout.'
    Write-SidecarCaptureStatus $captureLog 'At CONNECT_IPAD_TO_MAC_NOW connect iPad to Mac USB. Keep its current lock state. No Sidecar trigger in this mode.'
} else {
    Write-SidecarCaptureStatus $captureLog 'Connect iPad to Mac USB. Keep its current lock state. Stop Sidecar before running this capture.'
    Write-SidecarCaptureStatus $captureLog 'Wait for TRIGGER_SIDECAR_NOW, then start Sidecar once on the Mac and leave it running.'
}
Write-SidecarCaptureStatus $captureLog 'Read-only DNS/socket metadata; no sudo or packet file. USB enumeration time precedes the DNS window.'
if ($TraceTrigger) {
    Write-SidecarCaptureStatus $captureLog 'Also collect fixed protocol markers from Mac logs, sanitized in memory; no raw messages or logging changes.'
}
$remote.Replace("`r", '') | & $ssh -i $macSsh.KeyPath -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 $macSsh.Target 'python3 -u -' 2>$null | ForEach-Object {
    Add-Content -LiteralPath $captureLog.ReportPath -Value $_ -Encoding utf8
    Write-Output $_
}
$captureExit = $LASTEXITCODE
} catch {
    $runnerErrorType = $_.Exception.GetType().Name
} finally {
    Complete-SidecarCaptureLog -Record $captureLog -ExitCode $captureExit -RunnerErrorType $runnerErrorType
    Write-Host "Sanitized report: $($captureLog.ReportPath)"
    Write-Host "Latest capture: $($captureLog.LatestPath)"
}
if ($runnerErrorType -or $null -eq $captureExit -or $captureExit -ne 0) {
    throw 'USB activation capture failed; the sanitized log records its exit code or error type.'
}
