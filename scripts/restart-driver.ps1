<#
.SYNOPSIS
  Reloads the OpenSidecar driver without reinstalling it. Run elevated.

.DESCRIPTION
  -Mode Restart        pnputil /restart-device (stop and start the devnode; WUDFHost unloads and reloads the DLL)
  -Mode DisableEnable  pnputil /disable-device, then /enable-device (same as Device Manager disable/enable)
  -Repeat N            repeat the cycle N times (stress test)
  Each cycle waits for the device to report started and checks that exactly one OpenSidecar display exists.
#>
[CmdletBinding()]
param(
    [ValidateSet('Restart', 'DisableEnable')][string]$Mode = 'Restart',
    [ValidateRange(1, 1000)][int]$Repeat = 1
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"
Assert-Administrator

$ctl = Find-Ctl
$status = Invoke-OpenSidecarCtl -Ctl $ctl -Arguments 'status'
$instanceId = $status.Values['device[0].instanceId']
if (!$instanceId -or $status.Values['deviceCount'] -ne '1') {
    throw "Expected exactly one OpenSidecar device, found $($status.Values['deviceCount']). Run scripts\install.ps1."
}

$failures = 0
for ($i = 1; $i -le $Repeat; $i++) {
    $started = Get-Date
    if ($Mode -eq 'Restart') {
        & pnputil.exe /restart-device $instanceId | Out-Null
        $code = $LASTEXITCODE
    } else {
        & pnputil.exe /disable-device $instanceId | Out-Null
        $code = $LASTEXITCODE
        if ($code -eq 0) {
            Start-Sleep -Seconds 2
            $disabled = Invoke-OpenSidecarCtl -Ctl $ctl -Arguments 'status'
            Write-Output "  [$i] disabled: started=$($disabled.Values['device[0].started']) problemCode=$($disabled.Values['device[0].problemCode'])"
            & pnputil.exe /enable-device $instanceId | Out-Null
            $code = $LASTEXITCODE
        }
    }

    # pnputil returns 3010 when a reboot would be needed to finish; treat that as a failure for this test.
    $after = Wait-DeviceStarted -Ctl $ctl -TimeoutSeconds 30
    Start-Sleep -Seconds 3 # let the display stack re-enumerate the monitor
    $display = Get-OpenSidecarDisplay
    $seconds = [int]((Get-Date) - $started).TotalSeconds
    $ok = ($code -eq 0) -and ($after.ExitCode -eq 0) -and ($null -ne $display)
    if (!$ok) { $failures++ }
    Write-Output ("  [{0}/{1}] {2}: pnputil exit {3}, started={4}, problemCode={5}, display={6} attached={7}, {8}s -> {9}" -f
        $i, $Repeat, $Mode, $code, $after.Values['device[0].started'], $after.Values['device[0].problemCode'],
        $display.DeviceName, $display.AttachedToDesktop, $seconds, $(if ($ok) { 'OK' } else { 'FAIL' }))
}

if ($failures) { Write-Output "RESULT: FAIL - $failures of $Repeat cycles failed. Run scripts\collect-logs.ps1."; exit 1 }
Write-Output "RESULT: PASS - $Repeat $Mode cycle(s), device restarted each time."
exit 0
