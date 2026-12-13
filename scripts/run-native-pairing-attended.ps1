# Interactive, one-shot auth-8/type-3 Companion Pair-Setup from an elevated console.
# Never changes Secure Boot/BCD. Always releases NCM, restores Apple's binding,
# removes only test certificates added by this run, and preserves a recovery copy.
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateRange(3,30)][int]$DiscoverySeconds = 8,
    [ValidateRange(5,300)][int]$PairingSeconds = 120
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$artifactRoot = Join-Path $repo 'artifacts/usb-debug'
$snapshotPath = Join-Path $artifactRoot 'diagnostic-binding.json'
. (Join-Path $PSScriptRoot 'python-runtime.ps1')
$python = Resolve-OpenSidecarPythonExe

if (-not ('OpenSidecarInteractiveConsole' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OpenSidecarInteractiveConsole {
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetConsoleMode(IntPtr handle, out uint mode);
    public static bool Ready() {
        uint inputMode, outputMode;
        return GetConsoleMode(GetStdHandle(-10), out inputMode) &&
            GetConsoleMode(GetStdHandle(-11), out outputMode);
    }
}
'@
}
if (-not [OpenSidecarInteractiveConsole]::Ready()) {
    throw 'Run this script in an elevated interactive PowerShell console; no device or driver action was taken.'
}

$watch = Read-Host 'Keep the iPad unlocked and in view. Type OBSERVE (any letter case) when ready for one pairing attempt'
if ($watch.Trim() -ine 'OBSERVE') { throw 'Operator did not confirm screen observation; no device or driver action was taken.' }

$runId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$runDirectory = Join-Path $artifactRoot ('interactive-pairing-' + $runId)
New-Item -ItemType Directory -Force -Path $runDirectory | Out-Null
$transcript = Join-Path $runDirectory 'transcript.log'
$summaryPath = Join-Path $runDirectory 'summary.json'
$certificateState = Join-Path $runDirectory 'test-certificate-state.json'
$targetPath = Join-Path $artifactRoot 'credential-target.json'
$instancePath = Join-Path $runDirectory 'credential-instance.json'
$selfInfoPath = Join-Path $runDirectory 'native-self-info.json'
$controlReport = Join-Path $runDirectory 'control.log'
$summary = [ordered]@{
    Started = (Get-Date).ToString('o')
    Operation = 'native_companion_auth8_pairsetup_type3'
    DevicePresent = $false
    DriverBindAttempted = $false
    Bound = $false
    NativeProbeExitCode = $null
    CompanionAuthenticated = $false
    SidecarAdmitted = $false
    VideoVerified = $false
    Restored = $false
    AppleQueryTypeVerified = $false
    TestCertificateCleaned = $false
    RestoreSnapshotArchived = $false
    EnvironmentRestored = $false
    Stopped = $null
}
$certificateCaptured = $false
$transcriptStarted = $false

function Save-RunSummary {
    $summary.Finished = (Get-Date).ToString('o')
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
}

function Invoke-JsonTool([string]$Executable, [string[]]$Arguments) {
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $Executable @Arguments 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    if ($code -ne 0) { throw "Read-only helper failed: $($Arguments[0]) (exit $code)" }
    $jsonText = ($output | ForEach-Object { $_.ToString() }) -join "`n"
    try { return ($jsonText | ConvertFrom-Json) } catch { throw "Invalid JSON from read-only helper: $($Arguments[0])" }
}

function Get-CurrentIpad {
    $devices = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^&]+$' })
    if ($devices.Count -ne 1) { throw 'Expected exactly one whole iPad on USB.' }
    return $devices[0]
}

try {
    Start-Transcript -LiteralPath $transcript | Out-Null
    $transcriptStarted = $true
    Set-Location $repo

    if (!(Test-Path -LiteralPath $python -PathType Leaf)) { throw 'No usable Python 3 runtime was found. Pass -PythonExe or install Python 3.10+.' }
    . (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
    . (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
    $environment = Get-UsbDriverEnvironment
    if (!$environment.TestDriverBootReady) { throw 'Current boot policy does not allow the prepared test-signed driver; this script will not change Secure Boot or BCD.' }
    $package = Test-UsbDiagnosticPackage -RepoRoot $repo
    $summary.PackageValidated = $package.SignaturesValid -and $package.SourcesMatch
    if (Test-Path -LiteralPath $snapshotPath) { throw 'An active diagnostic binding snapshot exists; recover/review it before starting another run.' }

    $device = Get-CurrentIpad
    $summary.DevicePresent = $true
    $service = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
    $problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
    $lowerFilters = @((Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_LowerFilters').Data)
    if ($service -ne 'usbccgp' -or $problem -ne 0) { throw 'The iPad must be healthy on the original Apple composite driver before the test.' }
    if (@($lowerFilters | Where-Object { $_ -and $_ -ne 'AppleLowerFilter' }).Count -gt 0) {
        throw 'An unrecognized USB lower filter is present; no driver replacement was attempted.'
    }

    $apple = Invoke-JsonTool $python @((Join-Path $repo 'tools/native-sidecar/usbmux_probe.py'), '--summary')
    if (!$apple.lockdown_type_verified) { throw 'Apple Lockdown baseline did not verify; no driver replacement was attempted.' }
    $summary.AppleBaselineVerified = $true
    $summary.AppleQueryTypeVerified = $true

    $device.InstanceId | ConvertTo-Json -Compress | Set-Content -LiteralPath $instancePath -Encoding UTF8
    $targetResult = Invoke-JsonTool $python @((Join-Path $repo 'tools/native-sidecar/credential_target_probe.py'), '--instance-file', $instancePath)
    if (!$targetResult.current_usb_target_verified) { throw 'Fresh USB/PnP identity match failed.' }
    $target = Get-Content -LiteralPath $targetPath -Raw | ConvertFrom-Json
    if ($target.usb_binding -notmatch '^[0-9a-f]{64}$') { throw 'Current USB binding hash is invalid.' }
    $selfResult = Invoke-JsonTool $python @((Join-Path $repo 'tools/native-sidecar/windows_pairing_identity.py'), '--write-native-self-info', '--output', $selfInfoPath)
    if (!$selfResult.written -or !(Test-Path -LiteralPath $selfInfoPath -PathType Leaf)) { throw 'Measured Windows self-info could not be prepared.' }

    $credentialDirectory = Join-Path $repo ('artifacts/native-credentials/devices/' + $target.usb_binding + '/companion')
    New-Item -ItemType Directory -Force -Path $credentialDirectory | Out-Null
    $credentialDirectoryItem = Get-Item -LiteralPath $credentialDirectory -Force
    $credentialParent = Split-Path -Parent $credentialDirectory
    while ($credentialParent.StartsWith((Join-Path $repo 'artifacts/native-credentials'), [StringComparison]::OrdinalIgnoreCase)) {
        $parentItem = Get-Item -LiteralPath $credentialParent -Force
        if (($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Companion credential path contains a reparse point.' }
        $nextParent = Split-Path -Parent $credentialParent
        if ($nextParent -eq $credentialParent) { break }
        $credentialParent = $nextParent
    }
    if (($credentialDirectoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Companion credential directory is a reparse point.' }
    $credentialId = [guid]::NewGuid().ToString('N')
    $pendingCredential = Join-Path $credentialDirectory ($credentialId + '.pending.dpapi')
    $resultCredential = Join-Path $credentialDirectory ($credentialId + '.result.dpapi')
    if ((Test-Path -LiteralPath $pendingCredential) -or (Test-Path -LiteralPath $resultCredential)) { throw 'New credential paths unexpectedly exist.' }

    Write-Output 'Pairing input rule: enter only a numeric code that appears on the iPad. Do not enter the iPad unlock code. Press Enter on an empty line if no pairing code appears.'
    & (Join-Path $PSScriptRoot 'usb-test-certificate.ps1') -Capture -StatePath $certificateState
    $certificateCaptured = $true
    $summary.TestCertificateCaptured = $true
    # Release Store-based Apple USB clients before whole-device replacement so
    # their MI child interfaces do not veto PnP removal (SetupAPI veto 0x17).
    Get-Process | Where-Object {
        $_.ProcessName -in @('AppleMobileDeviceProcess','AppleMobileDeviceLauncher') -and
        $_.Path -match '\\WindowsApps\\AppleInc\.'
    } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    $summary.DriverBindAttempted = $true
    & (Join-Path $PSScriptRoot 'usb-diagnostic-bind.ps1')
    $boundDevice = Get-CurrentIpad
    $boundService = (Get-PnpDeviceProperty -InstanceId $boundDevice.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
    $summary.Bound = ($boundService -eq 'OpenSidecarUsbDriver')
    if (!$summary.Bound) { throw 'Diagnostic driver binding did not become active.' }

    $boundPreflight = Join-Path $runDirectory 'preflight-bound.json'
    & (Join-Path $PSScriptRoot 'native-ipad-preflight.ps1') -PythonExe $python -ReportPath $boundPreflight | Out-Null
    $preflight = Get-Content -LiteralPath $boundPreflight -Raw | ConvertFrom-Json
    if (!$preflight.HardwareRunReady) { throw 'Bound-device preflight failed; see preflight-bound.json.' }

    & (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') -SwitchMode -StartNcm -NativeCompanionPairing `
        -PairDiscoverySeconds $DiscoverySeconds -PairingSeconds $PairingSeconds `
        -CredentialTargetPath $targetPath -NativeSelfInfoPath $selfInfoPath `
        -PendingCredentialPath $pendingCredential -ResultCredentialPath $resultCredential -ReportPath $controlReport
    $pairExit = Select-String -LiteralPath $controlReport -Pattern '^NATIVE_COMPANION_PAIR_EXIT=(\d+)$' | Select-Object -Last 1
    if ($pairExit) { $summary.NativeProbeExitCode = [int]$pairExit.Matches[0].Groups[1].Value }
    $summary.PendingCredentialPath = $pendingCredential
    $summary.ResultCredentialPath = $resultCredential
    if ($summary.NativeProbeExitCode -ne 0) { $summary.Stopped = 'native Pair-Setup did not complete through authenticated system info' }
    else {
        # The probe's correlated Companion/session responses are still not Sidecar admission or video.
        $summary.CompanionAuthenticated = $true
    }
} catch {
    $summary.Stopped = if ($summary.Stopped) { $summary.Stopped } else { 'exception' }
    $summary.ErrorType = $_.Exception.GetType().Name
    $summary.Error = $_.Exception.Message
    throw
} finally {
    try {
        if (Test-Path -LiteralPath $snapshotPath) {
            $deviceNow = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^&]+$' })
            if ($deviceNow.Count -eq 1) {
                $currentService = (Get-PnpDeviceProperty -InstanceId $deviceNow[0].InstanceId -KeyName 'DEVPKEY_Device_Service').Data
                if ($currentService -eq 'OpenSidecarUsbDriver') {
                    & (Join-Path $PSScriptRoot 'usb-diagnostic-bind.ps1') -Restore
                    Start-Sleep -Seconds 5
                }
            }
            $restoredDevice = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^&]+$' })
            if ($restoredDevice.Count -eq 1) {
                $restored = $restoredDevice[0]
                $filters = @((Get-PnpDeviceProperty -InstanceId $restored.InstanceId -KeyName 'DEVPKEY_Device_LowerFilters').Data)
                $restoredService = (Get-PnpDeviceProperty -InstanceId $restored.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
                $restoredProblem = (Get-PnpDeviceProperty -InstanceId $restored.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
                $summary.RestoreCheck = [ordered]@{Service=$restoredService;ProblemCode=$restoredProblem;AppleLowerFilter=($filters -contains 'AppleLowerFilter')}
                $summary.Restored = ($restoredService -eq 'usbccgp' -and $restoredProblem -eq 0 -and $filters -contains 'AppleLowerFilter')
                if ($summary.Restored) {
                    try {
                        $postApple = Invoke-JsonTool $python @((Join-Path $repo 'tools/native-sidecar/usbmux_probe.py'), '--summary')
                        $summary.AppleQueryTypeVerified = [bool]$postApple.lockdown_type_verified
                    } catch { $summary.RestoreError = $_.Exception.GetType().Name }
                }
            }
        } elseif ($summary.DriverBindAttempted) {
            $deviceNow = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^&]+$' })
            if ($deviceNow.Count -eq 1) {
                $restored = $deviceNow[0]
                $serviceNow = (Get-PnpDeviceProperty -InstanceId $restored.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
                $problemNow = (Get-PnpDeviceProperty -InstanceId $restored.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
                $summary.Restored = ($serviceNow -eq 'usbccgp' -and $problemNow -eq 0)
                if ($summary.Restored) {
                    try {
                        $postApple = Invoke-JsonTool $python @((Join-Path $repo 'tools/native-sidecar/usbmux_probe.py'), '--summary')
                        $summary.AppleQueryTypeVerified = [bool]$postApple.lockdown_type_verified
                    } catch { $summary.RestoreError = $_.Exception.GetType().Name }
                }
            }
        } else {
            $summary.Restored = $true
        }
    } catch { $summary.RestoreError = $_.Exception.Message }
    try {
        if ($certificateCaptured) {
            & (Join-Path $PSScriptRoot 'usb-test-certificate.ps1') -Cleanup -StatePath $certificateState
            $summary.TestCertificateCleaned = $true
        } else { $summary.TestCertificateCleaned = $true }
    } catch { $summary.CertificateCleanupError = $_.Exception.Message }

    $summary.EnvironmentRestored = ($summary.Restored -and $summary.AppleQueryTypeVerified -and $summary.TestCertificateCleaned)
    if ($summary.EnvironmentRestored -and (Test-Path -LiteralPath $snapshotPath)) {
        try {
            $snapshot = Get-Content -LiteralPath $snapshotPath -Raw | ConvertFrom-Json
            $activeHash = (Get-FileHash -LiteralPath $snapshotPath -Algorithm SHA256).Hash
            $archiveSnapshot = Join-Path $runDirectory 'diagnostic-binding-restored.json'
            Copy-Item -LiteralPath $snapshotPath -Destination $archiveSnapshot
            $archiveHash = (Get-FileHash -LiteralPath $archiveSnapshot -Algorithm SHA256).Hash
            if ($activeHash -ne $archiveHash -or $snapshot.InstanceId -ne $restored.InstanceId -or $snapshot.OriginalService -ne 'usbccgp') {
                throw 'Restored snapshot validation failed; active recovery record was retained.'
            }
            Remove-Item -LiteralPath $snapshotPath
            $summary.RestoreSnapshotArchived = $true
            $summary.RestoreSnapshotSha256 = $archiveHash
        } catch { $summary.SnapshotArchiveError = $_.Exception.Message }
    }
    try { Save-RunSummary } catch { Write-Warning "Could not save run summary: $($_.Exception.Message)" }
    if ($transcriptStarted) { try { Stop-Transcript | Out-Null } catch { } }
    Write-Output "Native pairing run report: $summaryPath"
    if ($summary.Bound -and !$summary.EnvironmentRestored) {
        Write-Warning 'Driver or certificate cleanup needs review. Keep the recovery snapshot and do not start another bind.'
    }
}
