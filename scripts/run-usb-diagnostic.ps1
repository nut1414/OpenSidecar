[CmdletBinding()]
param(
    [hashtable]$SessionState,
    [switch]$SwitchMode,
    [switch]$UseCurrentMode,
    [switch]$StartNcm,
    [switch]$CheckOnly,
    [switch]$ValidateBindingOnly,
    [switch]$NativeNcmProbe,
    [switch]$NativeRdlinkRouteCompare,
    [switch]$CompareBeforeRdlinkVerify,
    [switch]$NativeCompanionPairing,
    [switch]$DetailedPairingResult,
    [ValidateRange(3,30)][int]$PairDiscoverySeconds=8,
    [ValidateRange(5,300)][int]$PairingSeconds=120,
    [string]$CredentialTargetPath,
    [string]$NativeSelfInfoPath,
    [string]$PendingCredentialPath,
    [string]$ResultCredentialPath,
    [string]$ReportPath,
    [switch]$NativeImportedVerify,
    [switch]$NativeRdlinkVerify,
    [switch]$NativeRdlinkSystemInfoProbe,
    [switch]$NativeRdlinkDiscover,
    [switch]$NativeRdlinkRelayDisplay,
    [switch]$EnrolledDisplay,
    [switch]$PromptWifiToggleAfterNcmStart,
    [switch]$Ncm4Only,
    [switch]$PreTriggerUsbHostStack,
    [switch]$PreTriggerLockdownSession,
    [switch]$HoldLockdownSession,
    [switch]$StartNotificationProxy,
    [switch]$StartAfc,
    [switch]$CaptureIpadOsTrace,
    [switch]$CheckWifiMdns,
    [string]$HostProfilePath = '',
    [string]$HostIrkPath = '',
    [ValidateRange(0,65535)][int]$NativeRdlinkPort = 0,
    [switch]$NativeRemotedConnect,
    [ValidateRange(5,30)][int]$ImportedVerifySeconds=20,
    [string]$ImportedTargetPath,
    [string]$ImportedCredentialPath,
    [ValidateSet('ordinary','signature-only')][string]$ImportedM3Profile='ordinary',
    [ValidateSet('explicit','omit')][string]$ImportedAuthField='explicit',
    [switch]$ImportedCallbackFlags1,
    [switch]$ImportedSessionStart,
    [ValidateRange(5,120)][int]$EnumerationSeconds=30
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
. (Join-Path $PSScriptRoot 'sidecar-connection.ps1')
$sessionStop = if ($NativeRdlinkRelayDisplay) { $env:OPENSIDECAR_STOP_FILE }
if ($PromptWifiToggleAfterNcmStart -and !$NativeRdlinkVerify) {
    throw 'PromptWifiToggleAfterNcmStart requires NativeRdlinkVerify.'
}
if ($CompareBeforeRdlinkVerify -and (!$NativeRdlinkVerify -or !$StartNcm -or $Ncm4Only)) {
    throw 'CompareBeforeRdlinkVerify requires RDLink verification with both NCM functions active.'
}
if ($Ncm4Only -and !$StartNcm) {
    throw 'Ncm4Only requires StartNcm.'
}
if ($Ncm4Only -and $NativeRdlinkRouteCompare) {
    throw 'Ncm4Only cannot be combined with NativeRdlinkRouteCompare.'
}
if ($PreTriggerUsbHostStack -and !$StartNcm) {
    throw 'PreTriggerUsbHostStack requires StartNcm.'
}
if ($PreTriggerLockdownSession -and !$PreTriggerUsbHostStack) {
    throw 'PreTriggerLockdownSession requires PreTriggerUsbHostStack.'
}
if ($HoldLockdownSession -and !$PreTriggerLockdownSession) { throw 'HoldLockdownSession requires PreTriggerLockdownSession.' }
if ($StartNotificationProxy -and !$HoldLockdownSession) { throw 'StartNotificationProxy requires HoldLockdownSession.' }
if ($StartAfc -and !$HoldLockdownSession) { throw 'StartAfc requires a held session.' }
if ($CheckWifiMdns -and !$NativeRdlinkVerify) {
    throw 'CheckWifiMdns requires NativeRdlinkVerify.'
}
if (($HostProfilePath -and !$HostIrkPath) -or ($HostIrkPath -and !$HostProfilePath)) {
    throw 'HostProfilePath and HostIrkPath must be supplied together.'
}
if ($HostProfilePath -and !$NativeRdlinkDiscover) {
    throw 'HostProfilePath/HostIrkPath require NativeRdlinkDiscover.'
}
if ($DetailedPairingResult -and !$NativeCompanionPairing) {
    throw 'Detailed pairing results require an interactive pairing attempt.'
}
if ($EnrolledDisplay -and (!$NativeRdlinkRelayDisplay -or $HostProfilePath -or $HostIrkPath)) {
    throw 'Direct pairing requires a display relay without an imported host profile.'
}
if ($NativeRdlinkRelayDisplay -and (!$NativeRdlinkVerify -or !$NativeRdlinkDiscover -or !$NativeRdlinkSystemInfoProbe)) {
    throw 'USB Relay display probe requires RDLink verify, fresh discovery and system-info probe.'
}
if ($NativeRdlinkRouteCompare -and (!$UseCurrentMode -or !$StartNcm -or $SwitchMode -or
    $NativeNcmProbe -or $NativeCompanionPairing -or $NativeImportedVerify -or $NativeRdlinkVerify -or $NativeRemotedConnect)) {
    throw 'RDLink route comparison requires only UseCurrentMode and StartNcm; no auth or mode switch.'
}
if ($NativeRdlinkSystemInfoProbe -and (!$NativeRdlinkVerify -or (!$NativeRdlinkDiscover -and $NativeRdlinkPort -eq 0))) {
    throw 'RDLink system-info probe requires NativeRdlinkVerify and either discovery or an explicit current port.'
}
if ($NativeRdlinkDiscover -and (!$NativeRdlinkVerify -or $NativeRdlinkPort -ne 0)) {
    throw 'RDLink discovery requires NativeRdlinkVerify and no historical port override.'
}
if (!$NativeRdlinkSystemInfoProbe -and $NativeRdlinkPort -ne 0) {
    throw 'NativeRdlinkPort is reserved for the explicit system-info diagnostic.'
}
$repoRoot = Split-Path $PSScriptRoot -Parent
$packageRoot = Get-OpenSidecarPackageRoot $repoRoot $platform
. (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
$environment = Get-UsbDriverEnvironment
if ($CheckOnly) { $environment; return }
if ($UseCurrentMode -and ($SwitchMode -or (!$NativeCompanionPairing -and !$NativeImportedVerify -and !$NativeRdlinkVerify -and !$NativeRemotedConnect -and !$NativeRdlinkRouteCompare))) {
    throw 'UseCurrentMode requires one of the supported pairing, verification, connection, or route probes and excludes SwitchMode'
}
if ($NativeImportedVerify -and $NativeRdlinkVerify) {
    throw 'NativeImportedVerify and NativeRdlinkVerify are mutually exclusive'
}
if (!$environment.TestDriverBootReady) { throw 'Current boot policy does not allow this test-signed kernel driver' }
if ($ImportedSessionStart -and (!$NativeImportedVerify -or !$ImportedCallbackFlags1)) {
    throw 'ImportedSessionStart requires imported verify with callback-flags1'
}
if ($NativeRemotedConnect) {
    if ((!$SwitchMode -and !$UseCurrentMode) -or !$StartNcm -or $NativeNcmProbe -or $NativeCompanionPairing -or $NativeImportedVerify -or $NativeRdlinkVerify) {
        throw 'Remoted connect requires SwitchMode or UseCurrentMode, active NCM, and no concurrent probe/pairing/verify'
    }
}
$pairingPaths = @($CredentialTargetPath, $NativeSelfInfoPath, $PendingCredentialPath, $ResultCredentialPath)
if ($NativeCompanionPairing) {
    if ((!$SwitchMode -and !$UseCurrentMode) -or !$StartNcm -or $NativeNcmProbe -or $NativeImportedVerify -or $NativeRdlinkVerify) {
        throw 'Interactive Companion pairing requires a USB mode choice, active NCM, and an exclusive native probe'
    }
    if (@($pairingPaths | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
        throw 'Interactive Companion pairing requires target, self-info, pending, and result paths'
    }
    $artifactPrefix = [IO.Path]::GetFullPath((Join-Path $repoRoot 'artifacts')).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
    $resolved = @($pairingPaths | ForEach-Object { [IO.Path]::GetFullPath($_) })
    foreach ($path in $resolved) {
        if (!$path.StartsWith($artifactPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Interactive pairing files must remain inside the repository artifacts tree'
        }
    }
    if (!(Test-Path -LiteralPath $resolved[0] -PathType Leaf) -or
        !(Test-Path -LiteralPath $resolved[1] -PathType Leaf) -or
        (Test-Path -LiteralPath $resolved[2]) -or (Test-Path -LiteralPath $resolved[3]) -or
        $resolved[2] -eq $resolved[3]) {
        throw 'Target/self-info must exist and pending/result must be distinct new files'
    }
    $CredentialTargetPath, $NativeSelfInfoPath = $resolved[0], $resolved[1]
    $PendingCredentialPath, $ResultCredentialPath = $resolved[2], $resolved[3]
}
if ($NativeImportedVerify -or $NativeRdlinkVerify) {
    if ((!$SwitchMode -and !$UseCurrentMode) -or !$StartNcm -or $NativeNcmProbe -or $NativeCompanionPairing) {
        throw 'Imported/RDLink verify requires SwitchMode or UseCurrentMode, active NCM, and no concurrent probe or pairing'
    }
    if ([string]::IsNullOrWhiteSpace($ImportedTargetPath) -or [string]::IsNullOrWhiteSpace($ImportedCredentialPath)) {
        throw 'Imported/RDLink verify requires -ImportedTargetPath and -ImportedCredentialPath'
    }
    # Report lookup failures by role only; never print paths, file contents,
    # provider exceptions (which include paths), or credential identifiers.
    $inputChecks = @()
    $resolvedInputs = @{}
    foreach ($inputRole in 'target','credential') {
        $inputPath = if ($inputRole -eq 'target') { $ImportedTargetPath } else { $ImportedCredentialPath }
        $lookupError = $null
        $item = $null
        try { $item = Get-Item -LiteralPath $inputPath -Force -ErrorAction Stop }
        catch { $lookupError = $_.Exception.GetType().Name }
        $isFile = $null -ne $item -and $item -is [IO.FileInfo]
        $inputChecks += [ordered]@{ role=$inputRole; file_found=$isFile; error_type=$lookupError }
        if ($isFile) { $resolvedInputs[$inputRole] = $item.FullName }
    }
    if ($resolvedInputs.Count -ne 2) {
        $inputReport = [ordered]@{
            event='credential_input_lookup_failed'; checks=$inputChecks
            powershell_version=$PSVersionTable.PSVersion.ToString(); device_request_sent=$false
        } | ConvertTo-Json -Depth 4 -Compress
        $inputLogDirectory = Join-Path $repoRoot 'run-logs'
        [void][IO.Directory]::CreateDirectory($inputLogDirectory)
        $inputReport | Set-Content -LiteralPath (Join-Path $inputLogDirectory 'credential-input-check.json') -Encoding UTF8
        Write-Output $inputReport
        throw 'Credential input lookup failed; see run-logs/credential-input-check.json. No USB request was sent.'
    }
    $ImportedTargetPath = $resolvedInputs.target
    $ImportedCredentialPath = $resolvedInputs.credential
}
$ctl = Join-Path $packageRoot 'usb-diagnostic-package/OpenSidecarUsbCtl.exe'
if (!(Test-Path -LiteralPath $ctl)) { throw 'Build the diagnostic package first' }
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
Test-UsbDiagnosticPackage -RepoRoot $repoRoot | Out-Null
$target = @(Get-PnpDevice -PresentOnly | Where-Object InstanceId -Match '^USB\\VID_05AC&PID_12AB\\')
if ($target.Count -ne 1 -or (Get-PnpDeviceProperty -InstanceId $target[0].InstanceId -KeyName 'DEVPKEY_Device_Service').Data -ne 'OpenSidecarUsbDriver') {
    throw 'The measured iPad must be using the diagnostic driver before running USB requests'
}
$activeInf = [string](Get-PnpDeviceProperty -InstanceId $target[0].InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data
if ($activeInf -notmatch '^oem[0-9]+\.inf$') {
    throw 'The measured iPad has an unexpected published diagnostic INF'
}
$manifest = Get-Content -LiteralPath (Join-Path $packageRoot 'usb-diagnostic-package/manifest.json') -Raw | ConvertFrom-Json
$activePackages = @(Get-WindowsDriver -Online | Where-Object { $_.Driver -ieq $activeInf })
if ($activePackages.Count -ne 1 -or !$activePackages[0].OriginalFileName) {
    throw 'The active diagnostic INF does not resolve to exactly one DriverStore package'
}
$driverStoreRoot = [IO.Path]::GetFullPath((Join-Path $env:windir 'System32/DriverStore/FileRepository')).TrimEnd('\') + '\'
$activeInfPath = [IO.Path]::GetFullPath($activePackages[0].OriginalFileName)
if (!$activeInfPath.StartsWith($driverStoreRoot, [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($activeInfPath) -ine 'OpenSidecarUsbDriver.inf') {
    throw 'The active diagnostic package has an unexpected DriverStore source path'
}
$activePackageDirectory = Split-Path -Parent $activeInfPath
$driverStoreRootItem = Get-Item -LiteralPath $driverStoreRoot -Force
$activePackageDirectoryItem = Get-Item -LiteralPath $activePackageDirectory -Force
if (($driverStoreRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ($activePackageDirectoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The active diagnostic package is under a reparse-point directory'
}
foreach ($entry in @(
    [pscustomobject]@{ Name='OpenSidecarUsbDriver.inf'; Expected=$manifest.Hashes.'OpenSidecarUsbDriver.inf' },
    [pscustomobject]@{ Name='OpenSidecarUsbDriver.sys'; Expected=$manifest.Hashes.'OpenSidecarUsbDriver.sys' },
    [pscustomobject]@{ Name='opensidecarusbdriver.cat'; Expected=$manifest.Hashes.'opensidecarusbdriver.cat' }
)) {
    $activeFile = Join-Path $activePackageDirectory $entry.Name
    if (!(Test-Path -LiteralPath $activeFile -PathType Leaf) -or
        (Get-Item -LiteralPath $activeFile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
        (Get-FileHash -LiteralPath $activeFile -Algorithm SHA256).Hash -ine $entry.Expected) {
        throw 'The active diagnostic DriverStore package does not match the validated staged package'
    }
}
if ($ValidateBindingOnly) {
    # Verify the active DriverStore files before a caller prepares the USB mode.
    # The actual test repeats the check after the iPad reattaches.
    return $activeInf
}
$reportDirectory = Join-Path $repoRoot 'artifacts/usb-debug'
New-Item -ItemType Directory -Force $reportDirectory | Out-Null
$report = if ($ReportPath) { [IO.Path]::GetFullPath($ReportPath) } else {
    Join-Path $reportDirectory ('native-config5-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
}
$allowedReportDirectory = [IO.Path]::GetFullPath($reportDirectory).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
if (!$report.StartsWith($allowedReportDirectory, [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetExtension($report) -ne '.log') { throw 'USB diagnostic report must be a .log inside artifacts/usb-debug' }
function Invoke-Diagnostic([string]$Command) {
    $oldPreference = $ErrorActionPreference
    try {
        # Windows PowerShell turns redirected native stderr into ErrorRecords.
        # Collect it without letting an expected no-device result mask cleanup.
        $ErrorActionPreference = 'Continue'
        $output = @(& $ctl $Command 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    "[$((Get-Date).ToString('o'))] $Command exit=$code" | Add-Content $report
    $output | ForEach-Object { $_.ToString() } | Add-Content $report
    [pscustomobject]@{Exit=$code;Text=($output -join "`n")}
}
$controlPassed = $false
function Assert-SessionWanted {
    if ($sessionStop -and [IO.File]::Exists($sessionStop)) { throw 'Session stop requested.' }
}
$nativePairExit = $null
function Get-ValidatedEndpoints([string]$Text, [switch]$Active, [switch]$Ncm4OnlyMode) {
    $matches = [regex]::Matches($Text, 'bulk_endpoints=([0-9a-f]{12})(?=\s|$)')
    if ($matches.Count -ne 1) { throw 'Missing or ambiguous pipe readback' }
    $hex = $matches[0].Groups[1].Value
    if (!$Active) {
        if ($hex -notmatch '^8[1-9a-f]0[1-9a-f]00000000$') { throw 'Invalid inactive pipe directions/state' }
    } elseif ($Ncm4OnlyMode) {
        if ($hex -notmatch '^8[1-9a-f]0[1-9a-f]00008[1-9a-f]0[1-9a-f]$') { throw 'Invalid NCM4-only active pipe directions' }
        $addresses = @(0, 1, 4, 5 | ForEach-Object { $hex.Substring(2 * $_, 2) })
        if (@($addresses | Select-Object -Unique).Count -ne 4) { throw 'Duplicate active pipe address' }
    } else {
        if ($hex -notmatch '^(8[1-9a-f]0[1-9a-f]){3}$') { throw 'Invalid active pipe directions' }
        $addresses = @(0..5 | ForEach-Object { $hex.Substring(2 * $_, 2) })
        if (@($addresses | Select-Object -Unique).Count -ne 6) { throw 'Duplicate active pipe address' }
    }
    return $hex
}
function Test-CurrentModeReady([string]$Text) {
    # bNumConfigurations is a count, not the maximum bConfigurationValue.
    # Descriptor availability is a prerequisite, not proof of config5 success.
    # select5 and the existing endpoint/NTB checks provide that proof below.
    $rows = [regex]::Matches($Text, '(?m)^phase=(\d+) configurations=(\d+) selected=(\d+) status=(0x[0-9a-fA-F]+)\r?$')
    return $rows.Count -eq 1 -and $rows[0].Groups[1].Value -eq '1' -and
        [int]$rows[0].Groups[2].Value -ge 1 -and [int]$rows[0].Groups[2].Value -le 255 -and $rows[0].Groups[3].Value -eq '0' -and
        $rows[0].Groups[4].Value -eq '0x00000000'
}
function Start-ValidatedNcm {
    $selected = Invoke-Diagnostic 'select5'
    if ($selected.Exit -ne 0 -or $selected.Text -notmatch 'selected=5 ') {
        throw 'Configuration-5 selection/readback or inactive NCM endpoint validation failed'
    }
    $inactiveEndpoints = Get-ValidatedEndpoints $selected.Text
    $ncmQueryCommands = if ($Ncm4Only) { @('ncm4') } else { @('ncm2','ncm4') }
    foreach ($command in $ncmQueryCommands) {
        $result = Invoke-Diagnostic $command
        if ($result.Exit -ne 0 -or $result.Text -notmatch 'GET_NTB_PARAMETERS=1c00[0-9a-f]{52}') {
            throw "$command did not return a valid-length NTB parameter header"
        }
    }
    if (!$StartNcm) { return }
    $ncmStartCommands = if ($Ncm4Only) { @('start4') } else { @('start2','start4') }
    foreach ($command in $ncmStartCommands) {
        $result = Invoke-Diagnostic $command
        $function = if ($command -eq 'start2') { 2 } else { 4 }
        if ($result.Exit -ne 0 -or $result.Text -notmatch "NCM$function alt=1 ntb=(16|32) input=\d+ output=\d+ frame=\d+") {
            throw "$command did not complete NCM negotiation and interface activation"
        }
    }
    $activeEndpoints = Get-ValidatedEndpoints $result.Text -Active -Ncm4OnlyMode:$Ncm4Only
    if ($activeEndpoints.Substring(0, 4) -ne $inactiveEndpoints.Substring(0, 4)) {
        throw 'usbmux endpoints changed during NCM activation'
    }
}
$heldProcess = $null
$heldFailure = $null
# Set when a USB resume intentionally releases the held lockdown session so its
# exclusive diagnostic-interface handle cannot block configuration 5.
$heldResumeReleased = $false
# Shared with the resume callback; a probe exit after an attempted resume means
# the in-place session could not be confirmed.
$resumeState = @{ Attempted = $false }
try {
    Assert-SessionWanted
    $status = Invoke-Diagnostic 'status'
    if ($status.Exit -ne 0) { throw 'Initial driver query failed; see report' }
    if ($UseCurrentMode) {
        if (!(Test-CurrentModeReady $status.Text)) {
            throw 'Current mode requires Ready, no selected configuration, and a nonzero configuration count; no mode request sent'
        }
        Write-Output 'USB_MODE_POLICY: preserve current mode; SET_MODE not sent.'
        'CHECK: current-mode opt-in; no SET_MODE request.' | Add-Content $report
    }
    if ($SwitchMode) {
        if ($status.Text -notmatch '(?:^|\s)phase=1(?:\s|$)') {
            throw 'Mode3 requires phase=1 (Ready); no mode request was sent'
        }
        $mode = Invoke-Diagnostic 'mode3' # exactly one request; never automatically retry
        # Removal may cancel the request; only fresh enumeration/config-5 readback counts.
        $deadline = (Get-Date).AddSeconds($EnumerationSeconds)
        $returned = $false
        do {
            Start-Sleep -Milliseconds 500
            $status = Invoke-Diagnostic 'status'
            if ($status.Exit -eq 0 -and $status.Text -match 'phase=1 ') { $returned=$true; break }
        } while ((Get-Date) -lt $deadline)
        if (!$returned) { throw 'No ready diagnostic device returned after mode request; no retry performed' }
    }
    Start-ValidatedNcm
    if ($StartNcm) {
        if ($Ncm4Only) {
            'CHECK: NCM4 setup readback and data interface 5 activated (NCM2 left inactive). Cleanup pending; no bulk traffic, IP or native session tested.' | Add-Content $report
        } else {
            'CHECK: NCM setup readbacks and both data interfaces activated. Cleanup pending; no bulk traffic, IP or native session tested.' | Add-Content $report
        }
        if ($PreTriggerUsbHostStack) {
            $pyExe = Join-Path $repoRoot '.venv-native-identity\Scripts\python.exe'
            if (!(Test-Path -LiteralPath $pyExe -PathType Leaf)) { $pyExe = 'python' }
            $usbmuxScript = if ($PreTriggerLockdownSession) {
                Join-Path $repoRoot 'tools\native-sidecar\raw_usbmux_lockdown_session.py'
            } else {
                Join-Path $repoRoot 'tools\native-sidecar\raw_usbmux_probe.py'
            }
            if ($HoldLockdownSession) {
                Assert-SessionWanted
                $info = New-Object System.Diagnostics.ProcessStartInfo
                $info.FileName = $pyExe
                $info.Arguments = '-u "' + $usbmuxScript + '" --timeout-ms 4000 --hold'
                if ($StartNotificationProxy) { $info.Arguments += ' --start-notification-proxy' }
                if ($StartAfc) { $info.Arguments += ' --start-afc' }
                if ($StartNotificationProxy -or $StartAfc) { $info.Arguments += ' --connect-services' }
                if ($CaptureIpadOsTrace) {
                    $osTraceOutPath = Join-Path $repoRoot 'artifacts\usb-debug\ipad-ostrace-sanitized.log'
                    $info.Arguments += ' --os-trace-out "' + $osTraceOutPath + '"'
                }
                $info.UseShellExecute = $false
                $info.RedirectStandardInput = $true
                $info.RedirectStandardOutput = $true
                $info.CreateNoWindow = $true
                $heldProcess = [System.Diagnostics.Process]::Start($info)
                $ready = $heldProcess.StandardOutput.ReadLineAsync()
                $readyJson = $null
                $readyTimer = [Diagnostics.Stopwatch]::StartNew()
                while (!$ready.Wait(250) -and $readyTimer.ElapsedMilliseconds -lt 60000) {
                    Assert-SessionWanted
                }
                if ($ready.IsCompleted -and $ready.Result) {
                    try { $readyJson = $ready.Result | ConvertFrom-Json -ErrorAction Stop } catch { }
                }
                if (!$readyJson -or !$readyJson.held_lockdown_ready) {
                    if ($ready.IsCompleted -and $ready.Result) {
                        $ready.Result | Add-Content -LiteralPath $report
                        Write-Output "HELD_LOCKDOWN_READY_ERR=$($ready.Result)"
                    }
                    throw 'Held lockdown TLS session did not reach readiness.'
                }
                $dupUsbPid = if ($readyJson.pid) { [string]$readyJson.pid } else { '' }
                $dupUsbHandle = if ($readyJson.usb_handle) { [string]$readyJson.usb_handle } else { '' }
                Write-Output $ready.Result
                $ready.Result | Add-Content -LiteralPath $report
            } elseif (Test-Path -LiteralPath $usbmuxScript -PathType Leaf) {
                $usbmuxLabel = if ($PreTriggerLockdownSession) { 'lockdownd QueryType/StartSession' } else { 'lockdownd QueryType' }
                "[$((Get-Date).ToString('o'))] Pre-triggering MI_01 usbmux $usbmuxLabel (preserving Config 5 / NCM4)." | Add-Content $report
                $usbmuxOut = & $pyExe $usbmuxScript --timeout-ms 4000 2>&1
                $usbmuxExit = $LASTEXITCODE
                $usbmuxText = ($usbmuxOut | Out-String).Trim()
                "PRETRIGGER_USBMUX_EXIT=$usbmuxExit" | Add-Content $report
                Write-Output "PRETRIGGER_USBMUX_EXIT=$usbmuxExit"
                if ($usbmuxText -and $usbmuxText -notmatch '(?i)UDID|Serial|IMEI|ECID|Password|Secret|Token') {
                    $usbmuxText | Add-Content $report
                    Write-Output $usbmuxText
                }
            }
            $remotedProbe = Join-Path $packageRoot 'usb-trigger/Release/OpenSidecarNativeProbe.exe'
            if (!(Test-Path -LiteralPath $remotedProbe -PathType Leaf)) {
                $remotedProbe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
            }
            if (!($HostProfilePath -and $NativeRdlinkRelayDisplay) -and (Test-Path -LiteralPath $remotedProbe -PathType Leaf)) {
                $remotedPreOut = $report + '.pre-remoted.out'
                $remotedPreErr = $report + '.pre-remoted.err'
                "[$((Get-Date).ToString('o'))] Pre-triggering RemoteXPC RSD handshake over NCM4 (58783 / _remoted._tcp, 5 s)." | Add-Content $report
                $remotedProc = Start-Process -FilePath $remotedProbe -ArgumentList @('--remoted-rsd-ncm4','5') -WorkingDirectory $repoRoot -NoNewWindow -PassThru `
                    -RedirectStandardOutput $remotedPreOut -RedirectStandardError $remotedPreErr
                $null = $remotedProc.Handle
                if (!(Wait-SidecarProbeExit $remotedProc 20000 $sessionStop)) {
                    Stop-Process -Id $remotedProc.Id -Force -ErrorAction SilentlyContinue
                    $remotedExit = 'timeout'
                } else { $remotedExit = [string]$remotedProc.ExitCode }
                "PRETRIGGER_REMOTED_CONNECT_EXIT=$remotedExit" | Add-Content $report
                Write-Output "PRETRIGGER_REMOTED_CONNECT_EXIT=$remotedExit"
                Get-Content -LiteralPath $remotedPreOut,$remotedPreErr -ErrorAction SilentlyContinue | Add-Content $report
                Get-Content -LiteralPath $remotedPreOut -ErrorAction SilentlyContinue | Write-Output
            }
        }
        if ($NativeRdlinkRouteCompare -or $CompareBeforeRdlinkVerify) {
            . (Join-Path $PSScriptRoot 'native-rdlink-route-comparison.ps1')
            Invoke-NativeRdlinkRouteComparison -ProbePath (Join-Path $packageRoot 'usb-trigger/Release/OpenSidecarNativeProbe.exe') -RepoRoot $repoRoot -ReportPath $report
        }
        if ($NativeNcmProbe) {
            $nativeProbe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
            $nativeOut = $report + '.native-cpp.out'
            $nativeErr = $report + '.native-cpp.err'
            if (!(Test-Path -LiteralPath $nativeProbe)) {
                'NATIVE_CPP_NCM4_EXIT=unavailable' | Add-Content $report
                Write-Output 'NATIVE_CPP_NCM4_EXIT=unavailable'
            } else {
                $process = Start-Process -FilePath $nativeProbe -ArgumentList @('--ncm4','8') -WorkingDirectory $repoRoot -NoNewWindow -PassThru `
                    -RedirectStandardOutput $nativeOut -RedirectStandardError $nativeErr
                $null = $process.Handle
                if (!$process.WaitForExit(20000)) {
                    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
                    $nativeExit = 'timeout'
                } else { $nativeExit = [string]$process.ExitCode }
                "NATIVE_CPP_NCM4_EXIT=$nativeExit" | Add-Content $report
                Get-Content -LiteralPath $nativeOut,$nativeErr -ErrorAction SilentlyContinue | Add-Content $report
                Write-Output "NATIVE_CPP_NCM4_EXIT=$nativeExit"
            }
        }
        if ($NativeImportedVerify) {
            $nativeProbe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
            if (!(Test-Path -LiteralPath $nativeProbe -PathType Leaf)) {
                throw 'Build the Release OpenSidecarNativeProbe before the imported clone verify'
            }
            $verifyOut = $report + '.imported-verify.out'
            $verifyErr = $report + '.imported-verify.err'
            "[$((Get-Date).ToString('o'))] Starting imported-clone Companion Pair-Verify over NCM4 ($ImportedVerifySeconds s, M3 profile=$ImportedM3Profile)." | Add-Content $report
            $verifyArgs = @('--companion-verify-ncm4',[string]$ImportedVerifySeconds,$ImportedTargetPath,$ImportedCredentialPath)
            if ($ImportedM3Profile -eq 'signature-only') { $verifyArgs += '--m3-profile=signature-only' }
            if ($ImportedAuthField -eq 'omit') { $verifyArgs += '--auth-field=omit' }
            if ($ImportedCallbackFlags1) { $verifyArgs += '--callback-flags1' }
            if ($ImportedSessionStart) { $verifyArgs += '--session-start' }
            $process = Start-Process -FilePath $nativeProbe -ArgumentList $verifyArgs -WorkingDirectory $repoRoot -NoNewWindow -PassThru `
                -RedirectStandardOutput $verifyOut -RedirectStandardError $verifyErr
            $null = $process.Handle
            if (!$process.WaitForExit(($ImportedVerifySeconds + 20 + $(if ($ImportedSessionStart) { 10 } else { 0 })) * 1000)) {
                Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
                $verifyExit = 'timeout'
            } else { $verifyExit = [string]$process.ExitCode }
            "NATIVE_IMPORTED_VERIFY_EXIT=$verifyExit" | Add-Content $report
            Get-Content -LiteralPath $verifyOut,$verifyErr -ErrorAction SilentlyContinue | Add-Content $report
            Write-Output "NATIVE_IMPORTED_VERIFY_EXIT=$verifyExit"
            Get-Content -LiteralPath $verifyOut -ErrorAction SilentlyContinue | Write-Output
        }
        if ($NativeRdlinkVerify) {
            $nativeProbe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
            if ($NativeRdlinkSystemInfoProbe -or $NativeRdlinkDiscover) {
                $nativeProbe = Join-Path $packageRoot 'usb-trigger/Release/OpenSidecarNativeProbe.exe'
            }
            if (!(Test-Path -LiteralPath $nativeProbe -PathType Leaf)) {
                throw 'Build the Release OpenSidecarNativeProbe before the RDLink clone verify'
            }
            $rdlinkOut = $report + '.rdlink-verify.out'
            $rdlinkErr = $report + '.rdlink-verify.err'
            "[$((Get-Date).ToString('o'))] Starting RDLink clone Pair-Verify over NCM4 ($ImportedVerifySeconds s): Companion-client then RDLink-client, callback-flags1 profile forced by the probe." | Add-Content $report
            # The probe forces the callback-flags1 signature-only profile for this
            # mode; no profile flags are passed (the mode requires exactly 5 args).
            $rdlinkArgs = @('--rdlink-verify-ncm4',[string]$ImportedVerifySeconds,$ImportedTargetPath,$ImportedCredentialPath)
            if ($NativeRdlinkSystemInfoProbe) {
                $rdlinkArgs = @('--rdlink-systeminfo-ncm4',[string]$ImportedVerifySeconds,$ImportedTargetPath,$ImportedCredentialPath,[string]$NativeRdlinkPort)
            }
            if ($NativeRdlinkDiscover) {
                $mode = if ($NativeRdlinkSystemInfoProbe) { '--rdlink-systeminfo-auto-ncm4' } else { '--rdlink-discover-ncm4' }
                if ($NativeRdlinkRelayDisplay) { $mode = '--rdlink-relay-display-auto-ncm4' }
                if ($EnrolledDisplay) { $mode = '--rdlink-enrolled-relay-display-ncm4' }
                if ($HostProfilePath -and $HostIrkPath) {
                    if ($NativeRdlinkSystemInfoProbe -and !$NativeRdlinkRelayDisplay) {
                        throw 'HostProfilePath/HostIrkPath cannot be combined with non-relay systeminfo mode.'
                    }
                    $hostMode = if ($NativeRdlinkRelayDisplay) { '--rdlink-host-relay-display-ncm4' } else { '--rdlink-host-discover-ncm4' }
                    $rdlinkArgs = @($hostMode,[string]$ImportedVerifySeconds,$ImportedTargetPath,$ImportedCredentialPath,$HostProfilePath,$HostIrkPath)
                } else {
                    $rdlinkArgs = @($mode,[string]$ImportedVerifySeconds,$ImportedTargetPath,$ImportedCredentialPath)
                }
            }
            # Discovery, Companion verification, RDLink TCP open, RDLink verification.
            if ($PromptWifiToggleAfterNcmStart) {
                $activeLinks = if ($Ncm4Only) { 'NCM4 (data interface 5) is ACTIVE (NCM2 inactive)' } else { 'NCM2/NCM4 USB are ACTIVE' }
                Write-Host ''
                Write-Host '============================================================' -ForegroundColor Cyan
                Write-Host "[STEP 2 / ACTION REQUIRED] $activeLinks." -ForegroundColor Cyan
                Write-Host '  1. On the iPad: re-enable Wi-Fi NOW (leave Bluetooth on).' -ForegroundColor Yellow
                Write-Host '  2. Wait 3 seconds for Wi-Fi to associate.' -ForegroundColor Yellow
                Write-Host '  3. Press Enter here to start discovery + RDLink Pair-Verify (20 s).' -ForegroundColor Yellow
                Write-Host '============================================================' -ForegroundColor Cyan
                $null = Read-Host 'Press Enter after re-enabling Wi-Fi on the iPad'
            }
            $rdlinkWatchdogMs = (4 * $ImportedVerifySeconds + 20) * 1000
            if ($NativeRdlinkSystemInfoProbe) { $rdlinkWatchdogMs += $ImportedVerifySeconds * 1000 }
            if ($NativeRdlinkRelayDisplay) {
                # The probe streams for avc-seconds.txt seconds after setup.
                # Give it that window plus startup/teardown slack instead of
                # killing it mid-stream (which truncates the summary and the
                # sanitized iPad trace).
                $mediaSeconds = 60
                $mediaSecondsFile = Join-Path $repoRoot 'artifacts\usb-debug\avc-seconds.txt'
                if (Test-Path -LiteralPath $mediaSecondsFile -PathType Leaf) {
                    $mediaText = (Get-Content -LiteralPath $mediaSecondsFile -Raw).Trim()
                    if ($mediaText -match '^\d+$') { $mediaSeconds = [int]$mediaText }
                }
                $mediaSeconds = [Math]::Min(86400, [Math]::Max(30, $mediaSeconds))
                $rdlinkWatchdogMs = [Math]::Max($rdlinkWatchdogMs, ($mediaSeconds + 180) * 1000)
            }
            Assert-SessionWanted
            $wifiProc = $null
            $wifiOut = $report + '.wifi-mdns.out'
            $wifiErr = $report + '.wifi-mdns.err'
            if ($CheckWifiMdns) {
                $pyExe = Join-Path $repoRoot '.venv-native-identity\Scripts\python.exe'
                if (!(Test-Path -LiteralPath $pyExe -PathType Leaf)) { $pyExe = 'python' }
                $wifiScript = Join-Path $repoRoot 'tools\native-sidecar\wifi_rdlink_mdns_probe.py'
                if (Test-Path -LiteralPath $wifiScript -PathType Leaf) {
                    $wifiSeconds = [Math]::Min(30, [Math]::Max(3, [int]$ImportedVerifySeconds))
                    $wifiProc = Start-Process -FilePath $pyExe -ArgumentList @($wifiScript,'--seconds',[string]$wifiSeconds) -WorkingDirectory $repoRoot -NoNewWindow -PassThru `
                        -RedirectStandardOutput $wifiOut -RedirectStandardError $wifiErr
                    $null = $wifiProc.Handle
                }
            }
            if ($dupUsbPid -and $dupUsbHandle) {
                $env:OPENSIDECAR_USB_DUP_PID = $dupUsbPid
                $env:OPENSIDECAR_USB_DUP_HANDLE = $dupUsbHandle
            }
            $resumeRequest = $null
            $resumeReady = $null
            $displayActive = $null
            try {
                if ($sessionStop -and $UseCurrentMode -and !$Ncm4Only) {
                    $eventName = 'Local\OpenSidecar-' + [guid]::NewGuid().ToString('N')
                    $resumeRequest = [Threading.EventWaitHandle]::new($false, 'AutoReset', $eventName)
                    $resumeReady = [Threading.EventWaitHandle]::new($false, 'AutoReset', ($eventName + '-ready'))
                    $displayActive = [Threading.EventWaitHandle]::new($false, 'ManualReset', ($eventName + '-active'))
                    $env:OPENSIDECAR_RESUME_EVENT = $eventName
                }
                $attachment = @{ Since = [datetime]::UtcNow }
                $process = Start-Process -FilePath $nativeProbe -ArgumentList $rdlinkArgs -WorkingDirectory $repoRoot -NoNewWindow -PassThru `
                    -RedirectStandardOutput $rdlinkOut -RedirectStandardError $rdlinkErr
                $null = $process.Handle
                $onResume = {
                    if ($SessionState) { $SessionState.Established = $true }
                    $resumeState.Attempted = $true
                    'USB_RESUME=waiting' | Add-Content $report
                    # The diagnostic interface allows a single open. Both the
                    # probe channel and the held lockdown session still hold the
                    # old device's handle, so the runner's OpenSidecarUsbCtl
                    # cannot query or re-arm configuration 5 until they close.
                    # The probe releases its channel before requesting setup; the
                    # lockdown session has no useful handle across a replug.
                    if ($heldProcess -and !$heldProcess.HasExited) {
                        try {
                            $heldProcess.Kill()
                            $null = $heldProcess.WaitForExit(5000)
                        } catch { }
                    }
                    $script:heldResumeReleased = $true
                    if (!(Wait-SidecarReattachment $process $sessionStop $target[0].InstanceId $attachment.Since)) { return }
                    Assert-SessionWanted
                    # Enumeration and driver state can lag the physical replug by
                    # a few seconds; retry the whole preparation while the probe
                    # still waits for its ready signal.
                    $prepared = $false
                    # One reattachment may need several readiness checks.
                    # Preserve whether SET_MODE was already sent across them.
                    $sent = $false
                    for ($attempt = 0; $attempt -lt 12 -and !$process.HasExited -and
                        !($sessionStop -and (Test-Path -LiteralPath $sessionStop)); $attempt++) {
                        try {
                            & (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1') -ModeRequested ([ref]$sent) -ExpectedInstance $target[0].InstanceId -ExpectedInf $activeInf
                            if ($process.HasExited) { return }
                            $parents = @(Get-PnpDevice -PresentOnly | Where-Object InstanceId -Match '^USB\\VID_05AC&PID_12AB\\')
                            if ($parents.Count -ne 1 -or $parents[0].InstanceId -ne $target[0].InstanceId -or
                                (Get-PnpDeviceProperty -InstanceId $parents[0].InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data -ne $activeInf) {
                                throw 'Reattached parent or driver changed.'
                            }
                            Start-ValidatedNcm
                            $prepared = $true
                            break
                        } catch {
                            Start-Sleep -Milliseconds 750
                        }
                    }
                    if (!$prepared) { return }
                    $attachment.Since = [datetime]::UtcNow
                    'USB_RESUME=ncm_ready' | Add-Content $report
                    $null = $resumeReady.Set()
                }
                if (!(Wait-SidecarProbeExit $process $rdlinkWatchdogMs $sessionStop $resumeRequest $onResume)) {
                    if (!$process.HasExited) { $process.Kill() }
                    $process.WaitForExit()
                    $rdlinkExit = 'timeout'
                } else { $rdlinkExit = [string]$process.ExitCode }
                if (($resumeState.Attempted -or $SessionState.Established -or
                        ($displayActive -and $displayActive.WaitOne(0))) -and
                    !($sessionStop -and (Test-Path -LiteralPath $sessionStop))) {
                    # The display was established and the probe exited after
                    # a link loss. Let the connection loop try one fresh
                    # reconnect with the preserved UUID/relay channel, then
                    # stop if that also fails.
                    $SessionState.Established = $true
                    $SessionState.ResumeFailed = $true
                }
            } finally {
                if ($displayActive) {
                    if ($SessionState -and $displayActive.WaitOne(0)) { $SessionState.Established = $true }
                    $displayActive.Dispose()
                }
                if ($resumeReady) { $resumeReady.Dispose() }
                if ($resumeRequest) { $resumeRequest.Dispose() }
                Remove-Item Env:OPENSIDECAR_RESUME_EVENT -ErrorAction SilentlyContinue
                Remove-Item Env:OPENSIDECAR_USB_DUP_PID -ErrorAction SilentlyContinue
                Remove-Item Env:OPENSIDECAR_USB_DUP_HANDLE -ErrorAction SilentlyContinue
            }
            "NATIVE_RDLINK_VERIFY_EXIT=$rdlinkExit" | Add-Content $report
            Get-Content -LiteralPath $rdlinkOut,$rdlinkErr -ErrorAction SilentlyContinue | Add-Content $report
            Write-Output "NATIVE_RDLINK_VERIFY_EXIT=$rdlinkExit"
            Get-Content -LiteralPath $rdlinkOut -ErrorAction SilentlyContinue | Write-Output
            Get-Content -LiteralPath $rdlinkErr -ErrorAction SilentlyContinue | Write-Output
            if ($null -ne $wifiProc) {
                if (($sessionStop -and !$wifiProc.HasExited) -or !$wifiProc.WaitForExit(10000)) {
                    Stop-Process -Id $wifiProc.Id -Force -ErrorAction SilentlyContinue
                }
                Get-Content -LiteralPath $wifiOut,$wifiErr -ErrorAction SilentlyContinue | Add-Content $report
                Get-Content -LiteralPath $wifiOut -ErrorAction SilentlyContinue | Write-Output
            }
        }
        if ($NativeRemotedConnect) {
            $nativeProbe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
            if (!(Test-Path -LiteralPath $nativeProbe -PathType Leaf)) {
                throw 'Build the Release OpenSidecarNativeProbe before the remoted connect probe'
            }
            $remotedOut = $report + '.remoted-connect.out'
            $remotedErr = $report + '.remoted-connect.err'
            "[$((Get-Date).ToString('o'))] Starting _remoted._tcp connect probe over NCM4 ($ImportedVerifySeconds s): discovery + TCP handshake only, no RSD/auth/application data." | Add-Content $report
            $process = Start-Process -FilePath $nativeProbe -ArgumentList @('--remoted-connect-ncm4',[string]$ImportedVerifySeconds) -WorkingDirectory $repoRoot -NoNewWindow -PassThru `
                -RedirectStandardOutput $remotedOut -RedirectStandardError $remotedErr
            $null = $process.Handle
            if (!$process.WaitForExit(($ImportedVerifySeconds + 20) * 1000)) {
                Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
                $remotedExit = 'timeout'
            } else { $remotedExit = [string]$process.ExitCode }
            "NATIVE_REMOTED_CONNECT_EXIT=$remotedExit" | Add-Content $report
            Get-Content -LiteralPath $remotedOut,$remotedErr -ErrorAction SilentlyContinue | Add-Content $report
            Write-Output "NATIVE_REMOTED_CONNECT_EXIT=$remotedExit"
            Get-Content -LiteralPath $remotedOut -ErrorAction SilentlyContinue | Write-Output
        }
        if ($NativeCompanionPairing) {
            $nativeProbe = Join-Path $repoRoot "build/$platform/Release/OpenSidecarNativeProbe.exe"
            if (!(Test-Path -LiteralPath $nativeProbe -PathType Leaf)) {
                throw 'Build the Release OpenSidecarNativeProbe before interactive pairing'
            }
            "[$((Get-Date).ToString('o'))] Starting interactive native Companion Pair-Setup. Password input is console-only and is not copied to this report." | Add-Content $report
            # Invoke directly so the native client's password prompt retains the real console.
            $pairArgs = @('--companion-pair-ncm4', [string]$PairDiscoverySeconds, [string]$PairingSeconds,
                $CredentialTargetPath, $NativeSelfInfoPath, $PendingCredentialPath, $ResultCredentialPath)
            if ($DetailedPairingResult) { $pairArgs += '--detailed-result' }
            $pairTimer = [Diagnostics.Stopwatch]::StartNew()
            & $nativeProbe @pairArgs
            $nativePairExit = $LASTEXITCODE
            $pairTimer.Stop()
            if ($null -ne $SessionState) {
                $SessionState.PairingExitCode = $nativePairExit
                $SessionState.PairingMilliseconds = $pairTimer.ElapsedMilliseconds
            }
            "[$((Get-Date).ToString('o'))] Interactive pairing ended after $($pairTimer.ElapsedMilliseconds) ms." | Add-Content $report
            "NATIVE_COMPANION_PAIR_EXIT=$nativePairExit" | Add-Content $report
            Write-Output "NATIVE_COMPANION_PAIR_EXIT=$nativePairExit"
            if ($nativePairExit -ne 0) { throw "Native Companion Pair-Setup/session probe exited with code $nativePairExit" }
        }
    }
    'CHECK: real config-5 readback, usbmux endpoints and both GET_NTB_PARAMETERS replies. Cleanup pending; native Sidecar admission/video remain untested.' | Add-Content $report
    $controlPassed = $true
} finally {
    if ($null -ne $heldProcess) {
        try {
            if (!$heldProcess.HasExited) {
                $heldProcess.StandardInput.WriteLine('finish')
                $heldProcess.StandardInput.Close()
            }
            $cleanupMs = if ($sessionStop) { 4000 } else { 30000 }
            if (!$heldProcess.WaitForExit($cleanupMs)) { throw 'Held session cleanup timed out.' }
            $heldSummary = $heldProcess.StandardOutput.ReadToEnd().Trim()
            if ($heldSummary) {
                $heldSummary | Add-Content -LiteralPath $report
                Write-Output $heldSummary
            }
            if ($heldProcess.ExitCode -ne 0 -and !$heldResumeReleased) { throw 'Held session readback or cleanup failed.' }
        } catch {
            $heldFailure = $_
            'HELD_LOCKDOWN_RESULT=inconclusive' | Add-Content -LiteralPath $report
        } finally {
            if (!$heldProcess.HasExited) { $heldProcess.Kill(); $heldProcess.WaitForExit() }
            $heldProcess.Dispose()
        }
    }
    # Always drop configured pipes; if removal happened, this logs failure without masking it.
    $released = Invoke-Diagnostic 'release'
    if ($NativeCompanionPairing -and $null -ne $SessionState) { $SessionState.ReleaseExitCode = $released.Exit }
    if ($sessionStop -and $released.Exit -ne 0) {
        Assert-SidecarUsbAttached $released
    }
    Write-Output "Diagnostic report: $report. Restore Apple binding with scripts/usb-diagnostic-bind.ps1 -Restore."
    if ($released.Exit -ne 0) {
        'FAIL: deconfiguration failed; operator recovery required.' | Add-Content $report
        if ($controlPassed) { throw 'Control checks passed but deconfiguration failed; operator recovery required' }
        Write-Warning 'Deconfiguration also failed; operator recovery required. See diagnostic report.'
    }
    if ($heldFailure) {
        # The held lockdown session only feeds the os_trace capture; the native
        # display probe runs independently. An inconclusive readback must not
        # fail an otherwise successful run (the UI surfaces the exit code).
        Write-Warning 'Held lockdown readback was inconclusive; continuing.'
    }
}
if ($controlPassed) {
    'PASS: USB control checks and deconfiguration completed. Native session/video untested.' | Add-Content $report
    Write-Output "USB control gate passed and deconfigured. Report: $report"
}
