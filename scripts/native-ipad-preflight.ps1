[CmdletBinding()]
param([string]$PythonExe, [switch]$RunOfflineTests, [string]$ReportPath)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'python-runtime.ps1')
. (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
. (Join-Path $PSScriptRoot 'readonly-pnp-inventory.ps1')
$report = [ordered]@{Version=1;TimeUtc=[DateTime]::UtcNow.ToString('o');NativeSessionVerified=$false;VideoVerified=$false}
$report.Platform = Get-OpenSidecarPlatform
$blockers = [Collections.Generic.List[string]]::new()
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $report.Administrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $report.Environment = Get-UsbDriverEnvironment
    if (!$report.Environment.TestDriverBootReady) { $blockers.Add('Current Windows boot policy cannot load the prepared test-signed kernel driver') }
} catch {
    $report.EnvironmentErrorType = $_.Exception.GetType().Name
    $blockers.Add('Windows boot policy could not be verified')
}
try { $report.Package = Test-UsbDiagnosticPackage -RepoRoot $repoRoot } catch {
    $report.PackageErrorType = $_.Exception.GetType().Name
    $blockers.Add('Diagnostic package missing, stale or invalid; run scripts/build-usb-diagnostic.ps1')
}
$report.PythonReady = $false
try {
    $PythonExe = Resolve-OpenSidecarPythonExe -RequestedPath $PythonExe
    # Avoid embedded quotes: Windows PowerShell 5.1's native argument marshalling
    # otherwise strips the quotes around a Python string literal.
    $runtime = & $PythonExe -c 'import sys,struct,json; print(json.dumps(dict(major=sys.version_info.major,minor=sys.version_info.minor,bits=8*struct.calcsize(chr(80)))))'
    if ($LASTEXITCODE -ne 0) { throw 'Python check failed' }
    $report.Python = $runtime | ConvertFrom-Json
    $report.PythonReady = ($report.Python.major -eq 3 -and $report.Python.minor -ge 10 -and $report.Python.bits -eq 64)
    if (!$report.PythonReady) { throw '64-bit Python >=3.10 required' }
} catch {
    $report.PythonErrorType = $_.Exception.GetType().Name
    $blockers.Add('64-bit Python >=3.10 unavailable')
}
$report.OfflineTests = 'not_run'
if ($RunOfflineTests -and $report.PythonReady) {
    $oldPreference = $ErrorActionPreference
    $oldTemp = $env:TEMP
    $oldTmp = $env:TMP
    $oldTmpdir = $env:TMPDIR
    $testTempDirectory = Join-Path (Join-Path $repoRoot '.task-tmp') ('native-ipad-preflight-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $testTempDirectory | Out-Null
        $env:TEMP = $testTempDirectory
        $env:TMP = $testTempDirectory
        $env:TMPDIR = $testTempDirectory
        $ErrorActionPreference = 'Continue'
        $testOutput = @(& $PythonExe -m unittest discover -s (Join-Path $repoRoot 'tools/native-sidecar') -p 'test_*.py' 2>&1)
        $testExit = $LASTEXITCODE
        $testSummary = $testOutput -join "`n"
        $runMatch = [regex]::Match($testSummary, '(?m)^Ran\s+(\d+)\s+tests?')
        if ($runMatch.Success) { $report.OfflineTestCount = [int]$runMatch.Groups[1].Value }
        $skipMatch = [regex]::Match($testSummary, '(?m)^(?:OK|FAILED).*?skipped=(\d+)')
        $report.OfflineTestSkipped = if ($skipMatch.Success) { [int]$skipMatch.Groups[1].Value } else { 0 }
    } finally {
        $ErrorActionPreference = $oldPreference
        $env:TEMP = $oldTemp
        $env:TMP = $oldTmp
        $env:TMPDIR = $oldTmpdir
        if (Test-Path -LiteralPath $testTempDirectory) {
            Remove-Item -LiteralPath $testTempDirectory -Recurse -Force
        }
    }
    $report.OfflineTests = if ($testExit -eq 0) { 'passed' } else { 'failed' }
    $report.OfflineTestExit = $testExit
    # Do not place failed assertion payloads or raw tracebacks into this report.
    if ($testExit -ne 0) { $blockers.Add('Offline native-sidecar tests failed; inspect tests locally before hardware use') }
}
$sourceHashes = [ordered]@{}
Get-ChildItem -LiteralPath (Join-Path $repoRoot 'tools/native-sidecar') -Filter '*.py' -File | Sort-Object Name | ForEach-Object {
    $sourceHashes[$_.Name] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
}
$report.PythonSourceHashes = $sourceHashes
$report.Device = $null
$report.RestoreSnapshotPresent = Test-Path -LiteralPath (Join-Path $repoRoot 'artifacts/usb-debug/diagnostic-binding.json')
$report.RestoreSnapshotValid = $false
try {
    $usedPnPUtilFallback = $false
    $presentPnpDevices = $null
    $devices = @()
    try {
        $presentPnpDevices = @(Get-PnpDevice -PresentOnly -ErrorAction Stop)
        $devices = @($presentPnpDevices | Where-Object InstanceId -Match '^USB\\VID_05AC&PID_12AB\\')
    } catch {
        $presentPnpDevices = $null
    }
    # Some restricted shells return an empty array instead of an error when
    # the PnP PowerShell provider cannot enumerate present devices. Treat that
    # as unavailable and use the same read-only, serial-redacting PnPUtil path
    # rather than reporting a false no-iPad result.
    if ($null -eq $presentPnpDevices -or $presentPnpDevices.Count -eq 0 -or $devices.Count -eq 0) {
        $presentPnpDevices = $null
        $fallback = Get-OpenSidecarPnPUtilUsbInventory -SnapshotInstanceId $null
        $devices = @($fallback.Candidates | Where-Object MatchesCurrentDiagnosticProduct)
        $usedPnPUtilFallback = $true
        $report.DeviceInventorySource = 'pnputil_read_only_fallback'
    }
    if ($devices.Count -ne 1) { throw 'Need exactly one measured whole iPad' }
    $device = $devices[0]
    if ($null -ne $presentPnpDevices) {
        $parentCorrelationComplete = $true
        $ncmRecords = foreach ($ncmDevice in $presentPnpDevices) {
            if ([string]$ncmDevice.InstanceId -notmatch '^USB\\VID_05AC&PID_12AB&MI_0[2345]\\') { continue }
            $childParent = $null
            try { $childParent = (Get-PnpDeviceProperty -InstanceId $ncmDevice.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data } catch { }
            if ([string]::IsNullOrWhiteSpace([string]$childParent)) {
                $parentCorrelationComplete = $false
                continue
            }
            if ([string]$childParent -ine [string]$device.InstanceId) { continue }
            $childService = $null
            $childProblem = $null
            try { $childService = (Get-PnpDeviceProperty -InstanceId $ncmDevice.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction Stop).Data } catch { }
            try { $childProblem = (Get-PnpDeviceProperty -InstanceId $ncmDevice.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction Stop).Data } catch { }
            [pscustomobject]@{InstanceId=$ncmDevice.InstanceId;ParentInstanceId=[string]$childParent;Status=[string]$ncmDevice.Status;Service=$childService;ProblemCode=$childProblem}
        }
        $report.NcmInterfaceInventory = ConvertFrom-OpenSidecarNcmInterfaceInventory -Devices @($ncmRecords)
        $report.NcmInterfaceInventory.ParentCorrelationComplete = $parentCorrelationComplete
        # Get-PnpDevice exposes no enumeration-complete sentinel. Positive
        # observations are useful, but absence and all-nodes-health claims
        # remain unknown unless a separate complete native inventory proves it.
        $report.NcmInterfaceInventory.EnumerationCompletenessVerified = $false
        $report.NcmInterfaceInventory.Scope = 'selected_whole_ipad_parent'
        $report.NcmInterfaceInventory.NcmNegotiationVerified = $false
        if ($parentCorrelationComplete) {
            $report.NcmInterfaceInventory.State = 'enumerated_read_only_parent_correlated_completeness_unverified'
            if (!$report.NcmInterfaceInventory.Function2ControlAndDataPresent) {
                $report.NcmInterfaceInventory.Function2ControlAndDataPresent = $null
            }
            if (!$report.NcmInterfaceInventory.Function4ControlAndDataPresent) {
                $report.NcmInterfaceInventory.Function4ControlAndDataPresent = $null
            }
            $report.NcmInterfaceInventory.Function2ControlAndDataProblemFree = $null
            $report.NcmInterfaceInventory.Function4ControlAndDataProblemFree = $null
        } else {
            $report.NcmInterfaceInventory.State = 'parent_correlation_incomplete'
            $report.NcmInterfaceInventory.EnumerationCompletenessVerified = $false
            $report.NcmInterfaceInventory.Function2ControlAndDataPresent = $null
            $report.NcmInterfaceInventory.Function4ControlAndDataPresent = $null
            $report.NcmInterfaceInventory.Function2ControlAndDataProblemFree = $null
            $report.NcmInterfaceInventory.Function4ControlAndDataProblemFree = $null
        }
    } else {
        # The redacted PnPUtil fallback omits transient parent IDs, so it cannot
        # safely correlate MI nodes to the selected whole iPad. Do not combine
        # same-product nodes into a claimed function pair.
        $report.NcmInterfaceInventory = [pscustomobject]@{State='parent_correlation_unavailable';Scope='unverified';
            ParentCorrelationComplete=$false;EnumerationCompletenessVerified=$false;NcmNegotiationVerified=$false;PresentInterfaceCount=$null;
            Function2ControlAndDataPresent=$null;Function4ControlAndDataPresent=$null;
            Function2ControlAndDataProblemFree=$null;Function4ControlAndDataProblemFree=$null;Interfaces=@()}
    }
    if ($usedPnPUtilFallback) {
        $service = $device.Service
        $problem = $device.ProblemCode
        $report.Device = [ordered]@{ProductId=$device.ProductId;Service=$service;ProblemCode=$problem;
            CurrentInfPresent=$null;OriginalAppleStack=($service -eq 'usbccgp');
            DiagnosticStack=($service -eq 'OpenSidecarUsbDriver');RecognizedLowerFilters=$null}
    } else {
        try {
            $service = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction Stop).Data
            $problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction Stop).Data
            $infName = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction Stop).Data
            $filters = @((Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_LowerFilters' -ErrorAction Stop).Data)
            $originalInfPresent = ($infName -match '^[a-zA-Z0-9_.-]+\.inf$' -and (Test-Path -LiteralPath (Join-Path $env:windir "INF/$infName")))
            $report.DeviceInventorySource = 'pnp_powershell'
            $report.Device = [ordered]@{Service=$service;ProblemCode=$problem;CurrentInfPresent=$originalInfPresent;
                OriginalAppleStack=($service -eq 'usbccgp');DiagnosticStack=($service -eq 'OpenSidecarUsbDriver');
                RecognizedLowerFilters=(@($filters | Where-Object { $_ -and $_ -ne 'AppleLowerFilter' }).Count -eq 0)}
        } catch {
            $fallback = Get-OpenSidecarPnPUtilUsbInventory -SnapshotInstanceId $null
            $fallbackDevices = @($fallback.Candidates | Where-Object MatchesCurrentDiagnosticProduct)
            if ($fallbackDevices.Count -ne 1) { throw 'Could not obtain a unique redacted iPad PnP state' }
            $device = $fallbackDevices[0]
            $service = $device.Service
            $problem = $device.ProblemCode
            $usedPnPUtilFallback = $true
            $report.DeviceInventorySource = 'pnputil_read_only_fallback'
            $report.Device = [ordered]@{ProductId=$device.ProductId;Service=$service;ProblemCode=$problem;
                CurrentInfPresent=$null;OriginalAppleStack=($service -eq 'usbccgp');
                DiagnosticStack=($service -eq 'OpenSidecarUsbDriver');RecognizedLowerFilters=$null}
        }
    }
    $report.DiagnosticInterfaceReady = $null
    if ($service -eq 'OpenSidecarUsbDriver') {
        $ctl = Join-Path (Get-OpenSidecarPackageRoot $repoRoot) 'usb-diagnostic-package/OpenSidecarUsbCtl.exe'
        if (Test-Path -LiteralPath $ctl -PathType Leaf) {
            $null = @(& $ctl status 2>&1)
            $report.DiagnosticInterfaceExitCode = $LASTEXITCODE
            $report.DiagnosticInterfaceReady = ($LASTEXITCODE -eq 0)
        } else {
            $report.DiagnosticInterfaceExitCode = $null
            $report.DiagnosticInterfaceReady = $false
        }
        if (!$report.DiagnosticInterfaceReady) {
            $blockers.Add('Bound diagnostic driver does not expose a queryable device interface')
        }
    }
    if ($report.RestoreSnapshotPresent) {
        $state = Get-Content -LiteralPath (Join-Path $repoRoot 'artifacts/usb-debug/diagnostic-binding.json') -Raw | ConvertFrom-Json
        $snapshotIdentityMatches = if ($usedPnPUtilFallback) {
            $freshInventory = Get-OpenSidecarPnPUtilUsbInventory -SnapshotInstanceId $state.InstanceId
            @($freshInventory.Candidates | Where-Object { $_.ProductId -eq $device.ProductId -and $_.MatchesRestoreSnapshot }).Count -eq 1
        } else { $state.InstanceId -eq $device.InstanceId }
        if ($state.Version -ne 1 -or !$snapshotIdentityMatches -or
            $state.OriginalService -ne 'usbccgp' -or $state.OriginalInf -notmatch '^[a-zA-Z0-9_.-]+\.inf$') { throw 'Snapshot differs from measured device' }
        $originalInf = Join-Path $env:windir "INF/$($state.OriginalInf)"
        if ((Get-FileHash -LiteralPath $originalInf).Hash -ne $state.OriginalInfHash) { throw 'Saved INF changed' }
        if ($state.SecurityPresent) { [void][Convert]::FromBase64String($state.SecurityBytes) }
        $report.RestoreSnapshotValid = $true
    }
    if ($service -eq 'usbccgp' -and $report.PythonReady) {
        $oldPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $appleOutput = @(& $PythonExe (Join-Path $repoRoot 'tools/native-sidecar/usbmux_probe.py') --summary 2>&1)
            $appleExit = $LASTEXITCODE
        } finally { $ErrorActionPreference = $oldPreference }
        $report.AppleBaseline = ($appleOutput -join "`n") | ConvertFrom-Json
        $report.AppleBaselineExit = $appleExit
        if ($appleExit -ne 0) { $blockers.Add('Apple baseline QueryType unavailable; verify it before binding') }
    }
    if ($service -ne 'OpenSidecarUsbDriver') { $blockers.Add('Measured iPad is not bound to the diagnostic driver') }
    if ($service -eq 'OpenSidecarUsbDriver' -and !$report.RestoreSnapshotValid) { $blockers.Add('Diagnostic binding has no validated Apple restore snapshot') }
    if ($problem -ne 0) { $blockers.Add('Whole-device PnP problem must be resolved before testing') }
} catch {
    $report.DeviceOrSnapshotErrorType = $_.Exception.GetType().Name
    $blockers.Add('Connected whole-device state or restore snapshot could not be verified')
}
if (!$report.Administrator) { $blockers.Add('Hardware diagnostic access requires an administrator shell') }
if ($report.RestoreSnapshotPresent -and $report.Device -and $report.Device.OriginalAppleStack) {
    $blockers.Add('Existing snapshot while Apple is bound: review prior recovery before installing again')
}
$report.HardwareBlockers = @($blockers.ToArray())
$report.HardwareRunReady = ($blockers.Count -eq 0)
$report.OfflinePreparationVerified = ($null -ne $report.Package -and $report.PythonReady -and $report.OfflineTests -eq 'passed')
$directory = Join-Path $repoRoot 'artifacts/usb-debug'
New-Item -ItemType Directory -Force $directory | Out-Null
$reportPath = if ($ReportPath) { [IO.Path]::GetFullPath($ReportPath) } else {
    Join-Path $directory ('native-preflight-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.json')
}
$allowedDirectory = [IO.Path]::GetFullPath($directory).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
if (!$reportPath.StartsWith($allowedDirectory, [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetExtension($reportPath) -ne '.json') { throw 'Preflight report must be a JSON file inside artifacts/usb-debug' }
$report | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $reportPath -Encoding UTF8
Write-Output "Read-only preflight saved: $reportPath"
[pscustomobject]@{OfflinePreparationVerified=$report.OfflinePreparationVerified;HardwareRunReady=$report.HardwareRunReady;
    HardwareBlockers=$report.HardwareBlockers;NativeSessionVerified=$false;VideoVerified=$false}
