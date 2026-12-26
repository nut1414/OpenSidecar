#Requires -Version 5.1
# The default is read only. InstallAndTest leaves the test driver and trust
# installed. Test runs the same USB control checks on an existing binding.
[CmdletBinding()]
param(
    [ValidateSet('Check','InstallAndTest','Test','Resume')][string]$Action = 'Check',
    [switch]$ProbeData,
    [ref]$MatchedInstance,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ReviewedCertificateSha256
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
. (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
$root = Split-Path $PSScriptRoot -Parent
$debugDir = Join-Path $root 'artifacts/usb-debug'
$package = Join-Path (Get-OpenSidecarPackageRoot $root) 'usb-diagnostic-package'
$bind = Join-Path $PSScriptRoot 'usb-diagnostic-bind.ps1'
$runner = Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1'

function Get-SurfaceUsbInterfaceCount([string]$Instance) {
    # PnP can report the newly installed service while the old stack still
    # owns the device. Count enabled interfaces without opening a USB handle.
    if (!('OpenSidecarUsbInterfaces' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OpenSidecarUsbInterfaces {
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint CM_Get_Device_Interface_List_SizeW(out uint size, ref Guid cls, string id, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint CM_Get_Device_Interface_ListW(ref Guid cls, string id, [Out] char[] list, uint size, uint flags);

    public static int Count(string id) {
        // DiagnosticInterface in src/OpenSidecarUsb/DiagnosticProtocol.h.
        Guid cls = new Guid("b7f8dc31-1723-4d9f-a512-90f811305c49");
        const uint present = 0, bufferSmall = 0x1a;
        for (int attempt = 0; attempt < 3; ++attempt) {
            uint size;
            uint cr = CM_Get_Device_Interface_List_SizeW(out size, ref cls, id, present);
            if (cr != 0 || size < 1 || size > 1048576) break;
            if (size == 1) return 0;
            char[] list = new char[size];
            cr = CM_Get_Device_Interface_ListW(ref cls, id, list, size, present);
            if (cr == bufferSmall) continue;
            if (cr != 0) break;
            if (list[list.Length - 1] != '\0' || list[list.Length - 2] != '\0') break;
            int count = 0;
            for (int i = 1; i < list.Length; ++i) {
                if (list[i - 1] != '\0' && list[i] == '\0') ++count;
            }
            return count;
        }
        throw new InvalidOperationException("Windows could not enumerate USB interfaces.");
    }
}
'@
    }
    return [OpenSidecarUsbInterfaces]::Count($Instance)
}

function Get-SurfaceUsbInterfaces([string]$Instance) {
    $flags = (Get-PnpDeviceProperty -InstanceId $Instance -KeyName DEVPKEY_Device_DevNodeStatus -ErrorAction Stop).Data
    if ($null -eq $flags) { throw 'Windows did not report the iPad device state.' }
    $started = [bool]($flags -band 0x8)        # DN_STARTED
    $restart = [bool]($flags -band 0x100)      # DN_NEED_RESTART
    $all = Get-SurfaceUsbInterfaceCount
    $matched = if ($all -gt 0) { Get-SurfaceUsbInterfaceCount $Instance } else { 0 }
    [pscustomobject]@{
        Total = $all; Matched = $matched; Started = $started; RestartRequired = $restart
        Ready = ($started -and !$restart -and $all -eq 1 -and $matched -eq 1)
    }
}

function Get-MeasuredSurfaceParent([ref]$Instance) {
    $parents = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object {
        $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$'
    })
    if ($parents.Count -ne 1 -or $parents[0].Status -ne 'OK') {
        throw 'Connect exactly one healthy iPad and keep it unlocked.'
    }
    $record = Join-Path $debugDir 'credential-target.json'
    $file = Get-Item -LiteralPath $record -Force -ErrorAction SilentlyContinue
    if (!$file -or $file.PSIsContainer -or $file.Length -gt 4096 -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Measure your iPad on the Apple driver before running the test.'
    }
    $target = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
    $id = [string]$parents[0].InstanceId
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($id))).Replace('-', '') }
    finally { $sha.Dispose() }
    if ($target -isnot [pscustomobject] -or $target.version -ne 1 -or
        $target.instance_hash -isnot [string] -or $target.instance_hash -ne $hash) {
        throw 'This iPad does not match the saved USB target.'
    }
    $service = (Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_Service -ErrorAction Stop).Data
    if ($service -notin 'usbccgp','OpenSidecarUsbDriver') { throw 'Unexpected iPad driver.' }
    $problem = (Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_ProblemCode -ErrorAction Stop).Data
    if ($problem -ne 0) { throw 'Windows reported a problem with this iPad.' }
    if ($Instance) { $Instance.Value = $id }
    return $service
}

if ($env:OS -ne 'Windows_NT' -or (Get-OpenSidecarPlatform) -ne 'ARM64') {
    throw 'Run the Surface test on Windows ARM64.'
}
Test-UsbDiagnosticPackage -RepoRoot $root | Out-Null
$certFile = Join-Path $package 'OpenSidecarUsbDriver.cer'
$signer = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certFile).Thumbprint
Assert-UsbDiagnosticBindingSigner -PackagePath $package -ExpectedSigner $signer `
    -ReviewedCertificateSha256 $ReviewedCertificateSha256
$boot = Get-UsbDriverEnvironment
if (!$boot.TestDriverBootReady) { throw 'Windows is not ready for the test driver.' }
$instance = $null
$service = Get-MeasuredSurfaceParent -Instance ([ref]$instance)
$interfaces = if ($service -eq 'OpenSidecarUsbDriver') { Get-SurfaceUsbInterfaces $instance }
if ($Action -eq 'Check') {
    if ($ProbeData) { throw 'Choose a USB test action to probe data transfer.' }
    # A caller preparing the mode needs the verified parent again. Keep
    # the identifier in memory and out of the printable check result.
    if ($MatchedInstance) { $MatchedInstance.Value = $instance }
    [pscustomobject]@{
        TestDriverBootReady = $true; PackageVerified = $true; TargetMatched = $true; Service = $service
        DiagnosticInterfaces = $interfaces.Total; TargetInterfaces = $interfaces.Matched; InterfaceReady = $interfaces.Ready
        RestartRequired = $interfaces.RestartRequired
    }
    return
}
$install = $Action -eq 'InstallAndTest'
if ($install -and $service -ne 'usbccgp') { throw 'InstallAndTest requires the original Apple driver. Use Test for an existing installation.' }
if (!$install -and $service -ne 'OpenSidecarUsbDriver') { throw 'Test requires an installed OpenSidecar driver.' }
if (!$install -and !$interfaces.Ready) {
    if ($interfaces.RestartRequired) {
        Write-Warning 'Windows needs to finish the driver change. Reconnect the iPad, run Check and restart Windows if still required.'
        exit 3010
    }
    if ($interfaces.Total -eq 0) {
        throw 'The driver is selected but its USB interface is inactive. Reconnect the iPad and run Check again.'
    }
    throw 'Expected exactly one active diagnostic interface for the measured iPad.'
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($install) {
        Write-Host 'This will replace the iPad USB driver and trust the test signer for this computer.'
        Write-Host 'The driver and certificate will remain installed. Keep this kit for recovery.'
    }
    if ($Action -eq 'Resume') { Write-Host 'Resume keeps the current USB mode and stops if the earlier mode change did not complete.' }
    else { Write-Host 'This test switches the iPad USB mode if needed.' }
    Write-Host 'The test checks both data interfaces and releases them.'
    if ($ProbeData) { Write-Host 'The eight second data probe checks iPad service discovery over USB without signing in.' }
    Write-Host 'Close Apple Devices after sync finishes. Keep the iPad plugged in and unlocked.'
    $answer = Read-Host 'Press Enter to request administrator access, or type Q to cancel'
    if ($answer -ne '') { Write-Host 'Canceled.'; exit 1223 }
    $shell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    # Use -File with validated literal arguments. The elevated copy repeats all checks.
    $arguments = '-NoProfile -NonInteractive -File "{0}" -Action {1} -ReviewedCertificateSha256 {2}' -f `
        $PSCommandPath, $Action, $ReviewedCertificateSha256
    if ($ProbeData) { $arguments += ' -ProbeData' }
    try {
        $child = Start-Process -FilePath $shell -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    } catch {
        Write-Warning 'Windows could not start the administrator session. Check the USB report before retrying.'
        exit 1223
    }
    if ($null -eq $child.ExitCode) { throw 'Could not read the result. Check the driver and the USB report before retrying.' }
    if ($child.ExitCode -eq 3010) {
        Write-Warning 'Windows requested a restart. Keep this kit and run Test after restarting.'
        exit 3010
    }
    if ($child.ExitCode -ne 0) {
        Write-Warning "USB setup stopped (code $($child.ExitCode)). Check the latest surface-usb report in artifacts\usb-debug."
        exit $child.ExitCode
    }
    Write-Host 'The iPad passed the USB control test. OpenSidecar remains installed.'
    if ($ProbeData) { Write-Host 'The iPad also passed USB service discovery.' }
    return
}

# Save only allowlisted status fields. Never store a PnP identifier, the
# binding snapshot itself, command output, or an exception message.
$summary = [ordered]@{ Stage = 'install'; Action = $Action; Passed = $false; RestartRequired = $false }
$modeRequested = $false
$lock = [IO.File]::Open((Join-Path $debugDir 'session.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try {
    if ($install) {
        $messages = @(& $bind -ReviewedCertificateSha256 $ReviewedCertificateSha256)
        if ($messages -match 'restart requested by Windows: True') { $summary.RestartRequired = $true; exit 3010 }
        if (!($messages -match 'restart requested by Windows: False')) { throw 'Missing driver installation result.' }
        Start-Sleep -Seconds 2
    }
    $summary.Stage = 'binding'
    $instance = $null
    if ((Get-MeasuredSurfaceParent -Instance ([ref]$instance)) -ne 'OpenSidecarUsbDriver') { throw 'The diagnostic driver did not start.' }
    Assert-UsbDiagnosticBindingSigner -PackagePath $package -ExpectedSigner $signer
    $activeInf = & $runner -ValidateBindingOnly
    if ($activeInf -isnot [string] -or $activeInf -notmatch '^oem[0-9]+\.inf$') { throw 'Unexpected driver verification result.' }
    $summary.Stage = 'readiness'
    $summary.Interfaces = Get-SurfaceUsbInterfaces $instance
    if ($summary.Interfaces.RestartRequired) { $summary.RestartRequired = $true; exit 3010 }
    if (!$summary.Interfaces.Ready) { throw 'The measured iPad has no unique active interface.' }
    $ready = & (Join-Path $PSScriptRoot 'check-pairverify-usb-readiness.ps1') | ConvertFrom-Json
    $summary.BindingSnapshotExists = $ready.BindingSnapshotExists
    $summary.FailedStage = $ready.FailedStage
    $summary.DriverQuery = $ready.DriverQuery
    if ($ready.Result -or $null -eq $ready.BindingSnapshotExists) { throw 'Could not confirm driver state.' }
    if (!$ready.BindingSnapshotExists) { throw 'The original driver recovery snapshot is missing.' }
    if (!$ready.DiagnosticDriverGatePassed -or !$ready.DriverQuery.Ready) { throw 'The diagnostic driver is not ready.' }
    $summary.Stage = 'mode'
    $prepare = Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1'
    & $prepare -ExpectedInstance $instance -ExpectedInf $activeInf -ModeRequested ([ref]$modeRequested) -CurrentModeOnly:($Action -eq 'Resume') | Out-Null
    if ((Get-MeasuredSurfaceParent) -ne 'OpenSidecarUsbDriver') { throw 'The target changed after mode selection.' }
    # The mode helper sends at most one SET_MODE. The runner must not send another.
    $summary.Stage = 'interfaces'
    $result = @(& $runner -StartNcm -NativeNcmProbe:$ProbeData)
    if (!($result -match '^USB control gate passed and deconfigured\.')) { throw 'Missing USB completion result.' }
    $summary.ControlsPassed = $true
    if ($ProbeData) {
        $summary.Stage = 'discovery'
        $codes = @($result -match '^NATIVE_CPP_NCM4_EXIT=(-?\d+|timeout|unavailable)$')
        if ($codes.Count -ne 1) { throw 'Missing USB discovery report.' }
        $summary.DiscoveryExit = $codes[0].Split('=')[1]
        if ($summary.DiscoveryExit -ne '0') { throw 'USB controls passed, but iPad service discovery failed.' }
    }
    $summary.Passed = $true
    Write-Output 'USB configuration 5, NCM2, NCM4 and deconfiguration passed. Video and input still need a live session.'
} catch {
    $summary.Script = [IO.Path]::GetFileName($_.InvocationInfo.ScriptName)
    $summary.Line = $_.InvocationInfo.ScriptLineNumber
    $summary.ErrorType = $_.Exception.GetType().Name
    $code = @{install=10;binding=20;readiness=21;mode=30;interfaces=40;discovery=41}[$summary.Stage]
    Write-Warning "USB test stopped at $($summary.Stage) in $($summary.Script) line $($summary.Line) (code $code)."
    exit $code
} finally {
    $summary.ModeRequested = $modeRequested
    try {
        $file = Join-Path $debugDir ('surface-usb-' + [guid]::NewGuid().ToString('N') + '.json')
        $stream = [IO.File]::Open($file, 'CreateNew', 'Write', 'None')
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes(($summary | ConvertTo-Json -Depth 4))
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
    } catch { Write-Warning 'Could not save the USB test summary.' }
    $lock.Dispose()
}
