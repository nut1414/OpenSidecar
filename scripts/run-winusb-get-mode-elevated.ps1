[CmdletBinding()]
param([switch]$KeepOpen)

$ErrorActionPreference = 'Stop'

function Test-OpenSidecarAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (!(Test-OpenSidecarAdministrator)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $probePath = Join-Path $repoRoot 'tools/native-sidecar/winusb-read-mode.ps1'
    if (!(Test-Path -LiteralPath $probePath -PathType Leaf)) {
        throw 'The GET_MODE-only WinUSB probe is missing.'
    }

    # Do not raise UAC for a device/interface that is not currently exposed.
    # This performs only SetupAPI enumeration and a zero-access CreateFile;
    # it does not initialize WinUSB, query descriptors, or send USB requests.
    $preflightOutput = @(& $probePath -OpenOnly -NoAccessOpen -NoExit)
    $preflightResult = $null
    try {
        $preflightResult = ($preflightOutput -join "`n") | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-Output 'No elevation requested: the read-only interface preflight did not return a valid sanitized result. No USB request was sent.'
        exit 2
    }
    $openOnlyReady = $preflightResult.Result -ceq 'Open-only succeeded' -and
        $preflightResult.Operation -ceq 'Open-only' -and
        $preflightResult.NoAccessOpen -eq $true -and
        $preflightResult.ControlRequestSent -eq $false -and
        $preflightResult.WinUsbInitialized -eq $false
    $singlePathNeedsElevation = $preflightResult.Result -ceq 'Open-only unavailable' -and
        $preflightResult.Operation -ceq 'Open-only' -and
        $preflightResult.NoAccessOpen -eq $true -and
        $preflightResult.ControlRequestSent -eq $false -and
        $preflightResult.WinUsbInitialized -eq $false -and
        $preflightResult.InterfacePipePolicyReset -ceq 'not_invoked' -and
        $preflightResult.StandardDescriptorQueriesMayOccur -eq $false -and
        $preflightResult.UsbModeChanged -eq $false -and
        $preflightResult.UsbConfigurationChanged -eq $false -and
        $preflightResult.ErrorType -ceq 'Win32Exception' -and
        $preflightResult.Error -ceq 'CreateFileW on WinUSB interface'
    if (-not ($openOnlyReady -or $singlePathNeedsElevation)) {
        Write-Output 'No elevation requested: exactly one present/openable MI_01 WinUSB path was not established. No USB request was sent and no device state changed.'
        exit 2
    }

    $powerShellExe = (Get-Command powershell.exe -CommandType Application -ErrorAction Stop).Source
    $quotedScriptPath = '"' + $PSCommandPath.Replace('"', '""') + '"'
    $arguments = '-NoProfile -ExecutionPolicy Bypass -NoExit -File ' + $quotedScriptPath + ' -KeepOpen'
    try {
        Start-Process -FilePath $powerShellExe -ArgumentList $arguments -Verb RunAs | Out-Null
        Write-Output 'The elevated probe was launched. Its only explicit Apple vendor request is GET_MODE; WinUsb_Initialize may also query USB descriptors and resets MI_01 pipe policies to defaults. It is not passive. Its result and report path will appear in the new PowerShell window.'
        exit 0
    }
    catch {
        Write-Output 'Elevation was cancelled or could not start. No USB request was sent and no device state changed.'
        exit 1223
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$probePath = Join-Path $repoRoot 'tools/native-sidecar/winusb-read-mode.ps1'
if (!(Test-Path -LiteralPath $probePath -PathType Leaf)) {
    throw 'The GET_MODE-only WinUSB probe is missing.'
}

# Run the existing probe in result-returning mode so its standalone exit
# behavior cannot bypass this wrapper's sanitized report. GET_MODE is the only
# explicit Apple vendor request; WinUsb_Initialize may also query standard USB
# descriptors and resets interface pipe-policy settings to defaults.
$probeOutput = @(& $probePath -NoExit)
$probeResult = $null
$probeExitCode = 1
try {
    $probeResult = ($probeOutput -join "`n") | ConvertFrom-Json -ErrorAction Stop
    if ($probeResult.Result -eq 'GET_MODE succeeded') { $probeExitCode = 0 }
}
catch {
    $probeResult = [ordered]@{
        Result = 'GET_MODE unavailable'
        ErrorType = 'InvalidProbeOutput'
        NativeErrorCode = $null
        WinUsbInitialized = $null
        InterfacePipePolicyReset = 'unknown'
        StandardDescriptorQueriesMayOccur = $true
        UsbModeChanged = $false
        UsbConfigurationChanged = $false
        RawResponseBytesEmitted = $false
        ModeValueDecoded = $false
        StateChanged = $false
    }
}

$reportDirectory = Join-Path $repoRoot 'artifacts/usb-debug'
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
$reportPath = Join-Path $reportDirectory (
    'winusb-get-mode-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff') + '-' +
    [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
$report = [ordered]@{
    Version = 1
    TimeUtc = [DateTime]::UtcNow.ToString('o')
    Administrator = $true
    Request = 'Only explicit Apple vendor request is GET_MODE: bmRequestType 0xC0, request 0x45, 4-byte reply'
    WinUsbInitialized = $probeResult.WinUsbInitialized
    InterfacePipePolicyReset = $probeResult.InterfacePipePolicyReset
    StandardDescriptorQueriesMayOccur = $probeResult.StandardDescriptorQueriesMayOccur
    UsbModeChanged = $false
    UsbConfigurationChanged = $false
    RawResponseBytesEmitted = $false
    ModeValueDecoded = $false
    # StateChanged retains the legacy meaning: no USB mode/configuration write.
    # InterfacePipePolicyReset separately reports WinUsb_Initialize side effects.
    StateChanged = $false
    DriverInstallationPerformed = $false
    DriverBindingChangePerformed = $false
    ProbeExitCode = $probeExitCode
    Probe = $probeResult
}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8

Write-Output ($report | ConvertTo-Json -Depth 8 -Compress)
Write-Output "Sanitized report saved: $reportPath"
if ($KeepOpen) { return }
exit $probeExitCode
