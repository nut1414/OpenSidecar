# No hardware, scheduled task, real settings or privileged operations.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sidecar-connection.ps1')
. (Join-Path $PSScriptRoot 'surface-pairing.ps1')
$stop = Join-Path ([IO.Path]::GetTempPath()) ("sidecar-test-" + [guid]::NewGuid().ToString('N'))

function Assert-Connection([bool]$Condition, [string]$Label) {
    if (!$Condition) { throw "Connection test failed ($Label)" }
    Write-Output "PASS $Label"
}
$kit = "$stop-kit"
try {
    $profile = Join-Path $kit 'profiles/display-init-profile.json'
    $metadata = Join-Path $kit '.phase-a-private/windows-import/target.json'
    $identity = Join-Path $kit '.phase-a-private/pairing-export/identity-rapport-self-clone.dpapi'
    $measured = Join-Path $kit 'artifacts/usb-debug/credential-target.json'
    $approved = Join-Path $kit 'artifacts/native-credentials/paired-ipad.result.dpapi'
    foreach ($file in $profile, $metadata, $identity, $measured, $approved) {
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file)) | Out-Null
    }
    Assert-Connection ((Get-SidecarSessionInputs $kit '').Error -eq 'Pairing and display profile needed') 'empty kit'
    [IO.File]::WriteAllText($profile, '{}')
    [IO.File]::WriteAllText($metadata, '{}')
    $setup = Get-SidecarSessionInputs $kit ''
    Assert-Connection ($setup.DisplayProfilePresent -and !$setup.ImportedMacIdentityPresent -and
        $setup.Error -eq 'iPad pairing needed') 'partial pairing blocks startup even with a profile'
    [IO.File]::WriteAllText($measured, '{}')
    [IO.File]::WriteAllText("$approved.pending", 'pending')
    Assert-Connection ((Get-SidecarSessionInputs $kit '').Error -eq 'iPad pairing needed') 'USB trust and pending enrollment cannot start video'
    $newRecord = "$approved.new"
    [IO.File]::WriteAllText($newRecord, 'fixture')
    foreach ($code in @($null, 2, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33)) {
        $blocked = $false
        try { Confirm-SurfacePairing @{PairingExitCode=$code;ReleaseExitCode=0} $newRecord $approved }
        catch { $blocked = $true }
        Assert-Connection ($blocked -and !(Test-Path $approved)) "no activation after incomplete pairing ($code)"
    }
    foreach ($release in @($null, 1)) {
        $blocked = $false
        try { Confirm-SurfacePairing @{PairingExitCode=0;ReleaseExitCode=$release} $newRecord $approved }
        catch { $blocked = $true }
        Assert-Connection ($blocked -and (Test-Path $newRecord) -and !(Test-Path $approved)) 'incomplete USB release keeps enrollment inactive'
    }
    Confirm-SurfacePairing @{PairingExitCode=0;ReleaseExitCode=0} $newRecord $approved
    [IO.File]::WriteAllText($newRecord, 'different')
    $blocked = $false
    try { Confirm-SurfacePairing @{PairingExitCode=0;ReleaseExitCode=0} $newRecord $approved }
    catch { $blocked = $true }
    Assert-Connection ($blocked -and [IO.File]::ReadAllText($approved) -eq 'fixture') 'pairing cannot overwrite a previous enrollment'
    $setup = Get-SidecarSessionInputs $kit ''
    Assert-Connection (!$setup.Error -and $setup.UseEnrolledPairing -and !$setup.ImportedMacIdentityPresent -and
        $setup.TargetPath -eq $measured -and $setup.CredentialPath -eq $approved) 'select completed direct pairing and measured target together'
    [IO.File]::WriteAllText($identity, 'fixture')
    $setup = Get-SidecarSessionInputs $kit ''
    Assert-Connection (!$setup.UseEnrolledPairing -and $setup.ImportedMacIdentityPresent -and
        $setup.TargetPath -eq $metadata -and $setup.CredentialPath -eq $identity) 'existing complete Mac setup keeps its own target'
    Assert-Connection (!(Get-SidecarSessionInputs $kit $profile).Error) 'absolute profile override'
    Assert-Connection ((Get-SidecarSessionInputs $kit 'profiles/custom.json').Error -eq 'Display profile needed') 'missing override takes precedence'
    [IO.File]::Move($profile, (Join-Path $kit 'profiles/custom.json'))
    Assert-Connection (!(Get-SidecarSessionInputs $kit 'profiles/custom.json').Error) 'relative override resolves in kit'
    Assert-Connection ((Get-SidecarSessionInputs $kit ('x' * 260)).Error -eq 'Display profile needed') 'overlong override uses default'
} finally {
    if ([IO.Directory]::Exists($kit)) { [IO.Directory]::Delete($kit, $true) }
}

function Get-PnpDevice {
    param([switch]$PresentOnly, $ErrorAction)
    return $devices
}
function Get-PnpDeviceProperty {
    param($InstanceId, $KeyName, $ErrorAction)
    if ($KeyName -eq 'DEVPKEY_Device_LastArrivalDate') { return @{Data=$arrivalDate} }
    return @{Data=$binding}
}
$binding = 'OpenSidecarUsbDriver'
$parent = @{InstanceId='USB\VID_05AC&PID_12AB\fixture'; Status='OK'}
$devices = @(@{InstanceId='USB\VID_05AC&PID_12AB&MI_01\fixture'; Status='OK'},
             @{InstanceId='USB\VID_05AC&PID_0000\fixture'; Status='OK'})
Assert-Connection (!(Test-SidecarParentPresent)) 'ignores unrelated devices and child interfaces'
$devices += $parent
Assert-Connection (Test-SidecarParentPresent) 'one ready parent'
$arrivalDate = [datetime]::Now
$observed = $null
Assert-Connection ((Test-SidecarParentPresent ([ref]$observed)) -and $observed -eq $arrivalDate.ToUniversalTime()) 'arrival time normalized to UTC'
$arrivalDate = $null
Assert-Connection ((Test-SidecarParentPresent ([ref]$observed)) -and $null -eq $observed) 'missing arrival time does not block connection'
$binding = 'other'
Assert-Connection (!(Test-SidecarParentPresent)) 'wrong binding'
$binding = 'OpenSidecarUsbDriver'
$devices += $parent
Assert-Connection (!(Test-SidecarParentPresent)) 'ambiguous parents'

try {
    $probe = [pscustomobject]@{HasExited=$false; Polls=0; Requests=0}
    $probe | Add-Member ScriptMethod WaitForExit { param($ms) ++$this.Polls; return ($this.Polls -ge 3) }
    $devices = @($parent)
    $direct = @{Requests=0; Stopped=$false}
    try {
        Invoke-SidecarConnectionLoop -StopPath $stop -StopOnAdmissionFailure -Publish {} -Prepare {} -Connect {
            if (++$direct.Requests -gt 1) { [IO.File]::WriteAllText($stop, 'stop') }
        }
    } catch { $direct.Stopped = $_.Exception.Message -like 'The direct iPad session*' }
    Assert-Connection ($direct.Stopped -and $direct.Requests -eq 1) 'direct pairing never retries a failed display request'
    $arrivalDate = [datetime]::UtcNow
    Assert-Connection (Wait-SidecarReattachment $probe $stop $parent.InstanceId $arrivalDate.AddSeconds(-1)) 'same iPad returned before cleanup'
    Assert-Connection (!(Wait-SidecarReattachment $probe $stop 'different' $arrivalDate.AddSeconds(-1))) 'different iPad refused'
    $probe.HasExited = $true
    Assert-Connection (!(Wait-SidecarReattachment $probe $stop $parent.InstanceId $arrivalDate.AddSeconds(-1))) 'no setup after probe exit'
    $probe.HasExited = $false
    $event = [Threading.EventWaitHandle]::new($true, 'AutoReset')
    try {
        $finished = Wait-SidecarProbeExit $probe 10000 $stop $event { ++$probe.Requests }
        Assert-Connection ($finished -and $probe.Polls -eq 3 -and $probe.Requests -eq 1) 'one USB setup for a live probe request'
    } finally { $event.Dispose() }
    $state = @{Scans=0; Attempts=0; Starts=0; Phases=@(); Delays=@(); Flags=@()}
    function Test-SidecarParentPresent {
        ++$state.Scans
        if ($state.Scans -eq 1) { throw 'temporary enumeration failure' }
        return ($state.Scans -gt 305 -and $state.Scans -ne 309)
    }
    function Wait-SidecarDelay([string]$StopPath, [int]$Milliseconds) {
        if ($state.Scans -gt 330 -or $state.Delays.Count -gt 350) { throw 'loop did not stop' }
        $state.Delays += $Milliseconds
    }
    $publish = {
        param($stage, $number)
        $state.Phases += "$stage-$number"
    }
    Invoke-SidecarConnectionLoop -StopPath $stop -Publish $publish -Prepare {
        param($flag)
        ++$state.Attempts
        $state.Flags += $flag.Value
        $flag.Value = $true
        if ($state.Attempts -eq 1) { throw 'transient preparation failure' }
    } -Connect {
        ++$state.Starts
        if ($state.Starts -eq 1) { throw 'transient session failure' }
        if ($state.Starts -eq 3) { [IO.File]::WriteAllText($stop, 'stop') }
    } 3>$null
    Assert-Connection ($state.Starts -eq 3 -and $state.Attempts -eq 4) 'retry preparation before reconnecting'
    Assert-Connection (($state.Flags -join ',') -eq 'False,True,True,False') 'mode request scoped to attachment'
    Assert-Connection (($state.Phases -join ',') -eq (
        'CheckingUsb-0,WaitingForUsb-0,Preparing-1,Retrying-1,Preparing-2,Connecting-2,Retrying-2,' +
        'Preparing-3,Connecting-3,Retrying-3,WaitingForUsb-3,Preparing-4,Connecting-4')) 'long absence, loss, replug and manual stop'
    Assert-Connection (($state.Delays[-5..-1] -join ',') -eq '2000,4000,8000,1500,750') 'backoff and USB settling'
    [IO.File]::Delete($stop)
    $state.Scans = 310
    Invoke-SidecarConnectionLoop -StopPath $stop -Publish $publish -Prepare {
        [IO.File]::WriteAllText($stop, 'stop')
    } -Connect { ++$state.Starts }
    Assert-Connection ($state.Starts -eq 3) 'stop during preparation skips discovery'
    $child = [pscustomobject]@{Waits=@()}
    $child | Add-Member ScriptMethod WaitForExit { param($ms) $this.Waits += $ms; return $false }
    $finished = Wait-SidecarProbeExit $child 86400000 $stop
    Assert-Connection (!$finished -and ($child.Waits -join ',') -eq '250,5000') 'bounded graceful shutdown'
    [IO.File]::Delete($stop)
    $state.Delays = @()
    Invoke-SidecarConnectionLoop -StopPath $stop -Publish $publish -Prepare {} -Connect {
        if ($state.Delays.Count -eq 7) { [IO.File]::WriteAllText($stop, 'stop') }
    }
    Assert-Connection (($state.Delays -join ',') -eq '2000,4000,8000,16000,30000,30000,30000') 'retry cap'
    [IO.File]::Delete($stop)

    # Same parent at every poll. First replug is visible only to release,
    # second only to PnP. A relay rejection between them is not a removal.
    $state = @{Scans=0; Starts=0; Phases=@(); Delays=@(); Flags=@()}
    function Test-SidecarParentPresent([ref]$ArrivalUtc) {
        ++$state.Scans
        $ArrivalUtc.Value = [datetime]::UtcNow.AddMinutes(-1)
        if ($state.Scans -eq 4) { $ArrivalUtc.Value = [datetime]::UtcNow.AddSeconds(1) }
        return $true
    }
    Invoke-SidecarConnectionLoop -StopPath $stop -Publish $publish -Prepare {
        param($flag)
        $state.Flags += $flag.Value
        $flag.Value = $true
    } -Connect {
        ++$state.Starts
        if ($state.Starts -eq 1) {
            Assert-SidecarUsbAttached @{Exit=1; Text='Need exactly one diagnostic iPad; found 0, enumeration error 259'}
        }
        if ($state.Starts -eq 2) {
            Assert-SidecarUsbAttached @{Exit=1; Text='Need exactly one diagnostic iPad; found 0, enumeration error 5'}
            Assert-SidecarUsbAttached @{Exit=1; Text='Need exactly one diagnostic iPad; found 2, enumeration error 259'}
            throw 'display session closed'
        }
        if ($state.Starts -eq 4) { [IO.File]::WriteAllText($stop, 'stop') }
    } 3>$null
    Assert-Connection (($state.Flags -join ',') -eq 'False,False,True,False') 'rapid replug re-arms mode only for a new attachment'
    Assert-Connection (($state.Delays -join ',') -eq '750,2000,4000,750') 'removal skips backoff and still settles'
    Assert-Connection (($state.Phases -join ',') -eq (
        'Preparing-1,Connecting-1,WaitingForUsb-1,Preparing-2,Connecting-2,Retrying-2,' +
        'Preparing-3,Connecting-3,Retrying-3,WaitingForUsb-3,Preparing-4,Connecting-4')) 'two rapid reconnects without a missing poll'
    foreach ($failure in 'normal exit','cleanup error','missing device') {
        [IO.File]::Delete($stop)
        $state = @{Scans=0; Starts=0; Phases=@(); Delays=@()}
        Invoke-SidecarConnectionLoop -StopPath $stop -Prepare {} -Publish {
            param($phase, $number)
            $state.Phases += $phase
            if ($phase -eq 'ResumeUnavailable' -or $number -gt 1) { [IO.File]::WriteAllText($stop, 'stop') }
        } -Connect {
            param($sessionState)
            ++$state.Starts
            $sessionState.Established = $true
            if ($failure -eq 'cleanup error') { throw 'report in use' }
            if ($failure -eq 'missing device') { throw [ComponentModel.Win32Exception]::new(1167) }
        }
        Assert-Connection ($state.Starts -eq 1 -and ($state.Phases -join ',') -eq 'Preparing,Connecting,ResumeUnavailable') "no fresh display after $failure"
    }
    # A display that was established but could not resume in place must start a
    # fresh session automatically (no PIN) instead of waiting forever.
    [IO.File]::Delete($stop)
    function Test-SidecarParentPresent([ref]$ArrivalUtc) {
        if ($ArrivalUtc) { $ArrivalUtc.Value = $null }
        return $true
    }
    function Wait-SidecarDelay([string]$StopPath, [int]$Milliseconds) { }
    $state = @{Starts=0; Phases=@()}
    Invoke-SidecarConnectionLoop -StopPath $stop -Prepare {} -Publish {
        param($phase, $number)
        $state.Phases += $phase
    } -Connect {
        param($sessionState)
        ++$state.Starts
        $sessionState.Established = $true
        if ($state.Starts -eq 1) { $sessionState.ResumeFailed = $true }
        if ($state.Starts -eq 2) { [IO.File]::WriteAllText($stop, 'stop') }
    }
    Assert-Connection ($state.Starts -eq 2 -and
        ($state.Phases -join ',') -eq 'Preparing,Connecting,Retrying,Preparing,Connecting') 'failed resume starts a fresh display session'
    # A reconnect that fails again must stop instead of repeatedly sending a
    # new display request (which closes the iPad Sidecar app).
    [IO.File]::Delete($stop)
    $state = @{Starts=0; Phases=@()}
    Invoke-SidecarConnectionLoop -StopPath $stop -Prepare {} -Publish {
        param($phase, $number)
        $state.Phases += $phase
        if ($phase -eq 'ResumeUnavailable') { [IO.File]::WriteAllText($stop, 'stop') }
    } -Connect {
        param($sessionState)
        ++$state.Starts
        $sessionState.Established = $true
        $sessionState.ResumeFailed = $true
    }
    Assert-Connection ($state.Starts -eq 2 -and
        ($state.Phases -join ',') -eq 'Preparing,Connecting,Retrying,Preparing,Connecting,ResumeUnavailable') 'failed reconnect stops after one attempt'
} finally {
    [IO.File]::Delete($stop)
}
