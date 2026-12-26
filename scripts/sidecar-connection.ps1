# Session owner shared by the scheduled task and interactive launcher.
# Keep this file compatible with inbox Windows PowerShell 5.1.
function Get-SidecarSessionInputs {
    param([string]$RepoRoot, [string]$DisplayProfile = $env:OPENSIDECAR_DISPLAY_INIT_PROFILE)
    # Match DisplayInitProfilePath. Read only attributes here, never pairing data.
    if (!$DisplayProfile -or $DisplayProfile.Length -ge 260) {
        $DisplayProfile = 'profiles/display-init-profile.json'
    }
    $path = [IO.Path]::Combine($RepoRoot, $DisplayProfile)
    $macTarget = Join-Path $RepoRoot '.phase-a-private/windows-import/target.json'
    $macRecord = Join-Path $RepoRoot '.phase-a-private/pairing-export/identity-rapport-self-clone.dpapi'
    $usbTarget = Join-Path $RepoRoot 'artifacts/usb-debug/credential-target.json'
    $enrollment = Join-Path $RepoRoot 'artifacts/native-credentials/paired-ipad.result.dpapi'
    $imported = (Test-Path -LiteralPath $macTarget -PathType Leaf) -and (Test-Path -LiteralPath $macRecord -PathType Leaf)
    $paired = (Test-Path -LiteralPath $usbTarget -PathType Leaf) -and (Test-Path -LiteralPath $enrollment -PathType Leaf)
    $identity = $imported -or $paired
    # Windows PowerShell 5.1 cannot parse adjacent if/elseif values inside a
    # hash literal. Select the matching target and record together.
    $targetPath = $null
    $credentialPath = $null
    if ($imported) {
        $targetPath = $macTarget
        $credentialPath = $macRecord
    } elseif ($paired) {
        $targetPath = $usbTarget
        $credentialPath = $enrollment
    }
    $display = Test-Path -LiteralPath $path -PathType Leaf
    $missing = if (!$identity -and !$display) { 'Pairing and display profile needed' }
        elseif (!$identity) { 'iPad pairing needed' }
        elseif (!$display) { 'Display profile needed' }
    [pscustomobject]@{
        ImportedMacIdentityPresent = $imported
        NativePairingPresent = $paired
        UseEnrolledPairing = $paired -and !$imported
        TargetPath = $targetPath
        CredentialPath = $credentialPath
        DisplayProfilePresent = $display
        DisplayProfilePath = $path
        Error = $missing
    }
}

function Test-SidecarParentPresent([ref]$ArrivalUtc) {
    # Match the exact parent required by prepare-pairverify-usb-mode. Neither
    # another Apple device nor one of the composite interfaces qualifies.
    $parents = @(Get-PnpDevice -PresentOnly -ErrorAction Stop |
        Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$' })
    if ($parents.Count -ne 1 -or $parents[0].Status -ne 'OK') { return $false }
    $service = Get-PnpDeviceProperty -InstanceId $parents[0].InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction Stop
    if ($service.Data -ne 'OpenSidecarUsbDriver') { return $false }
    if ($ArrivalUtc) {
        # A fast replug can finish before even the cleanup query runs. Use
        # only a fresh arrival after successful preparation, never the
        # re-enumeration caused by SET_MODE itself.
        $ArrivalUtc.Value = $null
        try {
            $arrival = Get-PnpDeviceProperty -InstanceId $parents[0].InstanceId -KeyName 'DEVPKEY_Device_LastArrivalDate' -ErrorAction Stop
            if ($arrival.Data -is [datetime]) { $ArrivalUtc.Value = $arrival.Data.ToUniversalTime() }
        } catch { } # Optional on older PnP providers.
    }
    return $true
}

function Assert-SidecarUsbAttached($Release) {
    # DiagnosticCtl uses ERROR_NO_MORE_ITEMS when enumeration completed.
    # Never re-arm mode selection on an ambiguous or failed enumeration.
    if ($Release.Exit -ne 0 -and $Release.Text -match '(?m)^Need exactly one diagnostic iPad; found 0, enumeration error 259\r?$') {
        throw [ComponentModel.Win32Exception]::new(1167, 'Sidecar USB device disconnected.')
    }
}

function Wait-SidecarDelay([string]$StopPath, [int]$Milliseconds) {
    while ($Milliseconds -gt 0 -and ![IO.File]::Exists($StopPath)) {
        $delay = [Math]::Min(250, $Milliseconds)
        Start-Sleep -Milliseconds $delay
        $Milliseconds -= $delay
    }
}

function Invoke-SidecarConnectionLoop {
    param([string]$StopPath, [scriptblock]$Publish, [scriptblock]$Prepare, [scriptblock]$Connect,
        [switch]$StopOnAdmissionFailure)
    $attempt = 0
    $retrySeconds = 2
    $waiting = $false
    $modeRequested = $false
    $connectedSince = $null
    $duration = $null
    # A failed in-place reconnect must not loop: repeatedly sending a new
    # display request with the preserved UUID makes the iPad's Sidecar app
    # close. Allow exactly one automatic fresh reconnect per episode.
    $resumeAttempts = 0
    while (![IO.File]::Exists($StopPath)) {
        $arrival = $null
        try { $present = Test-SidecarParentPresent ([ref]$arrival) }
        catch {
            $waiting = $false
            & $Publish 'CheckingUsb' $attempt
            Wait-SidecarDelay $StopPath 3000
            continue
        }
        if (!$present -or ($connectedSince -and $arrival -and $arrival -gt $connectedSince)) {
            if (!$waiting) { & $Publish 'WaitingForUsb' $attempt }
            $waiting = $true
            $retrySeconds = 2
            $modeRequested = $false
            $connectedSince = $null
            if (!$present) {
                Wait-SidecarDelay $StopPath 1500
                continue
            }
        }
        if ($waiting) { Wait-SidecarDelay $StopPath 750 }
        if ([IO.File]::Exists($StopPath)) { break }
        $waiting = $false
        ++$attempt
        $session = @{ Established = $false }
        & $Publish 'Preparing' $attempt
        try {
            & $Prepare ([ref]$modeRequested)
            if ([IO.File]::Exists($StopPath)) { break }
            & $Publish 'Connecting' $attempt
            $connectedSince = [datetime]::UtcNow
            $duration = [Diagnostics.Stopwatch]::StartNew()
            & $Connect $session
        } catch {
            if (!$session.Established -and $_.Exception -is [ComponentModel.Win32Exception] -and $_.Exception.NativeErrorCode -eq 1167) {
                # The next poll may already see the reattached parent.
                $modeRequested = $false
                $connectedSince = $null
                $duration = $null
                $retrySeconds = 2
                $waiting = $true
                & $Publish 'WaitingForUsb' $attempt
                continue
            }
            # Never include device identifiers or credential paths in status.
            if (!$session.Established -and !$StopOnAdmissionFailure) { Write-Warning 'Sidecar attempt interrupted. Checking USB before retry.' }
        }
        if ([IO.File]::Exists($StopPath)) { break }
        if ($StopOnAdmissionFailure -and !$session.Established) {
            throw 'The direct iPad session did not start. No automatic retry was sent.'
        }
        if ($session.Established -and $session['ResumeFailed'] -eq $true) {
            # The in-place RDLink confirmation failed. The iPad keeps its
            # waiting overlay but no longer accepts the old TCP session, so
            # try one fresh display session with the preserved session UUID.
            # Pair-verify uses the stored credentials: no PIN is requested.
            ++$resumeAttempts
            if ($resumeAttempts -gt 1) {
                & $Publish 'ResumeUnavailable' $attempt
                while (![IO.File]::Exists($StopPath)) { Wait-SidecarDelay $StopPath 500 }
                break
            }
            & $Publish 'Retrying' $attempt
            Wait-SidecarDelay $StopPath 2000
            $retrySeconds = 2
            continue
        }
        if ($session.Established) {
            # Only the live probe owns the original display. A new process
            # would send a fresh relay open and dismiss the waiting screen.
            # Keep ownership so Auto cannot immediately launch another probe.
            & $Publish 'ResumeUnavailable' $attempt
            while (![IO.File]::Exists($StopPath)) { Wait-SidecarDelay $StopPath 500 }
            break
        }
        if ($duration -and $duration.Elapsed.TotalSeconds -ge 60) { $retrySeconds = 2 }
        $duration = $null
        & $Publish 'Retrying' $attempt
        Wait-SidecarDelay $StopPath ($retrySeconds * 1000)
        $retrySeconds = [Math]::Min(30, 2 * $retrySeconds)
    }
}

function Wait-SidecarReattachment($Process, [string]$StopPath, [string]$ExpectedInstance, [datetime]$SinceUtc) {
    # Keep watching for a slow replug: the native side preserves the RDLink
    # session for 90 s, so scanning for only 10 s made a >10 s unplug fall
    # back to a full new bring-up (and a new Sidecar request).
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $absent = $false
    while ($elapsed.ElapsedMilliseconds -lt 60000 -and !$Process.HasExited -and ![IO.File]::Exists($StopPath)) {
        $parents = @(Get-PnpDevice -PresentOnly -ErrorAction Stop |
            Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[^\\]+$' })
        if (!$parents.Count) { $absent = $true }
        elseif ($parents.Count -ne 1 -or $parents[0].InstanceId -ne $ExpectedInstance) { return $false }
        elseif ($parents[0].Status -eq 'OK') {
            # Reuse the exact parent just enumerated. The mode preparation
            # checks both the binding and original INF before any USB request.
            if ($absent) { return $true }
            $arrival = Get-PnpDeviceProperty -InstanceId $ExpectedInstance -KeyName 'DEVPKEY_Device_LastArrivalDate' -ErrorAction Stop
            if ($arrival.Data -is [datetime] -and $arrival.Data.ToUniversalTime() -gt $SinceUtc) { return $true }
        }
        Wait-SidecarDelay $StopPath 150
    }
    return $false
}

function Wait-SidecarProbeExit($Process, [int]$TimeoutMs, [string]$StopPath, $ResumeRequest = $null, [scriptblock]$OnResume = $null) {
    if (!$StopPath) { return $Process.WaitForExit($TimeoutMs) }
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    while (!$Process.WaitForExit(250)) {
        # Give native teardown a chance first, even during RDLink setup.
        if ([IO.File]::Exists($StopPath)) { return $Process.WaitForExit(5000) }
        if ($elapsed.ElapsedMilliseconds -ge $TimeoutMs) { return $false }
        if ($ResumeRequest -and $ResumeRequest.WaitOne(0)) {
            try { & $OnResume | Out-Null }
            catch { Write-Warning 'USB reattachment did not complete.' }
        }
    }
    return $true
}
