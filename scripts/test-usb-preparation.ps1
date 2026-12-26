[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
Test-UsbDiagnosticPackage -RepoRoot $repoRoot | Out-Null
$fixtureRoot = Join-Path $repoRoot ('artifacts/usb-debug/preparation-check-' + [Guid]::NewGuid().ToString('N'))
$fixturePackage = Join-Path (Get-OpenSidecarPackageRoot $fixtureRoot) 'usb-diagnostic-package'
New-Item -ItemType Directory -Force $fixturePackage | Out-Null
$originalPackage = Join-Path (Get-OpenSidecarPackageRoot $repoRoot) 'usb-diagnostic-package'
$manifest = Get-Content -LiteralPath (Join-Path $originalPackage 'manifest.json') -Raw | ConvertFrom-Json
foreach ($property in $manifest.Hashes.PSObject.Properties) {
    Copy-Item -LiteralPath (Join-Path $originalPackage $property.Name) -Destination $fixturePackage
}
Copy-Item -LiteralPath (Join-Path $originalPackage 'manifest.json') -Destination $fixturePackage
foreach ($property in $manifest.Sources.PSObject.Properties) {
    $destination = Join-Path $fixtureRoot $property.Name
    New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
    Copy-Item -LiteralPath (Join-Path $repoRoot $property.Name) -Destination $destination
}
Test-UsbDiagnosticPackage -RepoRoot $fixtureRoot | Out-Null
$checks = 1
$pin = $manifest.Hashes.'OpenSidecarUsbDriver.cer'
Assert-UsbDiagnosticBindingSigner -PackagePath $fixturePackage -ExpectedSigner $manifest.Signer -ReviewedCertificateSha256 $pin
$checks++
$wrongPin = if ($pin.StartsWith('0')) { '1' + $pin.Substring(1) } else { '0' + $pin.Substring(1) }
$rejected = $false
try {
    Assert-UsbDiagnosticBindingSigner -PackagePath $fixturePackage -ExpectedSigner $manifest.Signer -ReviewedCertificateSha256 $wrongPin
} catch { $rejected = $_.Exception.Message -match 'digest does not match' }
if (!$rejected) { throw 'An unrelated certificate digest was accepted.' }
$checks++
if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $fixturePackage 'OpenSidecarUsbDriver.sys')).Status -ne 'Valid') {
    $rejected = $false
    try { Assert-UsbDiagnosticBindingSigner -PackagePath $fixturePackage -ExpectedSigner $manifest.Signer }
    catch { $rejected = $_.Exception.Message -match 'not trusted' }
    if (!$rejected) { throw 'An untrusted signer was accepted without review.' }
    $checks++
}
function Expect-PackageRejection([string]$Text) {
    $caught = $null
    try { Test-UsbDiagnosticPackage -RepoRoot $fixtureRoot | Out-Null } catch { $caught = $_ }
    if (!$caught -or $caught.Exception.Message -notlike "*$Text*") { throw "Expected package rejection: $Text" }
}
$binary = Join-Path $fixturePackage 'OpenSidecarUsbCtl.exe'
$bytes = [IO.File]::ReadAllBytes($binary)
$bytes[0] = $bytes[0] -bxor 1
[IO.File]::WriteAllBytes($binary, $bytes)
Expect-PackageRejection 'hash mismatch'; $checks++
Copy-Item -LiteralPath (Join-Path $originalPackage 'OpenSidecarUsbCtl.exe') -Destination $binary -Force
$sourcePath = Join-Path $fixtureRoot 'src/OpenSidecarUsb/DiagnosticDriver.cpp'
Add-Content -LiteralPath $sourcePath -Value '// fixture source change'
Expect-PackageRejection 'source changed'; $checks++
Copy-Item -LiteralPath (Join-Path $repoRoot 'src/OpenSidecarUsb/DiagnosticDriver.cpp') -Destination $sourcePath -Force
$manifest.Version = 1
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $fixturePackage 'manifest.json')
Expect-PackageRejection 'manifest v2'; $checks++
$manifest.Version = 2
$manifest.Hashes.PSObject.Properties.Remove('OpenSidecarUsbDriver.sys')
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $fixturePackage 'manifest.json')
Expect-PackageRejection 'inventory'; $checks++

# Use the production target guard on a synthetic composite iPad. Its two
# interfaces must not count as extra devices or stand in for a missing parent.
$surfaceScript = Join-Path $PSScriptRoot 'test-surface-usb.ps1'
$parseErrors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($surfaceScript, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors }
$guard = $tree.Find({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-MeasuredSurfaceParent'
}, $true)
if (!$guard) { throw 'Missing Surface target guard.' }
& {
    . ([scriptblock]::Create($guard.Extent.Text))
    $debugDir = $fixtureRoot
    $record = Join-Path $debugDir 'credential-target.json'
    '{"version":1,"instance_hash":"d910101fe615086fcf9adfaa71b7bdd39c2c63e8e849d08c40266a306f12fcf6"}' |
        Set-Content -LiteralPath $record -Encoding ASCII
    $parent = [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB\0000000000000000';Status='OK'}
    $other = [pscustomobject]@{InstanceId='USB\VID_05AC&PID_12AB\1111111111111111';Status='OK'}
    $children = @('00','01' | ForEach-Object {
        [pscustomobject]@{InstanceId="USB\VID_05AC&PID_12AB&MI_$_\FIXTURE";Status='OK'}
    })
    function Get-PnpDevice([switch]$PresentOnly) { $devices }
    function Get-PnpDeviceProperty($InstanceId, $KeyName) {
        if ($InstanceId -ne $parent.InstanceId) { throw 'Wrong parent query' }
        if ($KeyName -eq 'DEVPKEY_Device_ProblemCode') { return [pscustomobject]@{Data=$problemCode} }
        if ($KeyName -ne 'DEVPKEY_Device_Service') { throw 'Unexpected parent property' }
        [pscustomobject]@{Data=$expectedService}
    }
    $devices = $children + $parent
    $problemCode = 0
    foreach ($expectedService in 'usbccgp','OpenSidecarUsbDriver') {
        $id = $null
        if ((Get-MeasuredSurfaceParent -Instance ([ref]$id)) -ne $expectedService -or $id -ne $parent.InstanceId) {
            throw 'Healthy iPad rejected or wrong parent selected.'
        }
    }
    $problemCode = 10
    $reason = ''
    try { Get-MeasuredSurfaceParent | Out-Null } catch { $reason = $_.Exception.Message }
    if ($reason -notmatch 'reported a problem') { throw 'Unhealthy driver accepted.' }
    $problemCode = 0
    foreach ($devices in $children,($children + $parent + $other),($children + $other)) {
        $reason = ''
        try { Get-MeasuredSurfaceParent | Out-Null } catch { $reason = $_.Exception.Message }
        if ($reason -notmatch 'exactly one healthy|does not match') { throw 'Ambiguous, missing or changed iPad accepted.' }
    }
}
$checks += 6

# The service can already name the new driver while Windows continues to
# run the old stack. Reproduce that state without loading or opening a device.
$interfaces = $tree.Find({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SurfaceUsbInterfaces'
}, $true)
if (!$interfaces) { throw 'Missing Surface interface check.' }
& {
    . ([scriptblock]::Create($interfaces.Extent.Text))
    function Get-PnpDeviceProperty($InstanceId, $KeyName) {
        if ($InstanceId -ne 'fixture' -or $KeyName -ne 'DEVPKEY_Device_DevNodeStatus') { throw 'Wrong device state query' }
        [pscustomobject]@{Data=$devnode}
    }
    function Get-SurfaceUsbInterfaceCount([string]$id) {
        if (!$id) { return $totalCount }
        if ($id -ne 'fixture') { throw 'Wrong interface target' }
        return $targetCount
    }
    foreach ($case in @(
        @(0x0180610a, 0, 0, $true, $false),  # configured, old stack still active
        @(0x0180610a, 1, 1, $true, $false),  # pending restart despite an interface
        @(0x0180600a, 1, 1, $false, $true),
        @(0x0180600a, 1, 0, $false, $false), # interface belongs to another device
        @(0x0180600a, 2, 1, $false, $false),
        @(0x01806002, 1, 1, $false, $false)  # not started
    )) {
        $devnode, $totalCount, $targetCount, $needsRestart, $isReady = $case
        $state = Get-SurfaceUsbInterfaces 'fixture'
        if ($state.RestartRequired -ne $needsRestart -or $state.Ready -ne $isReady -or
            $state.Total -ne $totalCount -or $state.Matched -ne $targetCount) {
            throw 'Incorrect USB interface readiness for a simulated driver transition.'
        }
    }
}
$checks += 6

# Replay the Surface's dropped SET_MODE reply, a missing parent during
# reattachment, and a late interface. The fake tool serves literal responses.
$modeSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1'))
$start = $modeSource.IndexOf('function Invoke-ModeControl')
if ($start -lt 0) { throw 'USB mode orchestration not found.' }
$modeTail = [scriptblock]::Create($modeSource.Substring($start))
& {
    $originalInstance = 'USB\VID_05AC&PID_12AB\0000000000000000'
    $originalInf = 'oem9.inf'
    function Start-Sleep($Milliseconds) {}
    function Get-PnpDevice([switch]$PresentOnly) {
        $state.Polls++
        if ($state.Polls -eq 1 -or $case -eq 'never_returns') { return }
        $id = if ($case -eq 'swapped') { 'USB\VID_05AC&PID_12AB\1111111111111111' } else { $originalInstance }
        [pscustomobject]@{InstanceId=$id; Status='OK'}
    }
    function Get-PnpDeviceProperty($InstanceId, $KeyName) {
        if ($InstanceId -ne $originalInstance) { throw 'Queried another iPad.' }
        $value = if ($KeyName -eq 'DEVPKEY_Device_Service') { 'OpenSidecarUsbDriver' }
            elseif ($case -eq 'new_driver') { 'oem10.inf' } else { $originalInf }
        [pscustomobject]@{Data=$value}
    }
    $ctl = {
        param($command)
        $script:LASTEXITCODE = 0
        if ($command -eq 'mode3') {
            $state.Requests++
            $script:LASTEXITCODE = 1
            'IOCTL error 1167'
            return
        }
        if ($command -ne 'status') { throw 'Unexpected control operation.' }
        $state.Queries++
        if ($state.Queries -eq 2) {
            $script:LASTEXITCODE = 1
            'Need exactly one diagnostic iPad; found 0, enumeration error 259'
            return
        }
        'phase=1 configurations=4 selected=0 status=0x00000000'
        if ($case -eq 'already_ready' -or $state.Queries -gt 2) { 'GET_MODE=05030300' }
        else { 'GET_MODE=03030300' }
    }
    foreach ($case in 'cancelled','never_returns','swapped','new_driver','resume_only','already_ready') {
        $state = @{Requests=0; Polls=0; Queries=0}
        $CurrentModeOnly = $case -in 'resume_only','already_ready'
        $requested = $false
        $ModeRequested = [ref]$requested
        $caught = $null
        try { & $modeTail | Out-Null } catch { $caught = $_ }
        $success = $case -in 'cancelled','already_ready'
        if ($success -eq [bool]$caught -or $state.Requests -ne [int](!$CurrentModeOnly) -or
            $requested -eq $CurrentModeOnly -or $state.Queries -ne $(if ($case -eq 'cancelled') { 3 } else { 1 })) {
            throw "Wrong mode handling for $case. $caught"
        }
    }
}
$checks += 6

# Execute the production runner's control/try/finally tail unchanged, supplying
# a fake CLI function. Omit its environment/device setup, so no PnP/USB call,
# executable launch, elevation or boot-policy mutation occurs in these checks.
$runnerSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1'))
$start = $runnerSource.IndexOf('$controlPassed = $false')
if ($start -lt 0) { throw 'Runner tail not found; review the orchestration fixture' }
$runnerTail = [scriptblock]::Create($runnerSource.Substring($start))
foreach ($scenario in 'success','ipad18_success','duplicate_endpoint','wrong_direction','changed_usbmux','release_failure','selection_and_release_failure',
        'mode3_success','mode3_reenum_cancelled','mode3_delayed_return','mode3_not_ready','mode3_timeout','initial_status_failure','stop_requested') {
    $report = Join-Path $fixtureRoot ($scenario + '.log')
    Set-Content -LiteralPath $report -Value ''
    $sessionStop = if ($scenario -eq 'stop_requested') { $report }
    $StartNcm = $true
    $SwitchMode = $scenario -like 'mode3_*'
    $EnumerationSeconds = 5
    $state = @{StatusCalls=0}
    $operations = [Collections.Generic.List[string]]::new()
    function Invoke-Diagnostic([string]$Command) {
        $operations.Add($Command)
        $exitCode = 0
        if (($Command -eq 'release' -and $scenario -in 'release_failure','selection_and_release_failure') -or
            ($Command -eq 'select5' -and $scenario -eq 'selection_and_release_failure')) { $exitCode = 1 }
        $text = switch ($Command) {
            'status' {
                $state.StatusCalls++
                if ($scenario -eq 'initial_status_failure' -and $state.StatusCalls -eq 1) { $exitCode = 1; 'phase=1 status=fixture' }
                elseif ($scenario -eq 'mode3_not_ready' -and $state.StatusCalls -eq 1) { 'phase=2 status=fixture' }
                elseif ($scenario -eq 'mode3_delayed_return' -and $state.StatusCalls -eq 2) { 'phase=2 status=fixture' }
                elseif ($scenario -eq 'mode3_timeout' -and $state.StatusCalls -gt 1) { 'phase=2 status=fixture' }
                else { 'phase=1 status=fixture' }
            }
            'mode3' {
                if ($scenario -eq 'mode3_reenum_cancelled') { $exitCode = 1 }
                'mode3_sent=1'
            }
            'select5' { 'selected=5 bulk_endpoints=830200000000' }
            'ncm2' { 'GET_NTB_PARAMETERS=1c00' + ('00' * 26) }
            'ncm4' { 'GET_NTB_PARAMETERS=1c00' + ('00' * 26) }
            'start2' { 'NCM2 alt=1 ntb=32 input=16384 output=32768 frame=1514' }
            'start4' { 'NCM4 alt=1 ntb=32 input=16384 output=32768 frame=1514 bulk_endpoints=830285038604' }
            default { 'fixture' }
        }
        if ($scenario -eq 'ipad18_success') {
            $text = $text.Replace('830200000000','850400000000').Replace('830285038604','850487058806')
        }
        if ($Command -eq 'start4') {
            if ($scenario -eq 'duplicate_endpoint') { $text = $text.Replace('830285038604','830285028604') }
            if ($scenario -eq 'wrong_direction') { $text = $text.Replace('830285038604','830205038604') }
            if ($scenario -eq 'changed_usbmux') { $text = $text.Replace('830285038604','870285038604') }
        }
        [pscustomobject]@{Exit=$exitCode;Text=$text}
    }
    $caught = $null
    try { & $runnerTail 3>$null | Out-Null } catch { $caught = $_ }
    if ($operations[$operations.Count - 1] -ne 'release') { throw 'Cleanup was not attempted' }
    if (@($operations | Where-Object { $_ -eq 'release' }).Count -ne 1) { throw 'Cleanup must be attempted exactly once' }
    $log = Get-Content -LiteralPath $report -Raw
    if ($scenario -in 'success','ipad18_success','mode3_success','mode3_reenum_cancelled','mode3_delayed_return') {
        if ($caught -or $log -notmatch 'PASS: USB control checks and deconfiguration') { throw "Cleanup failed in $scenario. $caught" }
        if ($scenario -in 'mode3_success','mode3_reenum_cancelled','mode3_delayed_return') {
            if (@($operations | Where-Object { $_ -eq 'mode3' }).Count -ne 1 -or
                $operations.IndexOf('status') -gt $operations.IndexOf('mode3') -or
                $operations.IndexOf('mode3') -ge $operations.IndexOf('select5') -or
                $operations[$operations.IndexOf('mode3') + 1] -ne 'status') {
                throw 'Mode3 must be sent once, followed by fresh status before config-5 selection'
            }
            if ($scenario -eq 'mode3_delayed_return' -and
                @($operations | Where-Object { $_ -eq 'status' }).Count -lt 3) {
                throw 'Runner must continue polling while the re-enumerated device is not Ready'
            }
        }
    } else {
        if (!$caught -or $log -match 'PASS:') { throw 'Failed cleanup produced a success claim' }
        if ($scenario -eq 'stop_requested' -and
            ($caught.Exception.Message -ne 'Session stop requested.' -or $operations.Count -ne 1)) {
            throw 'Stopped session must only attempt deconfiguration'
        }
        if ($scenario -eq 'release_failure' -and $caught.Exception.Message -notlike '*deconfiguration failed*') { throw 'Cleanup failure was lost' }
        if ($scenario -eq 'selection_and_release_failure' -and $caught.Exception.Message -notlike '*Configuration-5 selection*') { throw 'Original control failure was masked' }
        if ($scenario -eq 'mode3_not_ready' -and
            ($operations -contains 'mode3' -or $operations -contains 'select5')) {
            throw 'Mode3 must reject a non-Ready initial phase before USB requests'
        }
        if ($scenario -eq 'initial_status_failure' -and
            ($operations -contains 'mode3' -or $operations -contains 'select5')) {
            throw 'Initial status-query failure must stop before USB requests'
        }
        if ($scenario -eq 'mode3_timeout' -and
            (@($operations | Where-Object { $_ -eq 'mode3' }).Count -ne 1 -or $operations -contains 'select5')) {
            throw 'Mode3 timeout must not retry or select configuration 5'
        }
    }
    $checks++
}
Write-Output "PASS $checks preparation checks (private copied package and simulated runner only). No USB/PnP operation ran."
