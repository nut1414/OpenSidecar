<#
.SYNOPSIS
  Capture bounded UMDF/WDF/Kernel-PnP/OpenSidecar ETW around one display restart.

.DESCRIPTION
  Read-only apart from starting/stopping one temporary ETW session and restarting
  the uniquely matched OpenSidecar Virtual Display. It does not install a package, change certificates, enable
  event channels, or change boot/security policy. The JSON report omits event
  payloads and device paths; the local ETL is a raw diagnostic artifact and
  requires review before sharing. Run elevated and attended.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$outputDirectory = Join-Path $repoRoot 'artifacts\native-driver-start-diagnostics'
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$stamp = (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '-' + [guid]::NewGuid().ToString('N')
$stagePath = Join-Path $outputDirectory ($stamp + '-umdf-wdf-stage.txt')
$etlPath = Join-Path $outputDirectory ($stamp + '-umdf-wdf.etl')
$reportPath = Join-Path $outputDirectory ($stamp + '-umdf-wdf.json')
$providerFilePath = Join-Path $outputDirectory ($stamp + '-umdf-wdf-providers.txt')
$script:TraceCurrentStage = 'initializing'

function Write-MinimalTraceFailureReport {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FailedAtStage,
        [Parameter(Mandatory = $true)]
        [string]$ErrorType
    )
    $failureReport = [ordered]@{
        Version = 1
        CaptureStatus = 'failed'
        TargetDevice = 'OpenSidecar Virtual Display'
        DeviceIdentifierRecorded = $false
        CapturedAt = [DateTimeOffset]::Now.ToString('o')
        FailedAtStage = $FailedAtStage
        ErrorType = $ErrorType
        LoggerStartAttempted = [bool]$loggerStartAttempted
        TraceStarted = [bool]$started
        StartExitCode = $startExitCode
        StartErrorCategory = $script:StartErrorCategory
        StopExitCode = $stopExitCode
        RestartExitCode = $restartExitCode
    }
    try {
        $failureReport | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    } catch {
        throw 'Trace capture failed and the sanitized failure report could not be written.'
    }
    Set-TraceStage -Stage 'report_written'
    Write-Output "Sanitized failure report written: $([IO.Path]::GetFileName($reportPath))"
}

function Set-TraceStage {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('checking_elevation', 'elevation_ready', 'elevation_required',
            'validate_display_target', 'verify_display_devnode', 'start_bounded_etw',
            'etw_started_restart_display', 'display_restart_returned',
            'stop_bounded_etw', 'collect_package_provenance', 'decode_bounded_etl',
            'report_written')]
        [string]$Stage
    )
    $script:TraceCurrentStage = $Stage
    $line = [DateTimeOffset]::Now.ToString('o') + ' ' + $Stage
    [IO.File]::WriteAllText($stagePath, $line, [Text.UTF8Encoding]::new($false))
    Write-Output "TRACE_STAGE=$Stage"
}

$targetDisplayName = 'OpenSidecar Virtual Display'
Set-TraceStage -Stage 'checking_elevation'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Set-TraceStage -Stage 'elevation_required'
    $started = $false
    $loggerStartAttempted = $false
    $startExitCode = $null
    $stopExitCode = $null
    $restartExitCode = $null
    Write-MinimalTraceFailureReport -FailedAtStage 'elevation_required' -ErrorType 'AdministratorRequired'
    throw 'Run this script from an elevated PowerShell window. No changes were made.'
}
Set-TraceStage -Stage 'elevation_ready'

$providers = @(
    [pscustomobject]@{ Name = 'UMDF'; Guid = '{2E35AAEB-857F-4BEB-A418-2E6C0E54D988}'; Flags = '0xFFFFFFFFFFFFFFFF'; Level = '0x5' }
    [pscustomobject]@{ Name = 'UMDF-Performance'; Guid = '{9FA5DD5D-999E-466A-8CA9-7B3A66F8882F}'; Flags = '0xFFFFFFFFFFFFFFFF'; Level = '0x5' }
    [pscustomobject]@{ Name = 'KMDF-Performance'; Guid = '{486A5C7C-11CC-46C5-9DE7-43DFE0BB57C1}'; Flags = '0xFFFFFFFFFFFFFFFF'; Level = '0x5' }
    [pscustomobject]@{ Name = 'Kernel-PnP'; Guid = '{9C205A39-1250-487D-ABD7-E831C6290539}'; Flags = '0x0002A000'; Level = '0x4' }
    [pscustomobject]@{ Name = 'OpenSidecar.Driver'; Guid = '{8B5C0F6E-3B2D-4C47-9E1A-6D0F4A2B7C31}'; Flags = '0xFFFFFFFFFFFFFFFF'; Level = '0x5' }
)
$loggerName = "OpenSidecarWdf_$stamp`_$PID"
$started = $false
$loggerStartAttempted = $false
$startExitCode = $null
$failureStage = $null
$failureErrorType = $null
$stopExitCode = $null
$restartExitCode = $null
$startOutput = @()
$script:StartErrorCategory = 'NotAvailable'
$stopOutput = @()
$warnings = [Collections.Generic.List[string]]::new()
$events = @()
$startTime = Get-Date
$decodeStatus = 'NotAttempted'
$decodeError = $null
$decodedRecordCount = 0
$unmatchedProviderRecordCount = 0
$decodedAddDeviceStageCount = 0
$rejectedAddDeviceStageSchemaCount = 0
$openSidecarDriverEventDataRecordCount = 0
$openSidecarDriverNamedFieldRecordCount = 0
$openSidecarDriverUnnamedFieldRecordCount = 0
$decodedProviderCounts = [ordered]@{}
foreach ($provider in $providers) { $decodedProviderCounts[$provider.Name] = 0 }

function ConvertTo-StrictUInt32 {
    param([AllowNull()][string]$Value)

    if ($null -eq $Value) { return $null }
    try {
        if ($Value -cmatch '\A0[xX]([0-9A-Fa-f]{1,8})\z') {
            return [uint32]::Parse($Matches[1],
                [Globalization.NumberStyles]::HexNumber,
                [Globalization.CultureInfo]::InvariantCulture)
        }
        if ($Value -cmatch '\A(?:0|[1-9][0-9]{0,9})\z') {
            return [uint32]::Parse($Value,
                [Globalization.NumberStyles]::None,
                [Globalization.CultureInfo]::InvariantCulture)
        }
    } catch { return $null }
    return $null
}

function Get-DriverPackageProvenance {
    param([string[]]$DeviceOutput)

    $publishedInf = $null
    $publishedInfHash = $null
    $driverStoreMatches = @()
    $packageDllHash = $null
    $catalogHash = $null
    $catalogSignatureStatus = $null
    $installedImagePath = Join-Path $env:windir 'System32\drivers\UMDF\OpenSidecarDriver.dll'
    $installedImageHash = $null
    $warnings = [Collections.Generic.List[string]]::new()

    $joinedOutput = $DeviceOutput -join "`n"
    if ($joinedOutput -match '(?i)\boem\d+\.inf\b') {
        $publishedInf = $Matches[0]
        $publishedInfPath = Join-Path (Join-Path $env:windir 'INF') $publishedInf
        if (Test-Path -LiteralPath $publishedInfPath) {
            $publishedInfHash = (Get-FileHash -LiteralPath $publishedInfPath -Algorithm SHA256).Hash
        } else {
            $warnings.Add('Published INF was reported but its file was unavailable for fingerprinting.')
        }
    } else {
        $warnings.Add('Could not identify the published INF name in the device properties output.')
    }

    if ($publishedInfHash) {
        $repository = Join-Path $env:windir 'System32\DriverStore\FileRepository'
        foreach ($directory in Get-ChildItem -LiteralPath $repository -Directory -Filter 'opensidecardriver.inf_amd64_*' -ErrorAction SilentlyContinue) {
            $candidateInf = Join-Path $directory.FullName 'opensidecardriver.inf'
            if (-not (Test-Path -LiteralPath $candidateInf)) { continue }
            try {
                $candidateHash = (Get-FileHash -LiteralPath $candidateInf -Algorithm SHA256 -ErrorAction Stop).Hash
                if ($candidateHash -eq $publishedInfHash) {
                    $candidateDll = Join-Path $directory.FullName 'OpenSidecarDriver.dll'
                    $candidateCatalog = Join-Path $directory.FullName 'OpenSidecarDriver.cat'
                    $candidateDllHash = if (Test-Path -LiteralPath $candidateDll) { (Get-FileHash -LiteralPath $candidateDll -Algorithm SHA256 -ErrorAction Stop).Hash } else { $null }
                    $candidateCatalogHash = if (Test-Path -LiteralPath $candidateCatalog) { (Get-FileHash -LiteralPath $candidateCatalog -Algorithm SHA256 -ErrorAction Stop).Hash } else { $null }
                    $candidateSignature = if (Test-Path -LiteralPath $candidateCatalog) { Get-AuthenticodeSignature -LiteralPath $candidateCatalog -ErrorAction Stop } else { $null }
                    $driverStoreMatches += [ordered]@{
                        Path = $directory.FullName
                        InfSha256 = $candidateHash
                        DriverDllSha256 = $candidateDllHash
                        CatalogSha256 = $candidateCatalogHash
                        CatalogSignatureStatus = if ($candidateSignature) { [string]$candidateSignature.Status } else { $null }
                    }
                }
            } catch {
                    $warnings.Add("Could not fingerprint a Driver Store candidate (error type $($_.Exception.GetType().Name)).")
            }
        }
        if ($driverStoreMatches.Count -eq 0) {
            $warnings.Add('No OpenSidecar Driver Store package INF matched the selected published INF SHA-256.')
        }
    }

    if (Test-Path -LiteralPath $installedImagePath) {
        try { $installedImageHash = (Get-FileHash -LiteralPath $installedImagePath -Algorithm SHA256 -ErrorAction Stop).Hash }
        catch { $warnings.Add("Could not fingerprint the installed UMDF image (error type $($_.Exception.GetType().Name)).") }
    } else {
        $warnings.Add('Installed UMDF image was not found at its expected system location.')
    }

    [ordered]@{
        PublishedInfSha256 = $publishedInfHash
        DriverStoreMatchCount = $driverStoreMatches.Count
        DriverStoreMatches = @($driverStoreMatches | ForEach-Object {
            [ordered]@{
                InfSha256 = $_.InfSha256
                DriverDllSha256 = $_.DriverDllSha256
                CatalogSha256 = $_.CatalogSha256
                CatalogSignatureStatus = $_.CatalogSignatureStatus
            }
        })
        InstalledUmdfImageSha256 = $installedImageHash
        Warnings = @($warnings)
    }
}

try {
    Set-TraceStage -Stage 'validate_display_target'
    $targetDevices = @(Get-PnpDevice -PresentOnly -Class Display -ErrorAction Stop |
        Where-Object { $_.FriendlyName -ceq $targetDisplayName })
    if ($targetDevices.Count -ne 1 -or !$targetDevices[0].InstanceId) {
        throw 'Expected exactly one present OpenSidecar Virtual Display; no trace or restart was started.'
    }
    # Keep the instance path transient: use it only for the exact PnP queries
    # and restart below, and do not persist it in the sanitized report.
    $deviceId = [string]$targetDevices[0].InstanceId
    Set-TraceStage -Stage 'verify_display_devnode'
    $deviceOutput = @(& pnputil.exe /enum-devices /instanceid $deviceId /properties 2>&1 | ForEach-Object { $_.ToString() })
    if ($LASTEXITCODE -ne 0 -or ($deviceOutput -join "`n") -notmatch [regex]::Escape($deviceId)) {
        throw 'Could not verify the selected OpenSidecar display devnode; no trace or restart was started.'
    }
    # logman -p accepts one provider; use its documented provider-file form
    # for this bounded multi-provider session.
    $providerLines = @($providers | ForEach-Object {
        '{0} {1} {2}' -f $_.Guid, $_.Flags, $_.Level
    })
    [IO.File]::WriteAllLines($providerFilePath, $providerLines, [Text.Encoding]::ASCII)
    $arguments = @('create', 'trace', $loggerName, '-o', $etlPath, '-f', 'bincirc', '-max', '16',
        '-nb', '16', '64', '-bs', '64', '-ets', '-ow', '-pf', $providerFilePath)
    Set-TraceStage -Stage 'start_bounded_etw'
    $loggerStartAttempted = $true
    $startOutput = @(& logman.exe @arguments 2>&1 | ForEach-Object { $_.ToString() })
    $startExitCode = $LASTEXITCODE
    if ($startExitCode -ne 0) {
        $startText = $startOutput -join "`n"
        if ($startText -match '(?i)(0x80070057|ERROR_INVALID_PARAMETER|parameter is incorrect)') {
            $script:StartErrorCategory = 'InvalidParameter'
        } elseif ($startText -match '(?i)(0x80070005|access is denied|access denied)') {
            $script:StartErrorCategory = 'AccessDenied'
        } elseif ($startText -match '(?i)(already exists|already running|duplicate)') {
            $script:StartErrorCategory = 'SessionConflict'
        } else {
            $script:StartErrorCategory = 'OtherStartFailure'
        }
        throw "Could not start bounded ETW logger (logman exit $startExitCode)."
    }
    $started = $true
    Set-TraceStage -Stage 'etw_started_restart_display'

    $startTime = Get-Date
    # pnputil can include the transient device instance path in its console
    # output. Discard it and retain only the exit code in the sanitized report.
    & pnputil.exe /restart-device $deviceId 2>&1 | Out-Null
    $restartExitCode = $LASTEXITCODE
    Set-TraceStage -Stage 'display_restart_returned'
    if ($restartExitCode -ne 0) {
        $warnings.Add("pnputil restart returned exit $restartExitCode")
    }
    Start-Sleep -Seconds 6
} catch {
    $failureStage = $script:TraceCurrentStage
    $failureErrorType = $_.Exception.GetType().Name
} finally {
    if ($loggerStartAttempted) {
        try {
            Set-TraceStage -Stage 'stop_bounded_etw'
            $stopOutput = @(& logman.exe stop $loggerName -ets 2>&1 | ForEach-Object { $_.ToString() })
            $stopExitCode = $LASTEXITCODE
            if ($stopExitCode -ne 0) { $warnings.Add("Could not stop bounded ETW logger (logman exit $stopExitCode).") }
        } catch {
            if (-not $failureErrorType) {
                $failureStage = $script:TraceCurrentStage
                $failureErrorType = $_.Exception.GetType().Name
            }
        }
    }
    Remove-Item -LiteralPath $providerFilePath -Force -ErrorAction SilentlyContinue
}

if ($failureErrorType) {
    Write-MinimalTraceFailureReport -FailedAtStage $failureStage -ErrorType $failureErrorType
    throw 'Trace capture failed; sanitized failure details are in the report.'
}

# DriverStore enumeration and catalog signature checks can take appreciable
# time. Keep them after the bounded ETW/restart window so provenance work does
# not delay starting the diagnostic capture.
Set-TraceStage -Stage 'collect_package_provenance'
$packageProvenance = Get-DriverPackageProvenance -DeviceOutput $deviceOutput
foreach ($warning in $packageProvenance.Warnings) { $warnings.Add($warning) }

if (Test-Path -LiteralPath $etlPath) {
    Set-TraceStage -Stage 'decode_bounded_etl'
    try {
        $records = @(Get-WinEvent -Path $etlPath -Oldest -MaxEvents 2000 -ErrorAction Stop)
        $decodedRecordCount = $records.Count
        $decodeStatus = if ($records.Count -eq 0) { 'DecodedZeroRecordsInconclusive' } else { 'DecodedRecords' }
        foreach ($record in $records) {
            $xmlText = $record.ToXml()
            $system = [xml]$xmlText
            $guid = [string]$system.Event.System.Provider.Guid
            $provider = $providers | Where-Object { $_.Guid.Trim('{}') -eq $guid.Trim('{}') } | Select-Object -First 1
            if (-not $provider) { $unmatchedProviderRecordCount++; continue }
            $decodedProviderCounts[$provider.Name]++
            $eventData = @($system.Event.EventData.Data | ForEach-Object {
                [ordered]@{ Name = [string]$_.Name; Value = [string]$_.InnerText }
            })
            $driverEvent = $null
            $operation = $null
            $resultCode = $null
            $addDeviceStageValue = $null
            $addDeviceStage = $null
            $addDeviceStatusCode = $null
            if ($provider.Name -eq 'OpenSidecar.Driver') {
                if ($eventData.Count -gt 0) {
                    $openSidecarDriverEventDataRecordCount++
                    if (@($eventData | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Name) }).Count -gt 0) {
                        $openSidecarDriverNamedFieldRecordCount++
                    } else {
                        $openSidecarDriverUnnamedFieldRecordCount++
                    }
                }
                $magicFields = @($eventData | Where-Object { $_.Name -ceq 'SchemaMagic' })
                $versionFields = @($eventData | Where-Object { $_.Name -ceq 'SchemaVersion' })
                $stageFields = @($eventData | Where-Object { $_.Name -ceq 'Stage' })
                $statusFields = @($eventData | Where-Object { $_.Name -ceq 'Status' })
                $hasStageSchema = $magicFields.Count -gt 0 -or
                    ($versionFields.Count -gt 0 -and $stageFields.Count -gt 0 -and
                        $statusFields.Count -gt 0)
                if ($hasStageSchema) {
                    $magic = if ($magicFields.Count -eq 1) { ConvertTo-StrictUInt32 $magicFields[0].Value }
                    $schemaVersion = if ($versionFields.Count -eq 1) { ConvertTo-StrictUInt32 $versionFields[0].Value }
                    $stage = if ($stageFields.Count -eq 1) { ConvertTo-StrictUInt32 $stageFields[0].Value }
                    $status = if ($statusFields.Count -eq 1) { ConvertTo-StrictUInt32 $statusFields[0].Value }
                    if ($magicFields.Count -eq 1 -and $versionFields.Count -eq 1 -and
                        $stageFields.Count -eq 1 -and $statusFields.Count -eq 1 -and
                        $magic -eq 0x4f534144 -and $schemaVersion -eq 1 -and
                        $null -ne $stage -and $stage -ge 1 -and $stage -le 7 -and
                        $null -ne $status) {
                        $stageNames = @{
                            1 = 'DriverEntryEntered'
                            2 = 'WdfDriverCreateResult'
                            3 = 'DeviceAddEntered'
                            4 = 'IddCxDeviceInitConfigResult'
                            5 = 'WdfDeviceCreateResult'
                            6 = 'IddCxDeviceInitializeResult'
                            7 = 'ContextAllocationResult'
                        }
                        $addDeviceStageValue = [uint32]$stage
                        $addDeviceStage = $stageNames[[int]$stage]
                        $addDeviceStatusCode = '0x{0:X8}' -f [uint32]$status
                        $decodedAddDeviceStageCount++
                    } else {
                        $rejectedAddDeviceStageSchemaCount++
                    }
                }
                $eventField = $eventData | Where-Object { $_.Name -ceq 'Event' } | Select-Object -First 1
                $messageField = $eventData | Where-Object { $_.Name -ceq 'Message' } | Select-Object -First 1
                $knownEvents = @('DriverEntry', 'DriverUnload', 'DeviceAdd', 'DeviceCleanup',
                    'D0Entry', 'D0Exit', 'AdapterInit', 'AdapterInitFinished', 'MonitorCreate',
                    'MonitorArrival', 'MonitorDeparture')
                if ($eventField -and $knownEvents -ccontains [string]$eventField.Value) {
                    $driverEvent = [string]$eventField.Value
                }
                if ($driverEvent -and $messageField -and
                    [string]$messageField.Value -match '(?i)\b(WdfDriverCreate|IddCxDeviceInitConfig|WdfDeviceCreate|IddCxDeviceInitialize|IddCxAdapterInitAsync|IddCxMonitorCreate|IddCxMonitorArrival)\s+(?:returned|failed|succeeded)\s+(0x[0-9a-f]{8})\b') {
                    $operation = $Matches[1]
                    $resultCode = $Matches[2].ToUpperInvariant()
                }
            }
            $events += [ordered]@{
                TimeCreated = if ($record.TimeCreated) { $record.TimeCreated.ToString('o') } else { $null }
                Provider = $provider.Name
                ProviderGuid = $guid
                Id = $record.Id
                Level = $record.LevelDisplayName
                ProcessId = [string]$system.Event.System.Execution.ProcessID
                ThreadId = [string]$system.Event.System.Execution.ThreadID
                ActivityId = [string]$system.Event.System.Correlation.ActivityID
                DriverEvent = $driverEvent
                Operation = $operation
                ResultCode = $resultCode
                AddDeviceStageValue = $addDeviceStageValue
                AddDeviceStage = $addDeviceStage
                AddDeviceStatusCode = $addDeviceStatusCode
            }
        }
        if ($records.Count -eq 0) {
            $warnings.Add('Get-WinEvent decoded zero records. This is inconclusive for WPP or manifest-dependent payloads; preserve the ETL for later decoding.')
        }
    } catch {
        $decodeStatus = 'DecodeFailed'
        $decodeError = $_.Exception.GetType().Name
        $warnings.Add("ETL decode failed or provider metadata was unavailable (error type $decodeError). Empty decoded events do not prove the provider emitted none; retain the local ETL for later WPT decoding.")
    }
} else {
    $decodeStatus = 'EtlMissing'
    $warnings.Add('ETL file was not created.')
}

$etlBytes = $null
$etlSha256 = $null
if (Test-Path -LiteralPath $etlPath) {
    try {
        $etlItem = Get-Item -LiteralPath $etlPath -ErrorAction Stop
        $etlBytes = $etlItem.Length
        $etlSha256 = (Get-FileHash -LiteralPath $etlPath -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch {
        $warnings.Add("Could not fingerprint retained ETL (error type $($_.Exception.GetType().Name)).")
    }
}

$finalDeviceOutput = @(& pnputil.exe /enum-devices /instanceid $deviceId /properties 2>&1 | ForEach-Object { $_.ToString() })
$finalDeviceQuerySucceeded = ($LASTEXITCODE -eq 0 -and
    ($finalDeviceOutput -join "`n") -match [regex]::Escape($deviceId))
$finalNodes = @(Get-PnpDevice -Class Display -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -ceq $deviceId })
$finalDevicePresent = ($finalDeviceQuerySucceeded -and $finalNodes.Count -eq 1)
$finalDeviceStatus = if ($finalDevicePresent) { [string]$finalNodes[0].Status } else { 'missing_or_query_failed' }
if (!$finalDevicePresent -or $finalDeviceStatus -ne 'OK') {
    $warnings.Add('The OpenSidecar Virtual Display did not return with PnP status OK after the restart.')
}
$report = [ordered]@{
    StartedAt = $startTime.ToString('o')
    CapturedAt = (Get-Date).ToString('o')
    TargetDevice = $targetDisplayName
    DeviceIdentifierRecorded = $false
    FinalDevicePresent = $finalDevicePresent
    FinalDeviceStatus = $finalDeviceStatus
    PackageProvenance = $packageProvenance
    RestartExitCode = $restartExitCode
    Providers = $providers
    Trace = [ordered]@{
        Started = $started
        StopExitCode = $stopExitCode
        FileName = [IO.Path]::GetFileName($etlPath)
        MaxSizeMB = 16
        MaximumDecodedRecords = 2000
        StartExitCode = if ($started) { 0 } else { $null }
        EtlBytes = $etlBytes
        EtlSha256 = $etlSha256
        DecodeStatus = $decodeStatus
        DecodeError = $decodeError
        DecodedRecordCount = $decodedRecordCount
        UnmatchedProviderRecordCount = $unmatchedProviderRecordCount
        DecodedProviderCounts = $decodedProviderCounts
        DecodedAddDeviceStageCount = $decodedAddDeviceStageCount
        RejectedAddDeviceStageSchemaCount = $rejectedAddDeviceStageSchemaCount
        OpenSidecarDriverEventDataRecordCount = $openSidecarDriverEventDataRecordCount
        OpenSidecarDriverNamedFieldRecordCount = $openSidecarDriverNamedFieldRecordCount
        OpenSidecarDriverUnnamedFieldRecordCount = $openSidecarDriverUnnamedFieldRecordCount
    }
    EventCount = $events.Count
    Events = $events
    Warnings = @($warnings)
}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8
Set-TraceStage -Stage 'report_written'
Write-Output "Diagnostic report written: $([IO.Path]::GetFileName($reportPath))"
if ($started) { Write-Output "Bounded ETL written: $([IO.Path]::GetFileName($etlPath))" }
Write-Output "Events decoded: $($events.Count)"
if ($warnings.Count) { $warnings | ForEach-Object { Write-Warning $_ } }

