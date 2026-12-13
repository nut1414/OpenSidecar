[CmdletBinding()]
param([string]$ReportPath)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$artifactDirectory = [IO.Path]::GetFullPath((Join-Path $repoRoot 'artifacts/usb-debug'))
if (!$ReportPath) { $ReportPath = Join-Path $artifactDirectory 'ipad-device-change-latest.json' }
$destination = [IO.Path]::GetFullPath($ReportPath)
if (!$destination.StartsWith(($artifactDirectory + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetExtension($destination) -ne '.json') { throw 'Report must be JSON inside artifacts/usb-debug' }

# Read-only inventory. An Apple whole device is not necessarily an iPad.
# Never print serials, instance paths, credential data or snapshot contents.
$report = [ordered]@{Version=1;TimeUtc=[DateTime]::UtcNow.ToString('o');ReadOnly=$true;
    NativeSessionVerified=$false;VideoVerified=$false;AppleWholeDeviceCount=0;
    SnapshotPresent=$false;SnapshotReadable=$false;SnapshotMatchesPresentDevice=$false;
    Candidates=@();DiagnosticBindAuthorizedByThisCheck=$false}
. (Join-Path $PSScriptRoot 'readonly-pnp-inventory.ps1')
$snapshotId = $null
$snapshotPath = Join-Path $artifactDirectory 'diagnostic-binding.json'
$report.SnapshotPresent = Test-Path -LiteralPath $snapshotPath
if ($report.SnapshotPresent) {
    try {
        $saved = Get-Content -LiteralPath $snapshotPath -Raw | ConvertFrom-Json
        if ($saved.Version -ne 1 -or $saved.InstanceId -isnot [string] -or !$saved.InstanceId) { throw 'Invalid snapshot' }
        $snapshotId = $saved.InstanceId
        $report.SnapshotReadable = $true
    } catch { $report.SnapshotErrorType = $_.Exception.GetType().Name }
}
try {
    $candidates = @(Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -match '^USB\\VID_05AC&PID_[0-9A-F]{4}\\[^&]+$'
    })
    $report.AppleWholeDeviceCount = $candidates.Count
    $report.Candidates = @($candidates | ForEach-Object {
        $candidate = $_
        $pidMatch = [regex]::Match($candidate.InstanceId, 'PID_([0-9A-F]{4})', 'IgnoreCase')
        $entry = [ordered]@{ProductId=$pidMatch.Groups[1].Value.ToUpperInvariant();
            MatchesCurrentDiagnosticProduct=($pidMatch.Groups[1].Value -ieq '12AB');
            MatchesRestoreSnapshot=($snapshotId -and $candidate.InstanceId -ieq $snapshotId);
            Service=$null;ProblemCode=$null}
        try {
            $entry.Service = (Get-PnpDeviceProperty -InstanceId $candidate.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
            $entry.ProblemCode = (Get-PnpDeviceProperty -InstanceId $candidate.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
        } catch { $entry.PropertyErrorType = $_.Exception.GetType().Name }
        [pscustomobject]$entry
    })
    $report.SnapshotMatchesPresentDevice = @($report.Candidates | Where-Object MatchesRestoreSnapshot).Count -gt 0
    $report.InventoryComplete = $true
    $report.InventorySource = 'pnp_powershell'
} catch {
    try {
        $fallback = Get-OpenSidecarPnPUtilUsbInventory -SnapshotInstanceId $snapshotId
        $report.Candidates = @($fallback.Candidates)
        $report.AppleWholeDeviceCount = $report.Candidates.Count
        $report.SnapshotMatchesPresentDevice = @($report.Candidates | Where-Object MatchesRestoreSnapshot).Count -gt 0
        $report.InventoryComplete = $true
        $report.InventorySource = 'pnputil_read_only_fallback'
    } catch {
        $report.InventoryComplete = $false
        $report.InventoryErrorType = $_.Exception.GetType().Name
    }
}
$report.NextAction = if (!$report.InventoryComplete) { 'Resolve inventory error before testing' }
elseif ($report.AppleWholeDeviceCount -ne 1) { 'Identify exactly one intended iPad; Apple USB identity alone does not identify its model' }
elseif ($report.SnapshotPresent -and !$report.SnapshotMatchesPresentDevice) { 'Preserve old snapshot; restore/review its original device before preparing a different iPad' }
elseif (!$report.Candidates[0].MatchesCurrentDiagnosticProduct) { 'Inventory new USB descriptors and review driver and probe targeting before binding' }
else { 'Run native preflight; verify model, OS, descriptors and device-specific pairing before a changed test' }
New-Item -ItemType Directory -Force -Path $artifactDirectory | Out-Null
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $destination -Encoding UTF8
[pscustomobject]$report
