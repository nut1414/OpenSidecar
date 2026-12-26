# Capture and restore the exact test-certificate presence around one driver run.
#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Capture')]
param(
    [Parameter(Mandatory,ParameterSetName='Capture')][switch]$Capture,
    [Parameter(Mandatory,ParameterSetName='Cleanup')][switch]$Cleanup,
    [Parameter(Mandatory)][string]$StatePath
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$repo = Split-Path $PSScriptRoot -Parent
$artifactRoot = [IO.Path]::GetFullPath((Join-Path $repo 'artifacts/usb-debug')).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
$state = [IO.Path]::GetFullPath($StatePath)
if (!$state.StartsWith($artifactRoot,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($state) -ne '.json') {
    throw 'Certificate state must be a JSON file inside artifacts/usb-debug'
}
$certPath = Join-Path (Get-OpenSidecarPackageRoot $repo) 'usb-diagnostic-package/OpenSidecarUsbDriver.cer'
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
$stores = @('Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher')

if ($Capture) {
    if (Test-Path -LiteralPath $state) { throw 'Certificate state already exists' }
    $rows = foreach ($store in $stores) {
        [ordered]@{Store=$store;WasPresent=(Test-Path -LiteralPath (Join-Path $store $certificate.Thumbprint))}
    }
    [ordered]@{Version=1;Thumbprint=$certificate.Thumbprint;Stores=@($rows);CapturedUtc=[DateTimeOffset]::UtcNow.ToString('o')} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $state -Encoding UTF8
    Write-Output 'Captured exact test-certificate presence.'
    return
}

if (!(Test-Path -LiteralPath $state -PathType Leaf)) { throw 'Certificate state is missing' }
$saved = Get-Content -LiteralPath $state -Raw | ConvertFrom-Json
if ($saved.Version -ne 1 -or $saved.Thumbprint -ne $certificate.Thumbprint -or @($saved.Stores).Count -ne 2) {
    throw 'Certificate state does not match the diagnostic package'
}
foreach ($row in @($saved.Stores)) {
    if ($row.Store -notin $stores) { throw 'Unexpected certificate store in state' }
    $entry = Join-Path $row.Store $certificate.Thumbprint
    if (!$row.WasPresent -and (Test-Path -LiteralPath $entry)) { Remove-Item -LiteralPath $entry -Force }
    if (!$row.WasPresent -and (Test-Path -LiteralPath $entry)) { throw "Test certificate remains in $($row.Store)" }
}
Write-Output 'Removed only test-certificate copies added by this run; prior copies preserved.'
