#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$target = Join-Path $root 'artifacts\usb-debug\credential-target.json'
$self = Join-Path $root 'artifacts\usb-debug\native-self-info.json'
$directory = Join-Path $root 'artifacts\native-credentials'
$attempt = [guid]::NewGuid().ToString('N')
$pending = Join-Path $directory "$attempt.pending.dpapi"
$result = Join-Path $directory "$attempt.result.dpapi"
$log = Join-Path $root 'run-logs\current-usb-pairing-status.json'
$status = [ordered]@{ started_utc = [DateTime]::UtcNow.ToString('o'); state = 'starting' }
$status | ConvertTo-Json | Set-Content -LiteralPath $log
try {
    foreach ($path in @($target, $self, $directory)) {
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected pairing path.' }
    }
    Write-Host 'Keep the iPad unlocked. At the pairing prompt, enter only the new code displayed by the iPad. Press Enter on an empty line if no code appears.'
    & (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') -UseCurrentMode -StartNcm -Ncm4Only -NativeCompanionPairing -CredentialTargetPath $target -NativeSelfInfoPath $self -PendingCredentialPath $pending -ResultCredentialPath $result
    $status.state = 'completed'
} catch {
    $status.state = 'failed'
    throw
} finally {
    $status.enrollment_file_created = Test-Path -LiteralPath $result -PathType Leaf
    $status.finished_utc = [DateTime]::UtcNow.ToString('o')
    $status | ConvertTo-Json | Set-Content -LiteralPath $log
}
