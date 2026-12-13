<#
.SYNOPSIS
  Removes OpenSidecar Virtual Display. Run elevated.

.DESCRIPTION
  Removes every device with hardware ID Root\OpenSidecarVirtualDisplay, then deletes every driver-store package
  whose original INF is opensidecardriver.inf. Physical display drivers are never touched.
  -RemoveCertificate also removes the test certificate that install.ps1 trusted (thumbprint from install-state.json).
  -RemoveLogs also deletes %ProgramData%\OpenSidecar (logs, state, installed OpenSidecarCtl.exe).
#>
[CmdletBinding()]
param(
    [switch]$RemoveCertificate,
    [switch]$RemoveLogs
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"
Assert-Administrator

$failed = $false
$state = if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json } else { $null }

# Devices
$ctl = Find-Ctl
$remove = Invoke-OpenSidecarCtl -Ctl $ctl -Arguments 'remove'
$remove.Output | ForEach-Object { Write-Output "  ctl: $_" }
if ($remove.ExitCode -ne 0) { $failed = $true; Write-Output 'Device removal reported an error.' }

# Driver packages
$packages = @(Get-OpenSidecarDriverPackages)
foreach ($package in $packages) {
    $output = & pnputil.exe /delete-driver $package /uninstall /force 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Output "Deleted driver package $package"
    } else {
        $failed = $true
        Write-Output "Failed to delete driver package $package (exit $LASTEXITCODE): $output"
    }
}
if ($packages.Count -eq 0) { Write-Output 'No OpenSidecar driver packages in the driver store.' }

# Certificate
if ($RemoveCertificate) {
    if ($state -and $state.certificateThumbprint) {
        foreach ($store in 'Root', 'TrustedPublisher') {
            $path = "Cert:\LocalMachine\$store\$($state.certificateThumbprint)"
            if (Test-Path $path) { Remove-Item $path; Write-Output "Removed test certificate from LocalMachine\$store" }
        }
    } else {
        Write-Output 'No recorded certificate thumbprint; nothing removed. Check certlm.msc for "WDKTestCert".'
    }
}

# Verify
$verify = Invoke-OpenSidecarCtl -Ctl $ctl -Arguments 'status'
$remainingPackages = @(Get-OpenSidecarDriverPackages)
Write-Output "Remaining devices: $($verify.Values['deviceCount']); remaining driver packages: $($remainingPackages.Count)"
if ($verify.Values['deviceCount'] -ne '0' -or $remainingPackages.Count -ne 0) { $failed = $true }

if ($RemoveLogs) {
    # The copied ctl may be the one we just ran; it has exited, so the folder can go.
    Remove-Item -Recurse -Force $StateRoot -ErrorAction SilentlyContinue
    Write-Output "Removed $StateRoot"
} elseif ($state) {
    # Keep the certificate thumbprint so a later "uninstall.ps1 -RemoveCertificate" still works.
    $state | Add-Member -Force NoteProperty uninstalledAt (Get-Date).ToString('o')
    $state | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $StateFile
}

if ($failed) { Write-Output 'RESULT: FAIL - see messages above.'; exit 1 }
Write-Output 'RESULT: PASS - OpenSidecar device and driver package removed.'
exit 0
