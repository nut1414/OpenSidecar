#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$root = Split-Path $PSScriptRoot -Parent
$probe = Join-Path (Get-OpenSidecarPackageRoot $root) 'usb-trigger\Release\OpenSidecarNativeProbe.exe'
if (!(Test-Path -LiteralPath $probe -PathType Leaf)) { throw 'Build the isolated USB probe first.' }
Write-Output ('PROBE_SHA256=' + (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash)
Write-Output 'USB_RDLINK_ROUTE_COMPARE: iPad on Windows USB, unlocked. Compare NCM2/data3 then NCM4/data5 with DNS/NDP only. No Pair-Verify, session request or video.'
& (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1')
& (Join-Path $PSScriptRoot 'run-usb-diagnostic.ps1') -UseCurrentMode -StartNcm -NativeRdlinkRouteCompare
