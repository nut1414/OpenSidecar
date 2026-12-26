# One-time installation from an elevated 64-bit PowerShell console.
#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$name = 'OpenSidecar-USB-Route'
$root = Split-Path $PSScriptRoot -Parent
$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$install = Join-Path $programFiles $name
$files = @(
    (Join-Path $PSScriptRoot 'invoke-usb-route-task.ps1')
    (Join-Path (Get-OpenSidecarPackageRoot $root) 'usb-diagnostic-package\OpenSidecarUsbCtl.exe')
    (Join-Path $root "build\$platform\Release\OpenSidecarNativeProbe.exe")
)
foreach ($file in $files) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing required file: $file" }
}
if (Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq $name) { throw 'USB route task already exists.' }
# Refuse existing directories, including junctions. No workspace files execute at task runtime.
$null = New-Item -ItemType Directory -Path $install
foreach ($file in $files) { Copy-Item -LiteralPath $file -Destination $install }
$runner = Join-Path $install 'invoke-usb-route-task.ps1'
$shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $shell -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $runner + '"') -WorkingDirectory $install
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Principal $principal -Settings $settings | Out-Null
Write-Output "Registered $name. Run with Start-ScheduledTask -TaskName '$name'."
