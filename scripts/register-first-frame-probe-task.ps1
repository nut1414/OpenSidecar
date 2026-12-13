#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Remove)

$ErrorActionPreference = 'Stop'
$taskName = 'OpenSidecar-FirstFrame-Probe'
$taskDescription = 'OpenSidecar on-demand first-frame USB probe runner v1'
$repoRoot = Split-Path $PSScriptRoot -Parent
$runner = Join-Path $PSScriptRoot 'run-first-frame-probe-elevated.ps1'
$shell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $runner + '"'

function Get-FirstFrameTask {
    try {
        $matches = @(Get-ScheduledTask -TaskName $taskName -ErrorAction Stop)
        if ($matches.Count -gt 1) { throw "Multiple scheduled tasks named '$taskName' were returned." }
        if ($matches.Count -eq 0) { return $null }
        return $matches[0]
    } catch {
        if ($_.FullyQualifiedErrorId -match 'CmdletizationQuery_NotFound|ScheduledTaskNotFoundException') {
            return $null
        }
        throw "Could not query scheduled task '$taskName': $($_.Exception.Message)"
    }
}

if ($Remove) {
    $existing = Get-FirstFrameTask
    if (-not $existing) { Write-Output "No scheduled task '$taskName' is registered."; return }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Output "Removed on-demand task '$taskName'."
    return
}

if (-not (Test-Path -LiteralPath $runner -PathType Leaf)) {
    throw "Runner script not found: $runner"
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this registration script once from an Administrator PowerShell shell.'
}

$action = New-ScheduledTaskAction -Execute $shell -Argument $arguments -WorkingDirectory $repoRoot
$taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$definition = New-ScheduledTask -Action $action -Principal $taskPrincipal -Settings $settings `
    -Description $taskDescription
Register-ScheduledTask -TaskName $taskName -InputObject $definition -Force | Out-Null

Write-Output "Registered '$taskName' for $($identity.Name) (Highest, Interactive, no triggers)."
Write-Output 'Future runs can be started from non-elevated PowerShell via: .\scripts\start-first-frame-probe-task.ps1'
Write-Output "To remove it later: & '$PSCommandPath' -Remove"
