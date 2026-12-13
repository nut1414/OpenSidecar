#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(10, 600)]
    [int]$TimeoutSeconds = 180,
    [ValidateRange(10, 300)]
    [int]$LogTailLines = 90
)

$ErrorActionPreference = 'Stop'
$taskName = 'OpenSidecar-FirstFrame-Probe'
$taskDescription = 'OpenSidecar on-demand first-frame USB probe runner v1'
$repoRoot = Split-Path $PSScriptRoot -Parent
$runner = Join-Path $PSScriptRoot 'run-first-frame-probe-elevated.ps1'
$shell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $runner + '"'
$statusPath = Join-Path $repoRoot 'artifacts\usb-debug\first-frame-task-status.json'
$logPath = Join-Path $repoRoot 'artifacts\usb-debug\first-frame-current-usb.log'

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

$task = Get-FirstFrameTask
if (-not $task) {
    throw "Elevated runner '$taskName' is not registered. Run .\scripts\register-first-frame-probe-task.ps1 once in Administrator PowerShell."
}

[xml]$taskXml = Export-ScheduledTask -TaskName $taskName -ErrorAction Stop
$readChild = {
    param($Node, $Name)
    if ($null -eq $Node) { return $null }
    $child = $Node.SelectSingleNode("*[local-name()='$Name']")
    if ($null -eq $child) { return $null }
    return $child.InnerText
}
$registration = $taskXml.SelectSingleNode("//*[local-name()='RegistrationInfo']")
$principalNode = $taskXml.SelectSingleNode("//*[local-name()='Principal']")
$triggerNodes = @($taskXml.SelectNodes("//*[local-name()='Triggers']/*"))
$actionNodes = @($taskXml.SelectNodes("//*[local-name()='Actions']/*[local-name()='Exec']"))
$actionNode = if ($actionNodes.Count -eq 1) { $actionNodes[0] } else { $null }
if ((& $readChild $registration 'Description') -ne $taskDescription -or
    (& $readChild $principalNode 'RunLevel') -notin @('HighestAvailable', 'Highest') -or
    $triggerNodes.Count -ne 0 -or $actionNodes.Count -ne 1 -or
    (& $readChild $actionNode 'Command') -ne $shell -or
    (& $readChild $actionNode 'Arguments') -ne $arguments -or
    (& $readChild $actionNode 'WorkingDirectory') -ne $repoRoot) {
    throw "Scheduled task '$taskName' does not match the expected configuration. Re-run .\scripts\register-first-frame-probe-task.ps1 in Administrator PowerShell."
}

if ($task.State -eq 'Running') {
    throw "Task '$taskName' is already running."
}

$startedAt = Get-Date
Start-ScheduledTask -TaskName $taskName
$deadline = $startedAt.AddSeconds($TimeoutSeconds)
$finalStatus = $null

while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 1
    $task = Get-FirstFrameTask
    if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
        try { $candidate = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json }
        catch { $candidate = $null }
        if ($candidate -and $candidate.Finished) {
            $finishedAt = [datetime]$candidate.Finished
            if ($finishedAt -ge $startedAt.AddSeconds(-5) -and (-not $task -or $task.State -ne 'Running')) {
                $finalStatus = $candidate
                break
            }
        }
    }
    if ($task -and $task.State -ne 'Running' -and ((Get-Date) - $startedAt).TotalSeconds -ge 3) {
        Start-Sleep -Seconds 2
        if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
            try {
                $candidate = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
                if ($candidate -and $candidate.Finished -and ([datetime]$candidate.Finished) -ge $startedAt.AddSeconds(-5)) {
                    $finalStatus = $candidate
                    break
                }
            } catch {}
        }
        $info = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
        $lastRes = if ($info) { $info.LastTaskResult } else { 'unknown' }
        throw "Task '$taskName' stopped without writing a fresh finished status (LastTaskResult=$lastRes)."
    }
}

if (-not $finalStatus) {
    throw "Task '$taskName' timed out after $TimeoutSeconds seconds."
}

$finalStatus | ConvertTo-Json -Depth 3
if (Test-Path -LiteralPath $logPath -PathType Leaf) {
    Get-Content -LiteralPath $logPath -Tail $LogTailLines
}
if ($finalStatus.ExitCode -ne 0) {
    exit $finalStatus.ExitCode
}
