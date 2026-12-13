[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'native-rdlink-route-comparison.ps1')
$root = Split-Path $PSScriptRoot -Parent
$fixture = Join-Path $root ('.task-tmp\rdlink-route-comparison-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $fixture -Force
$probe = Join-Path $fixture 'fixture.exe'
Set-Content -LiteralPath $probe -Value 'not executable; mocked Start-Process only'
function Start-Process {
    param($FilePath,$ArgumentList,$WorkingDirectory,[switch]$NoNewWindow,[switch]$PassThru,$RedirectStandardOutput,$RedirectStandardError)
    if ($FilePath -ne $probe -or $ArgumentList.Count -ne 2 -or $ArgumentList[1] -ne '10') { throw 'Invalid launch' }
    $script:launches.Add($ArgumentList[0])
    Set-Content -LiteralPath $RedirectStandardOutput -Value '{"fixture":true,"pairverify_attempted":false}'
    Set-Content -LiteralPath $RedirectStandardError -Value ''
    $process = [pscustomobject]@{Handle=0;Id=-1;ExitCode=$(if($script:scenario -eq 'bad_exit'){2}else{0});WaitCalls=0;ShouldTimeout=($script:scenario -eq 'timeout');Disposed=$false}
    $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds); $this.WaitCalls++; return !$this.ShouldTimeout -or $this.WaitCalls -gt 1 }
    $process | Add-Member ScriptMethod Dispose { $this.Disposed=$true }
    $script:processes.Add($process)
    return $process
}
function Stop-Process { param($Id,[switch]$Force,$ErrorAction); if($Id -ne -1) {throw 'Unexpected process'}; $script:stops++ }
foreach ($script:scenario in 'success','timeout','bad_exit') {
    $script:launches=[Collections.Generic.List[string]]::new()
    $script:processes=[Collections.Generic.List[object]]::new()
    $script:stops=0
    $report=Join-Path $fixture ($script:scenario+'.log')
    $caught=$null
    try { Invoke-NativeRdlinkRouteComparison -ProbePath $probe -RepoRoot $root -ReportPath $report | Out-Null } catch {$caught=$_}
    if (@($script:processes | Where-Object {!$_.Disposed}).Count) {throw 'Process handle not disposed'}
    if ($script:scenario -eq 'success') {
        if($caught -or ($script:launches -join ',') -ne '--rdlink-route-ncm2,--rdlink-route-ncm4' -or $script:stops) {throw 'Sequential comparison failed'}
    } elseif (!$caught -or $script:launches.Count -ne 1 -or ($script:scenario -eq 'timeout' -and $script:stops -ne 1)) {
        throw 'Failure/timeout did not stop comparison'
    }
}
Write-Output 'PASS 3 route orchestration checks; mocked process launches only, no USB/PnP/SSH operation.'
