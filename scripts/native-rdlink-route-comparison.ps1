# Process orchestration only. The caller owns USB preparation and finally cleanup.
function Invoke-NativeRdlinkRouteComparison {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ProbePath,
          [Parameter(Mandatory)][string]$RepoRoot,
          [Parameter(Mandatory)][string]$ReportPath)
    if (!(Test-Path -LiteralPath $ProbePath -PathType Leaf)) { throw 'Isolated USB probe missing.' }
    $ncm2ReadOut = "$ReportPath.ncm2-read.out"
    $ncm2ReadErr = "$ReportPath.ncm2-read.err"
    $ncm2ReadProc = Start-Process -FilePath $ProbePath -ArgumentList @('--ncm2','3') -WorkingDirectory $RepoRoot -NoNewWindow -PassThru -RedirectStandardOutput $ncm2ReadOut -RedirectStandardError $ncm2ReadErr
    $null = $ncm2ReadProc.Handle
    if (!$ncm2ReadProc.WaitForExit(10000)) { Stop-Process -Id $ncm2ReadProc.Id -Force -ErrorAction SilentlyContinue; $ncm2ReadExit = 'timeout' } else { $ncm2ReadExit = [string]$ncm2ReadProc.ExitCode }
    "NATIVE_NCM2_READ_EXIT=$ncm2ReadExit" | Add-Content -LiteralPath $ReportPath
    Write-Output "NATIVE_NCM2_READ_EXIT=$ncm2ReadExit"
    Get-Content -LiteralPath $ncm2ReadOut,$ncm2ReadErr -ErrorAction SilentlyContinue | Add-Content -LiteralPath $ReportPath
    Get-Content -LiteralPath $ncm2ReadOut -ErrorAction SilentlyContinue | Write-Output
    foreach ($function in 2,4) {
        $stdout = "$ReportPath.route-ncm$function.out"
        $stderr = "$ReportPath.route-ncm$function.err"
        Write-Output "RDLINK_ROUTE_BEGIN: NCM$function; DNS/NDP only, no TCP or authentication."
        $process = Start-Process -FilePath $ProbePath -ArgumentList @("--rdlink-route-ncm$function",'10') -WorkingDirectory $RepoRoot -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        $null = $process.Handle
        try {
            if (!$process.WaitForExit(20000)) {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
                $null = $process.WaitForExit(5000)
                $exit = 'timeout'
            } else { $exit = [string]$process.ExitCode }
        } finally { $process.Dispose() }
        $line = "NATIVE_RDLINK_ROUTE_NCM${function}_EXIT=$exit"
        $line | Add-Content -LiteralPath $ReportPath
        Write-Output $line
        Get-Content -LiteralPath $stdout,$stderr -ErrorAction SilentlyContinue | Add-Content -LiteralPath $ReportPath
        Get-Content -LiteralPath $stdout -ErrorAction SilentlyContinue | Write-Output
        if ($exit -eq 'timeout') { throw 'Route discovery exceeded its bounded window; stop before the second function.' }
        if ($exit -notin '0','1','5') { throw 'Native route discovery failed before completing the comparison; see report.' }
    }
}
