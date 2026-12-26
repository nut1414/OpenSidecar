#Requires -PSEdition Desktop
# Bounded launcher for the imported (clone) credential live Companion Pair-Verify.
# Mirrors run-inbox-ncm-peer-verify.ps1 but drives --inbox-ncm-imported-verify,
# which initializes the CompanionPairVerifyClient from an operator_import record
# and runs discovery + Pair-Verify only. It sends no session/stream-start request
# and never claims Sidecar admission. The USB NCM mode transition is NOT done
# here; this requires an already-present healthy Apple USB NCM adapter.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CredentialTarget,
    [Parameter(Mandatory=$true)][string]$CredentialFile,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$RequiredVersion,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedHostSha256,
    [string]$SessionHostPath,
    [ValidateRange(10,180)][int]$TimeoutSeconds=90
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$repo=Split-Path $PSScriptRoot -Parent
if(!$SessionHostPath){$SessionHostPath=Join-Path $repo "build/$platform/Release/session-host-verify/OpenSidecarSessionHost.exe"}
function Resolve-InputFile([string]$Path){
    $file=Get-Item -LiteralPath $Path -ErrorAction Stop
    if($file.PSIsContainer -or $file.FullName.Contains('"')){throw 'Expected an ordinary input file.'}
    $file.FullName
}
$hostFile=Resolve-InputFile $SessionHostPath
$targetFile=Resolve-InputFile $CredentialTarget
$credential=Resolve-InputFile $CredentialFile
if((Get-FileHash -LiteralPath $hostFile -Algorithm SHA256).Hash -cne $ExpectedHostSha256.ToUpperInvariant()){
    throw 'Session host differs from the expected build.'
}
$report=[ordered]@{Schema='opensidecar_inbox_ncm_imported_verify_v1';StartedUtc=[DateTime]::UtcNow.ToString('o');HostSha256=$ExpectedHostSha256.ToUpperInvariant();TimedOut=$false;ExitCode=$null;Result=$null;ErrorType=$null}
$process=New-Object Diagnostics.Process
$process.StartInfo.FileName=$hostFile
$process.StartInfo.Arguments='--inbox-ncm-imported-verify "'+$targetFile+'" "'+$credential+'" '+$RequiredVersion
$process.StartInfo.UseShellExecute=$false
$process.StartInfo.CreateNoWindow=$true
$process.StartInfo.RedirectStandardOutput=$true
$process.StartInfo.RedirectStandardError=$true
try{
    if(!$process.Start()){throw 'Diagnostic process did not start.'}
    $stdout=$process.StandardOutput.ReadToEndAsync()
    $stderr=$process.StandardError.ReadToEndAsync()
    if(!$process.WaitForExit($TimeoutSeconds*1000)){
        $report.TimedOut=$true
        $process.Kill()
        [void]$process.WaitForExit(5000)
    }else{
        $report.ExitCode=$process.ExitCode
        $parsed=$stdout.GetAwaiter().GetResult()|ConvertFrom-Json -ErrorAction Stop
        if($parsed.mode -cne 'imported_companion_pair_verify_only'){throw 'Unexpected diagnostic output.'}
        $report.Result=$parsed|Select-Object mode,stage,hresult,peer_verified,sidecar_admitted
        # Consume stderr privately; native errors can contain identifiers.
        $null=$stderr.GetAwaiter().GetResult()
    }
}catch{
    $report.ErrorType=$_.Exception.GetType().Name
}finally{
    try{if(!$process.HasExited){$process.Kill();[void]$process.WaitForExit(5000)}}catch{}
    $process.Dispose()
}
$report.FinishedUtc=[DateTime]::UtcNow.ToString('o')
$directory=Join-Path $repo 'artifacts/native-driver-start-diagnostics'
$null=New-Item -ItemType Directory -Path $directory -Force
$path=Join-Path $directory (([guid]::NewGuid().ToString('N'))+'-inbox-ncm-imported-verify.json')
$report|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $path -Encoding UTF8
[pscustomobject]@{Report=$path;TimedOut=$report.TimedOut;ExitCode=$report.ExitCode;Result=$report.Result;ErrorType=$report.ErrorType}|ConvertTo-Json -Depth 4 -Compress
