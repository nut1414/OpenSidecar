#Requires -PSEdition Desktop
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CredentialTarget,
    [Parameter(Mandatory=$true)][string]$SelfInfo,
    [Parameter(Mandatory=$true)][string]$PendingCredential,
    [Parameter(Mandatory=$true)][string]$ResultCredential,
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$RequiredVersion='auto',
    [Parameter(Mandatory=$true)][ValidateSet(0,3,10)][int]$PasswordType,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedHostSha256,
    [ValidateRange(30,240)][int]$TimeoutSeconds=120
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$repo=Split-Path $PSScriptRoot -Parent
$dir=Join-Path $repo 'artifacts/native-driver-start-diagnostics'
$null=New-Item -ItemType Directory -Path $dir -Force
$base=Join-Path $dir (([guid]::NewGuid().ToString('N'))+'-inbox-ncm-enrollment')
$reportPath=$base+'-launcher.json'
$startedUtc=[DateTime]::UtcNow.ToString('o')
$stage='host_hash'
try {
$exe=Join-Path $repo "build/$platform/Release/session-host-verify/OpenSidecarSessionHost.exe"
if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -cne $ExpectedHostSha256.ToUpperInvariant()){
    throw 'Session host differs from the expected build.'
}
$stage='console_validation'
if(!('OpenSidecarEnrollmentConsoleMode' -as [type])){
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class OpenSidecarEnrollmentConsoleMode {
    [DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int id);
    [DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr handle, out uint mode);
    [DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr handle, uint mode);
}
'@
}
$inputHandle=[OpenSidecarEnrollmentConsoleMode]::GetStdHandle(-10)
$outputHandle=[OpenSidecarEnrollmentConsoleMode]::GetStdHandle(-11)
[uint32]$originalMode=0
[uint32]$outputMode=0
if(![OpenSidecarEnrollmentConsoleMode]::GetConsoleMode($inputHandle,[ref]$originalMode) -or
   ![OpenSidecarEnrollmentConsoleMode]::GetConsoleMode($outputHandle,[ref]$outputMode)){
    throw 'Run enrollment in an interactive Windows PowerShell console.'
}
$stage='input_paths'
$target=(Get-Item -LiteralPath $CredentialTarget).FullName
$self=(Get-Item -LiteralPath $SelfInfo).FullName
$pending=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PendingCredential)
$result=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ResultCredential)
$childReport=$base+'.json'
$paths=@($target,$self,$pending,$result)
foreach($path in ($paths+@($childReport))){
    if($path.Contains('"') -or $path.EndsWith('\')){throw 'Expected file paths, not directories.'}
}
$quoted=@($paths|ForEach-Object{'"'+$_+'"'})
$argsText='--inbox-ncm-enroll '+($quoted -join ' ')+' '+$RequiredVersion+' '+$PasswordType+' "'+$childReport+'"'
} catch {
    [ordered]@{Schema='opensidecar_inbox_ncm_enrollment_launcher_v1';StartedUtc=$startedUtc;FinishedUtc=[DateTime]::UtcNow.ToString('o');Stage=$stage;TimedOut=$false;ExitCode=$null;ChildReport=$null;ErrorType=$_.Exception.GetType().Name} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    throw "Enrollment launcher stopped at $stage. Report: $reportPath"
}
$process=New-Object Diagnostics.Process
$process.StartInfo.FileName=$exe
$process.StartInfo.Arguments=$argsText
$process.StartInfo.UseShellExecute=$false
$process.StartInfo.CreateNoWindow=$false
$report=[ordered]@{Schema='opensidecar_inbox_ncm_enrollment_launcher_v1';StartedUtc=[DateTime]::UtcNow.ToString('o');TimedOut=$false;ExitCode=$null;ChildReport=$null;ErrorType=$null;ConsoleModeRestored=$false}
try{
    if(!$process.Start()){throw 'Enrollment process did not start.'}
    if(!$process.WaitForExit($TimeoutSeconds*1000)){$report.TimedOut=$true;$process.Kill();[void]$process.WaitForExit(5000)}
    if($process.HasExited){$report.ExitCode=$process.ExitCode}
    if(Test-Path -LiteralPath $childReport -PathType Leaf){$report.ChildReport=$childReport}
}catch{$report.ErrorType=$_.Exception.GetType().Name}
finally{
    try{if(!$process.HasExited){$process.Kill();[void]$process.WaitForExit(5000)}}catch{}
    $process.Dispose()
    $report.ConsoleModeRestored=[OpenSidecarEnrollmentConsoleMode]::SetConsoleMode($inputHandle,$originalMode)
}
$report.FinishedUtc=[DateTime]::UtcNow.ToString('o')
$report.LastChildStage=$null
$progressPath=$childReport+'.stage.txt'
if(Test-Path -LiteralPath $progressPath -PathType Leaf){
    $marker=Get-Content -LiteralPath $progressPath -Tail 1 -ErrorAction SilentlyContinue
    if($marker -cin @('attachment','companion_connect','pair_setup_started','operator_password_prompt','operator_password_supplied')){
        $report.LastChildStage=$marker.PSObject.BaseObject
    }
}
$report|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $reportPath -Encoding UTF8
[pscustomobject]@{Report=$reportPath;TimedOut=$report.TimedOut;ExitCode=$report.ExitCode;ChildReport=$report.ChildReport;LastChildStage=$report.LastChildStage;ErrorType=$report.ErrorType}|ConvertTo-Json -Compress
