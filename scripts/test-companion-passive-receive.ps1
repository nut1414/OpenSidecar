#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$repoRoot = Split-Path $PSScriptRoot -Parent
$test = Join-Path $repoRoot "build\$platform\Release\OpenSidecarLiveAvcTest.exe"
if (-not (Test-Path -LiteralPath $test -PathType Leaf)) {
    throw 'Build the test with scripts/build-live-avc.ps1 first.'
}
& $test --companion-passive-receive-self-test
if ($LASTEXITCODE -ne 0) { throw "Companion passive receive regression failed ($LASTEXITCODE)." }
