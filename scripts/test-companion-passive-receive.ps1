#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$test = Join-Path $repoRoot 'build\x64\Release\OpenSidecarLiveAvcTest.exe'
if (-not (Test-Path -LiteralPath $test -PathType Leaf)) {
    throw 'Build the test with scripts/build-live-avc.ps1 first.'
}
& $test --companion-passive-receive-self-test
if ($LASTEXITCODE -ne 0) { throw "Companion passive receive regression failed ($LASTEXITCODE)." }
