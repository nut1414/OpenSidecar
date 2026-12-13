<#
.SYNOPSIS
  Builds the OpenSidecar AVC/HEVC encoder test harness (YELLOW), separate from the driver solution.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$proj = Join-Path $root 'src\OpenSidecarEncoder\OpenSidecarEncoderTest.vcxproj'
$msbuild = 'C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\amd64\MSBuild.exe'
if (-not (Test-Path $msbuild)) { throw "MSBuild not found at $msbuild" }
& $msbuild $proj /t:Rebuild /p:Configuration=$Configuration /p:Platform=x64 /nologo /verbosity:minimal
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }
$exe = Join-Path $root "build\x64\$Configuration\OpenSidecarEncoderTest.exe"
Write-Output "Built: $exe"
