<#
.SYNOPSIS
  Builds the OpenSidecar AVC/HEVC encoder test harness (YELLOW), separate from the driver solution.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$proj = Join-Path $root 'src\OpenSidecarEncoder\OpenSidecarEncoderTest.vcxproj'
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
& $toolchain.MSBuildPath $proj /t:Rebuild "/p:Configuration=$Configuration" "/p:Platform=$Platform" `
    "/p:PlatformToolset=$($toolchain.PlatformToolset)" `
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)" /nologo /verbosity:minimal
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }
$exe = Join-Path $root "build\$Platform\$Configuration\OpenSidecarEncoderTest.exe"
Write-Output "Built: $exe"
