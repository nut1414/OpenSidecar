[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$msbuild = $toolchain.MSBuildPath
$solutionFlavor = if ([int]$toolchain.PlatformToolset.Substring(1) -ge 145) { 'vs2026' } else { 'vs2022' }
$solution = Join-Path $root "external\libsodium\builds\msvc\$solutionFlavor\libsodium.sln"
if (-not (Test-Path $solution)) { throw "Pinned libsodium 1.0.22 source is missing at $solution" }
$outDir = Join-Path $root 'build\deps\libsodium-out'
$intDir = Join-Path $root 'build\deps\libsodium-obj'
New-Item -ItemType Directory -Force $outDir,$intDir | Out-Null
$msbuildArgs = @($solution, '/t:Build', '/p:Configuration=StaticRelease', '/p:Platform=x64',
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)",
    '/p:MultiProcessorCompilation=false', "/p:OutDir=$outDir\", "/p:IntDir=$intDir\")
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; this release build will omit compiler/linker debug databases.'
}
$msbuildArgs += @('/nologo', '/verbosity:minimal')
& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) { throw "libsodium build failed ($LASTEXITCODE)" }
Write-Output "Built pinned libsodium: $(Join-Path $outDir 'libsodium.lib')"
