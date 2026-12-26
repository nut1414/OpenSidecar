[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64')][string]$Platform
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$root = Split-Path $PSScriptRoot -Parent
$outputDirectory = Join-Path $root "build\$Platform\$Configuration"
$intermediateDirectory = Join-Path $root "build\obj\OpenSidecarUi\$Platform\$Configuration"

$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $root 'ui\OpenSidecarUi.vcxproj'

$msbuildArgs = @(
    $project,
    '/t:Rebuild',
    "/p:Configuration=$Configuration",
    "/p:Platform=$Platform",
    "/p:PlatformToolset=$($toolchain.PlatformToolset)",
    "/p:WindowsTargetPlatformVersion=$($toolchain.WindowsTargetPlatformVersion)",
    "/p:OutDir=$outputDirectory\",
    "/p:IntDir=$intermediateDirectory\"
)
if ($toolchain.ForceImportAfterCppTargets) {
    $msbuildArgs += "/p:ForceImportAfterCppTargets=$($toolchain.ForceImportAfterCppTargets)"
    Write-Warning 'The installed MSVC PDB manager is incomplete; compiler/linker debug databases will be omitted from this build.'
}
$msbuildArgs += @('/nologo', '/verbosity:minimal', '/maxcpucount')

& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) {
    throw "OpenSidecar UI build failed ($LASTEXITCODE)"
}

$executable = Join-Path $outputDirectory 'OpenSidecarUi.exe'
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
    throw "Build reported success but $executable is missing."
}
Write-Output "Built: $executable"
Write-Output "Self-test: Start-Process -FilePath '$executable' -ArgumentList '--self-test' -Wait -PassThru"
