[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$outputDirectory = Join-Path $root "build\x64\$Configuration"
$intermediateDirectory = Join-Path $root "build\obj\OpenSidecarUi\$Configuration"

. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
$msbuild = $toolchain.MSBuildPath
$project = Join-Path $root 'ui\OpenSidecarUi.vcxproj'

$msbuildArgs = @(
    $project,
    '/t:Rebuild',
    "/p:Configuration=$Configuration",
    '/p:Platform=x64',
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
