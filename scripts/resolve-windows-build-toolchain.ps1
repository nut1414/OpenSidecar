function Resolve-OpenSidecarWindowsBuildToolchain {
    [CmdletBinding()]
    param()

    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $programFilesX86) { $programFilesX86 = $env:ProgramFiles }
    if (-not $programFilesX86) { throw 'Program Files directory is unavailable.' }

    $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw "Visual Studio Installer vswhere is missing: $vswhere"
    }
    $installationPath = (& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -property installationPath |
        Select-Object -First 1)
    if (-not $installationPath) { throw 'No Visual Studio installation with MSBuild was found.' }

    $msbuildCandidates = @(
        (Join-Path $installationPath 'MSBuild\Current\Bin\amd64\MSBuild.exe'),
        (Join-Path $installationPath 'MSBuild\Current\Bin\MSBuild.exe')
    )
    $msbuild = $msbuildCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $msbuild) { throw "MSBuild is missing from Visual Studio: $installationPath" }

    $vcRoot = Join-Path $installationPath 'MSBuild\Microsoft\VC'
    $toolsets = @(
        Get-ChildItem -LiteralPath $vcRoot -Directory -ErrorAction SilentlyContinue |
            ForEach-Object {
                $platformToolsets = Join-Path $_.FullName 'Platforms\x64\PlatformToolsets'
                if (Test-Path -LiteralPath $platformToolsets -PathType Container) {
                    Get-ChildItem -LiteralPath $platformToolsets -Directory -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match '^v\d+$' }
                }
            }
    )
    $toolset = $toolsets | Sort-Object { [int]$_.Name.Substring(1) } -Descending | Select-Object -First 1
    if (-not $toolset) { throw "No x64 C++ platform toolset was found under: $vcRoot" }
    $driverPlatformToolsets = @(
        foreach ($vcVersion in (Get-ChildItem -LiteralPath $vcRoot -Directory -ErrorAction SilentlyContinue)) {
            $platformToolsetRoot = Join-Path $vcVersion.FullName 'Platforms\x64\PlatformToolsets'
            foreach ($name in 'WindowsKernelModeDriver10.0',
                    'WindowsApplicationForDrivers10.0', 'WindowsUserModeDriver10.0') {
                $candidate = Join-Path $platformToolsetRoot $name
                if (Test-Path -LiteralPath (Join-Path $candidate 'Toolset.props') -PathType Leaf) { $name }
            }
        }
    )

    $kitsRoot = Join-Path $programFilesX86 'Windows Kits\10\Include'
    $sdk = Get-ChildItem -LiteralPath $kitsRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -match '^10\.\d+\.\d+\.\d+$' -and
            (Test-Path -LiteralPath (Join-Path $_.FullName 'um') -PathType Container) -and
            (Test-Path -LiteralPath (Join-Path $_.FullName 'shared') -PathType Container)
        } |
        Sort-Object { [Version]$_.Name } -Descending |
        Select-Object -First 1
    if (-not $sdk) { throw "No complete Windows 10/11 SDK was found under: $kitsRoot" }
    $sdkLibraries = Join-Path $programFilesX86 "Windows Kits\10\Lib\$($sdk.Name)\um\x64"
    if (-not (Test-Path -LiteralPath $sdkLibraries -PathType Container)) {
        throw "Windows SDK x64 libraries are missing: $sdkLibraries"
    }

    $disableDebugDatabaseTargets = $null
    $msvcRoot = Join-Path $installationPath 'VC\Tools\MSVC'
    $pdbManager = Get-ChildItem -LiteralPath $msvcRoot -Recurse -Filter 'mspdb140.dll' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($pdbManager -and $pdbManager.Length -lt 1048576) {
        $disableDebugDatabaseTargets = Join-Path $PSScriptRoot 'disable-debug-database.targets'
        if (-not (Test-Path -LiteralPath $disableDebugDatabaseTargets -PathType Leaf)) {
            throw "The compiler PDB manager is incomplete ($($pdbManager.Length) bytes) and the no-PDB build targets are missing."
        }
    }

    [pscustomobject]@{
        InstallationPath = $installationPath
        MSBuildPath = $msbuild
        PlatformToolset = $toolset.Name
        WindowsTargetPlatformVersion = $sdk.Name
        ForceImportAfterCppTargets = $disableDebugDatabaseTargets
        DriverPlatformToolsets = $driverPlatformToolsets
    }
}
