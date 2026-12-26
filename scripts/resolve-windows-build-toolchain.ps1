. (Join-Path $PSScriptRoot 'windows-platform.ps1')

function Resolve-OpenSidecarWindowsBuildToolchain {
    [CmdletBinding()]
    param(
        [ValidateSet('x64', 'ARM64')][string]$Platform = (Get-OpenSidecarPlatform),
        [switch]$RequireWdk
    )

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

    $hostPlatform = Get-OpenSidecarPlatform
    $msbuildCandidates = @(
        if ($hostPlatform -eq 'ARM64') {
            Join-Path $installationPath 'MSBuild\Current\Bin\arm64\MSBuild.exe'
        }
        Join-Path $installationPath 'MSBuild\Current\Bin\amd64\MSBuild.exe'
        (Join-Path $installationPath 'MSBuild\Current\Bin\MSBuild.exe')
    )
    $msbuild = $msbuildCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $msbuild) { throw "MSBuild is missing from Visual Studio: $installationPath" }

    $vcRoot = Join-Path $installationPath 'MSBuild\Microsoft\VC'
    $toolsets = @(
        Get-ChildItem -LiteralPath $vcRoot -Directory -ErrorAction SilentlyContinue |
            ForEach-Object {
                $platformToolsets = Join-Path $_.FullName "Platforms\$Platform\PlatformToolsets"
                if (Test-Path -LiteralPath $platformToolsets -PathType Container) {
                    Get-ChildItem -LiteralPath $platformToolsets -Directory -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match '^v\d+$' }
                }
            }
    )
    $toolset = $toolsets | Sort-Object { [int]$_.Name.Substring(1) } -Descending | Select-Object -First 1
    if (-not $toolset) { throw "No $Platform C++ platform toolset was found under: $vcRoot" }
    $driverPlatformToolsets = @(
        foreach ($vcVersion in (Get-ChildItem -LiteralPath $vcRoot -Directory -ErrorAction SilentlyContinue)) {
            $platformToolsetRoot = Join-Path $vcVersion.FullName "Platforms\$Platform\PlatformToolsets"
            foreach ($name in 'WindowsKernelModeDriver10.0',
                    'WindowsApplicationForDrivers10.0', 'WindowsUserModeDriver10.0') {
                $candidate = Join-Path $platformToolsetRoot $name
                if (Test-Path -LiteralPath (Join-Path $candidate 'Toolset.props') -PathType Leaf) { $name }
            }
        }
    )

    $driverArgs = @()
    if ($RequireWdk -and $Platform -eq 'ARM64' -and $env:OpenSidecarArm64Kits) {
        if ($toolset.Name -ne 'v145') { throw 'The optional ARM64 NuGet kits require Visual Studio 2026.' }
        $sdkVersion = '10.0.28000.0'
        $driverArgs += "/p:DirectoryBuildPropsPath=$PSScriptRoot\arm64-kits.props"
    } else {
        $kitsRoot = Join-Path $programFilesX86 'Windows Kits\10\Include'
        $sdk = Get-ChildItem -LiteralPath $kitsRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Name -match '^10\.\d+\.\d+\.\d+$' -and
                (Test-Path -LiteralPath (Join-Path $_.FullName 'um') -PathType Container) -and
                (Test-Path -LiteralPath (Join-Path $_.FullName 'shared') -PathType Container) -and
                (Test-Path -LiteralPath (Join-Path $programFilesX86 "Windows Kits\10\Lib\$($_.Name)\um\$Platform\kernel32.lib")) -and
                (!$RequireWdk -or (Test-Path -LiteralPath (Join-Path $programFilesX86 "Windows Kits\10\Lib\$($_.Name)\km\$Platform\ntoskrnl.lib")))
            } |
            Sort-Object { [Version]$_.Name } -Descending |
            Select-Object -First 1
        if (-not $sdk) {
            $kit = if ($RequireWdk) { 'matching Windows SDK and WDK' } else { 'Windows SDK' }
            throw "No complete $kit for $Platform was found under $kitsRoot"
        }
        $sdkVersion = $sdk.Name
        if ($RequireWdk) {
            $vsVersion = if ($toolset.Name -eq 'v145') { '18.0' } else { '17.0' }
            $tasks = Join-Path $programFilesX86 "Windows Kits\10\build\$sdkVersion\bin\Microsoft.DriverKit.Build.Tasks.$vsVersion.dll"
            if (!(Test-Path -LiteralPath $tasks)) {
                throw "No matching WDK tasks for $($toolset.Name) and SDK $sdkVersion. Install matching kits or run scripts/get-arm64-wdk.ps1 for ARM64 on VS 2026."
            }
        }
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
        HostPlatform = $hostPlatform
        Platform = $Platform
        MSBuildPath = $msbuild
        PlatformToolset = $toolset.Name
        WindowsTargetPlatformVersion = $sdkVersion
        DriverArguments = $driverArgs
        ForceImportAfterCppTargets = $disableDebugDatabaseTargets
        DriverPlatformToolsets = $driverPlatformToolsets
    }
}

function Resolve-OpenSidecarCryptoDll {
    param(
        [Parameter(Mandatory)][ValidateSet('x64', 'ARM64')][string]$Platform,
        [Parameter(Mandatory)][string]$Configuration,
        [string]$Path,
        [switch]$Required
    )

    $name = "libcrypto-3-$($Platform.ToLowerInvariant()).dll"
    if (!$Path) {
        $root = Split-Path $PSScriptRoot -Parent
        foreach ($candidate in @(
            (Join-Path $root "external\openssl\$name"),
            (Join-Path $root "build\$Platform\$Configuration\OpenSidecarCompanionSrpTest\$name")
        )) {
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $Path = $candidate; break }
        }
    }
    if (!$Path) {
        if ($Required) { throw "Pass -OpenSslCryptoDll with the path to OpenSSL 3 $name." }
        return
    }
    $dll = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($dll.Name -ne $name -or $dll.VersionInfo.FileMajorPart -ne 3) {
        throw "Expected OpenSSL 3 $name for $Platform."
    }
    Assert-OpenSidecarBinaryPlatform -Path $dll.FullName -Platform $Platform
    return $dll
}

function Invoke-OpenSidecarUsbDescriptorTest {
    param([string]$TestExe, [string]$Mode3Capture, [string]$InitialCapture, [switch]$Synthetic,
        [ValidateSet('x64', 'ARM64')][string]$Platform = (Get-OpenSidecarPlatform))

    Assert-OpenSidecarBinaryPlatform -Path $TestExe -Platform $Platform
    $hostPlatform = Get-OpenSidecarPlatform
    if ($hostPlatform -eq 'x64' -and $Platform -eq 'ARM64') {
        Write-Output 'Cross build verified. Running the descriptor fixtures with a native x64 test executable.'
        $capturesForHost = @{Mode3Capture=$Mode3Capture; InitialCapture=$InitialCapture; Synthetic=$Synthetic}
        & (Join-Path $PSScriptRoot 'test-usb-config-plan.ps1') -Platform $hostPlatform @capturesForHost
        return
    }
    if ($Synthetic) {
        & $TestExe --synthetic
    } else {
        $repo = Split-Path $PSScriptRoot -Parent
        $captures = foreach ($path in $Mode3Capture, $InitialCapture) {
            if (![IO.Path]::IsPathRooted($path)) { $path = Join-Path $repo $path }
            if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
                throw "USB descriptor capture missing: $path. Use -Synthetic for an offline fixture."
            }
            $path
        }
        & $TestExe @captures
    }
    if ($LASTEXITCODE -ne 0) { throw "USB descriptor tests failed ($LASTEXITCODE)" }
}
