<#
.SYNOPSIS
  Compiles the OpenSidecar UMDF display-driver DLL against a staged WDK payload.

.DESCRIPTION
  This is an unsigned compile-only fallback for machines with Visual Studio 2022
  or Visual Studio 18
  and a staged WDK package, but without a matching installed WDK integration.
  It writes an isolated MSBuild overlay and DLL under .task-tmp. It does not
  stamp or package an INF, generate a catalog, sign, install, or load a driver.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [ValidateSet('2.25', '2.27', '2.31', '2.33', '2.35')]
    [string]$UmdfVersion = '2.25',
    [switch]$MarkAddDeviceFailureStage,
    [switch]$SanitizedAddDeviceTrace,
    [string]$WdkPackageRoot = '.task-tmp/wdk26100/extracted/c',
    [ValidatePattern('^10[.]0[.][0-9]+[.]0$')]
    [string]$WdkVersion = '10.0.26100.0',
    [string]$BuildRoot,
    [string]$Project = 'src/OpenSidecarDriver/OpenSidecarDriver.vcxproj',
    [ValidateSet('x64', 'ARM64')][string]$Platform
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent
if ($MarkAddDeviceFailureStage -and $SanitizedAddDeviceTrace) {
    throw 'Choose either status-remapping diagnostics or sanitized AddDevice ETW; they cannot be combined.'
}
if ([string]::IsNullOrWhiteSpace($BuildRoot)) {
    $BuildRoot = if ($UmdfVersion -eq '2.25') { '.task-tmp/umdf-staged-build' }
        else { ".task-tmp/umdf-staged-build-$($UmdfVersion.Replace('.', ''))" }
    if ($Platform -eq 'ARM64') { $BuildRoot += '-ARM64' }
}
foreach ($name in 'WdkPackageRoot', 'BuildRoot') {
    $value = Get-Variable -Name $name -ValueOnly
    if (![IO.Path]::IsPathRooted($value)) {
        Set-Variable -Name $name -Value (Join-Path $repoRoot $value)
    }
}
$WdkPackageRoot = [IO.Path]::GetFullPath($WdkPackageRoot)
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
$wdkVersion = $WdkVersion
$wdkBuild = Join-Path $WdkPackageRoot "build/$wdkVersion"
$wdkInclude = Join-Path $WdkPackageRoot "Include/$wdkVersion"
$wdkUmLib = Join-Path $WdkPackageRoot "Lib/$wdkVersion/um/$Platform"
$umdfLib = Join-Path $WdkPackageRoot "Lib/wdf/umdf/$Platform/$UmdfVersion"
$iddcxLib = Join-Path $wdkUmLib 'iddcx/1.6'
foreach ($required in @(
    (Join-Path $wdkBuild 'WindowsDriver.Default.props'),
    (Join-Path $wdkBuild 'WindowsDriver.Common.props'),
    (Join-Path $wdkBuild 'WindowsDriver.UserMode.Default.props'),
    (Join-Path $wdkBuild 'WindowsDriver.Common.targets'),
    (Join-Path $wdkBuild 'WindowsDriver.UserMode.props'),
    (Join-Path $wdkBuild 'WindowsDriver.UserMode.CX.targets'),
    (Join-Path $wdkInclude 'um/iddcx/1.6/IddCx.h'),
    (Join-Path $WdkPackageRoot "Include/wdf/umdf/$UmdfVersion/wudfwdm.h"),
    (Join-Path $umdfLib 'WdfDriverStubUm.lib'),
    (Join-Path $iddcxLib 'IddCxStub.lib'))) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Staged WDK input is missing: $required"
    }
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
if (!(Test-Path $vswhere)) { throw 'Visual Studio Installer/vswhere is missing.' }
$vsPaths = @(& $vswhere -all -products '*' -version '[17.0,19.0)' -property installationPath |
    Where-Object { ![string]::IsNullOrWhiteSpace($_) })
$msbuild = $null
$vcTargets = $null
$vcPlatformToolset = $null
foreach ($candidateVsPath in $vsPaths) {
    $candidateMsbuild = Join-Path $candidateVsPath 'MSBuild/Current/Bin/MSBuild.exe'
    foreach ($candidate in @(
        @{ Targets = 'v180'; PlatformToolset = 'v145' },
        @{ Targets = 'v170'; PlatformToolset = 'v143' }
    )) {
        $candidateTargets = Join-Path $candidateVsPath "MSBuild/Microsoft/VC/$($candidate.Targets)"
        $candidateToolset = Join-Path $candidateTargets "Platforms/$Platform/PlatformToolsets/$($candidate.PlatformToolset)"
        if ((Test-Path -LiteralPath $candidateMsbuild -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candidateToolset 'Toolset.props') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candidateToolset 'Toolset.targets') -PathType Leaf)) {
            $vsPath = $candidateVsPath
            $msbuild = $candidateMsbuild
            $vcTargets = $candidateTargets
            $vcPlatformToolset = $candidateToolset
            break
        }
    }
    if ($msbuild) { break }
}
if (!$msbuild) {
    throw 'No compatible Visual Studio installation with v145 or v143 MSVC build targets was found.'
}

$configurationRoot = Join-Path $BuildRoot $Configuration
$overlay = Join-Path $configurationRoot 'vc-targets-overlay'
$toolsetRoot = Join-Path $overlay "Platforms/$Platform/PlatformToolsets/WindowsUserModeDriver10.0"
$output = Join-Path $configurationRoot 'bin'
$intermediate = Join-Path $configurationRoot 'obj'
foreach ($directory in @($overlay, $toolsetRoot, $output, $intermediate)) {
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
}
if (!(Test-Path (Join-Path $overlay 'Microsoft.Cpp.Default.props'))) {
    Get-ChildItem -LiteralPath $vcTargets | Copy-Item -Destination $overlay -Recurse -Force
}
Copy-Item (Join-Path $vcPlatformToolset 'Toolset.props') (Join-Path $toolsetRoot 'Toolset.props') -Force
Copy-Item (Join-Path $vcPlatformToolset 'Toolset.targets') (Join-Path $toolsetRoot 'Toolset.targets') -Force

@'
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <IsUserModeToolset>true</IsUserModeToolset>
    <DriverType>UMDF</DriverType>
  </PropertyGroup>
  <Import Project="$(WDKContentRoot)build\$(WDKBuildFolder)\WindowsDriver.Default.props" />
  <Import Project="$(WDKContentRoot)build\$(WDKBuildFolder)\WindowsDriver.Common.props" />
  <Import Project="$(WDKContentRoot)build\$(WDKBuildFolder)\WindowsDriver.UserMode.Default.props" />
  <Import Project="$(VCTargetsPath)\Microsoft.Cpp.MSVC.Toolset.$(Platform).props" />
  <Import Project="$(_PlatformFolder)Platform.Common.props" />
</Project>
'@ | Set-Content -LiteralPath (Join-Path $toolsetRoot 'Toolset.props') -Encoding UTF8

@'
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <Import Project="$(VCTargetsPath)\Microsoft.CppCommon.targets" />
  <Import Project="$(VCTargetsPath)\Microsoft.Cpp.WindowsSDK.targets" />
  <Import Project="$(WDKContentRoot)build\$(WDKBuildFolder)\WindowsDriver.Common.targets" />
  <Import Project="$(WDKContentRoot)build\$(WDKBuildFolder)\WindowsDriver.UserMode.props" />
</Project>
'@ | Set-Content -LiteralPath (Join-Path $toolsetRoot 'Toolset.targets') -Encoding UTF8

$sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
$sdkInclude = Join-Path $sdkRoot "Include/$wdkVersion"
$vcVersion = Get-ChildItem (Join-Path $vsPath 'VC/Tools/MSVC') -Directory |
    Sort-Object Name -Descending | Select-Object -First 1
if (!$vcVersion) { throw 'Visual C++ compiler headers were not found.' }
$hostPlatform = Get-OpenSidecarPlatform
$compilerBin = Join-Path $vcVersion.FullName "bin/Host$hostPlatform/$Platform"
if (!(Test-Path (Join-Path $compilerBin 'cl.exe'))) {
    $compilerBin = Join-Path $vcVersion.FullName "bin/HostX86/$Platform"
}
$vcInclude = Join-Path $vcVersion.FullName 'include'
$winrtInclude = Join-Path $sdkInclude 'winrt'
$ucrtInclude = Join-Path $sdkInclude 'ucrt'
$sharedInclude = Join-Path $sdkInclude 'shared'
$umInclude = Join-Path $sdkInclude 'um'
$iddcxInclude = Join-Path $wdkInclude 'um/iddcx/1.6'
$umdfInclude = Join-Path $WdkPackageRoot "Include/wdf/umdf/$UmdfVersion"
$sdkUmLib = Join-Path $sdkRoot "Lib/$wdkVersion/um/$Platform"
$sdkUcrtLib = Join-Path $sdkRoot "Lib/$wdkVersion/ucrt/$Platform"
$vcLib = Join-Path $vcVersion.FullName "lib/$Platform"

$overrides = Join-Path $configurationRoot 'driver-compile-overrides.props'
@"
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <WDKContentRoot>$WdkPackageRoot\</WDKContentRoot>
    <WDKBuildFolder>$wdkVersion</WDKBuildFolder>
    <WDKBinRoot>$WdkPackageRoot\bin\$wdkVersion</WDKBinRoot>
    <WindowsSdkDir>$sdkRoot\</WindowsSdkDir>
    <WindowsSDKDir>$sdkRoot\</WindowsSDKDir>
    <WindowsSDKVersion>$wdkVersion\</WindowsSDKVersion>
    <WindowsTargetPlatformVersion>$wdkVersion</WindowsTargetPlatformVersion>
    <TargetPlatformVersion>$wdkVersion</TargetPlatformVersion>
    <WindowsSDKInstalled>true</WindowsSDKInstalled>
    <WindowsSDK_Desktop_Support>true</WindowsSDK_Desktop_Support>
    <MatchingSdkPresent>true</MatchingSdkPresent>
    <MatchingWdkPresent>true</MatchingWdkPresent>
    <WDK_UM_INC_PATH>$wdkInclude\um\</WDK_UM_INC_PATH>
    <UMDF_INC_PATH>$WdkPackageRoot\Include\wdf\umdf\</UMDF_INC_PATH>
    <UMDF_LIB_PATH>$WdkPackageRoot\Lib\wdf\umdf\$Platform\</UMDF_LIB_PATH>
    <UMDF_VER_PATH>$UmdfVersion\</UMDF_VER_PATH>
    <WDK_UM_LIB_PATH>$wdkUmLib\</WDK_UM_LIB_PATH>
    <IDDCX_LIB_PATH>$iddcxLib\</IDDCX_LIB_PATH>
    <IDDCX_INC_PATH>$iddcxInclude\</IDDCX_INC_PATH>
    <DDK_LibraryPath_DDKPlatform>$sdkUmLib\</DDK_LibraryPath_DDKPlatform>
    <KIT_SHARED_IncludePath>$sharedInclude</KIT_SHARED_IncludePath>
    <KIT_SHARED_INC_PATH_WDK>$sharedInclude</KIT_SHARED_INC_PATH_WDK>
    <UM_IncludePath>$umInclude</UM_IncludePath>
    <CRT_IncludePath>$vcInclude;$ucrtInclude</CRT_IncludePath>
    <CLToolPath>$compilerBin\</CLToolPath>
    <LinkToolPath>$compilerBin\</LinkToolPath>
    <RCToolPath>$sdkRoot\bin\$wdkVersion\x86\</RCToolPath>
    <IncludePath>$winrtInclude;$umdfInclude;$iddcxInclude;$umInclude;$ucrtInclude;$sharedInclude;$vcInclude;`$(IncludePath)</IncludePath>
    <LibraryPath>$sdkUmLib;$sdkUcrtLib;$vcLib;$umdfLib;$iddcxLib;`$(LibraryPath)</LibraryPath>
    <EnableTestSign>false</EnableTestSign>
    <SignMode>Off</SignMode>
    <EnableInf2cat>false</EnableInf2cat>
  </PropertyGroup>
  <ItemDefinitionGroup>
    <ClCompile>
      <EnablePREfast>false</EnablePREfast>
    </ClCompile>
    <Inf>
      <ExcludedFromBuild>true</ExcludedFromBuild>
    </Inf>
  </ItemDefinitionGroup>
</Project>
"@ | Set-Content -LiteralPath $overrides -Encoding UTF8

$disableDebug = Join-Path $PSScriptRoot 'disable-debug-database.targets'
if (!(Test-Path -LiteralPath $disableDebug -PathType Leaf)) {
    throw "Expected compiler override is missing: $disableDebug"
}
$compileOnlyTargets = Join-Path $configurationRoot 'compile-only-targets.targets'
@"
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <Import Project="$disableDebug" />
  <ItemDefinitionGroup>
    <ClCompile>
      <EnablePREfast>false</EnablePREfast>
    </ClCompile>
    <Link>
      <Profile>false</Profile>
      <AdditionalOptions>%(AdditionalOptions) /PDB:NONE</AdditionalOptions>
    </Link>
  </ItemDefinitionGroup>
</Project>
"@ | Set-Content -LiteralPath $compileOnlyTargets -Encoding UTF8
$arguments = @(
    (Join-Path $repoRoot $Project),
    '/t:Rebuild', "/p:Configuration=$Configuration", "/p:Platform=$Platform",
    '/p:PlatformToolset=WindowsUserModeDriver10.0',
    "/p:WDKContentRoot=$WdkPackageRoot\", "/p:WDKBuildFolder=$wdkVersion",
    "/p:WindowsTargetPlatformVersion=$wdkVersion",
    "/p:VCTargetsPath=$overlay\", "/p:OutDir=$output\", "/p:IntDir=$intermediate\",
    "/p:ForceImportAfterCppProps=$overrides", "/p:ForceImportAfterCppTargets=$compileOnlyTargets",
    '/p:BuildProjectReferences=false', '/p:_NT_TARGET_VERSION=0xA000010',
    '/p:_NT_TARGET_VERSION_WIN10=0xA000000', '/p:RunCodeAnalysis=false',
    '/p:SkipPackageVerification=true',
    '/p:EnablePREfast=false', '/p:GenerateDebugInformation=false',
    '/p:EnableDriverPackaging=false', '/p:ApiValidator_Enable=false', '/nologo', '/v:minimal')
if ($MarkAddDeviceFailureStage) {
    $arguments += '/p:OpenSidecarDriverExtraOptions=/DOPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE'
    Write-Output 'Diagnostic build: invalid-parameter failures in WdfDriverCreate and the three AddDevice calls are tagged as parameters 4, 1, 2, or 3.'
}
if ($SanitizedAddDeviceTrace) {
    $arguments += '/p:OpenSidecarDriverExtraOptions=/DOPENSIDECAR_SANITIZED_ADDDEVICE_TRACE'
    Write-Output 'Sanitized diagnostic build: the OpenSidecar provider emits only numeric AddDevice stage/status ETW; normal text/free-form logging and frame ETW are compiled out.'
}
$originalPath = $env:PATH
try {
    # link.exe loads MSPDB140.dll by DLL search order. Put the selected MSVC
    # host-tool directory first so a different VS/WDK PDB runtime earlier on
    # PATH cannot trigger LNK1101 even though this linker's adjacent runtime
    # matches its version.
    $linkerRuntime = $compilerBin
    $env:PATH = "$linkerRuntime;$originalPath"
    & $msbuild @arguments
    $msbuildExitCode = $LASTEXITCODE
}
finally {
    $env:PATH = $originalPath
}
if ($msbuildExitCode -ne 0) { throw "Unsigned UMDF compile failed with exit code $msbuildExitCode." }

$dll = Join-Path $output ([IO.Path]::GetFileNameWithoutExtension($Project) + '.dll')
if (!(Test-Path -LiteralPath $dll -PathType Leaf)) { throw "MSBuild succeeded but did not produce $dll" }
Assert-OpenSidecarBinaryPlatform -Path $dll -Platform $Platform
$hash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash
Write-Output "Unsigned UMDF compile succeeded: $dll"
Write-Output "SHA256: $hash"
Write-Output 'Compile only: no INF package, catalog, signature, installation, trust change, or driver load was performed.'
