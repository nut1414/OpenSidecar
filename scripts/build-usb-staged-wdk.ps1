[CmdletBinding()]
param(
    [string]$WdkPackageRoot = '.task-tmp/wdk26100/extracted/c',
    [string]$Mode3Capture = 'artifacts/usb-debug/ipad-win-mode3.bin',
    [string]$InitialCapture = 'artifacts/usb-debug/ipad-win-now.bin',
    [switch]$CompileOnly,
    [switch]$Synthetic,
    [ValidateSet('x64', 'ARM64')][string]$Platform
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$Platform = Get-OpenSidecarPlatform -Platform $Platform
$repoRoot = Split-Path $PSScriptRoot -Parent
if (![IO.Path]::IsPathRooted($WdkPackageRoot)) { $WdkPackageRoot = Join-Path $repoRoot $WdkPackageRoot }
$WdkPackageRoot = [IO.Path]::GetFullPath($WdkPackageRoot)

$wdkVersion = '10.0.26100.0'
$wdkBuild = Join-Path $WdkPackageRoot "build/$wdkVersion"
$wdkImport = Join-Path $wdkBuild "$Platform/ImportAfter"
$wdkIncludes = Join-Path $WdkPackageRoot "Include/$wdkVersion"
$wdkLibraries = Join-Path $WdkPackageRoot "Lib/$wdkVersion/km/$Platform"
$kmdfIncludeRoot = Join-Path $WdkPackageRoot 'Include/wdf/kmdf'
$kmdfLibraryRoot = Join-Path $WdkPackageRoot "Lib/wdf/kmdf/$Platform"
foreach ($required in @(
    (Join-Path $wdkImport "WDK.$Platform.WindowsKernelModeDriver.Platform.props"),
    (Join-Path $wdkImport "WDK.$Platform.WindowsDriverCommonToolset.Platform.Targets"),
    (Join-Path $wdkIncludes 'km/ntddk.h'),
    (Join-Path $wdkLibraries 'usbdex.lib'),
    (Join-Path $kmdfIncludeRoot '1.33/wdf.h'),
    (Join-Path $kmdfLibraryRoot '1.33/wdfldr.lib'))) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Staged WDK input is missing: $required"
    }
}

$toolchain = Resolve-OpenSidecarWindowsBuildToolchain -Platform $Platform
if ($toolchain.PlatformToolset -ne 'v143' -or $toolchain.WindowsTargetPlatformVersion -ne $wdkVersion) {
    throw "Expected the local v143 / $wdkVersion compiler and SDK; found $($toolchain.PlatformToolset) / $($toolchain.WindowsTargetPlatformVersion)."
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vsPath = (& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -property installationPath |
    Select-Object -First 1)
$vcTargets = Join-Path $vsPath 'MSBuild/Microsoft/VC/v170'
$overlay = Join-Path $repoRoot ".task-tmp/vc-targets-overlay-$Platform"
$toolsetRoot = Join-Path $overlay "Platforms/$Platform/PlatformToolsets/WindowsKernelModeDriver10.0"
$importAfter = Join-Path $toolsetRoot 'ImportAfter'
if (!(Test-Path -LiteralPath $toolsetRoot -PathType Container)) {
    New-Item -ItemType Directory -Force $overlay | Out-Null
    Get-ChildItem -LiteralPath $vcTargets | Copy-Item -Destination $overlay -Recurse -Force
    New-Item -ItemType Directory -Force $toolsetRoot | Out-Null
}
New-Item -ItemType Directory -Force $importAfter | Out-Null
$v143Root = Join-Path $overlay "Platforms/$Platform/PlatformToolsets/v143"
Copy-Item (Join-Path $v143Root 'Toolset.props') (Join-Path $toolsetRoot 'Toolset.props') -Force
Copy-Item (Join-Path $v143Root 'Toolset.targets') (Join-Path $toolsetRoot 'Toolset.targets') -Force
$toolsetProps = Join-Path $toolsetRoot 'Toolset.props'
$toolsetXml = Get-Content -LiteralPath $toolsetProps -Raw
$toolsetMarker = '<PropertyGroup><IsKernelModeToolset>true</IsKernelModeToolset></PropertyGroup>'
if (!$toolsetXml.Contains($toolsetMarker)) {
    $toolsetXml = $toolsetXml.Replace(
        '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">',
        "<Project xmlns=`"http://schemas.microsoft.com/developer/msbuild/2003`">`r`n  $toolsetMarker")
    Set-Content -LiteralPath $toolsetProps -Value $toolsetXml
}
Copy-Item (Join-Path $wdkImport "WDK.$Platform.WindowsKernelModeDriver.Platform.props") `
    (Join-Path $toolsetRoot 'Platform.props') -Force
Copy-Item (Join-Path $wdkImport "WDK.$Platform.WindowsDriverCommonToolset.Platform.Targets") `
    (Join-Path $importAfter 'WDK.targets') -Force

# This WDK NuGet payload has a version-string comparison MSBuild rejects. Patch
# only the ignored extracted payload, never the installed SDK or Visual Studio.
$osProps = Join-Path $wdkBuild 'WindowsDriver.OS.props'
$osXml = Get-Content -LiteralPath $osProps -Raw
$badCompare = 'Condition="''$(TargetPlatformVersion)'' &gt; ''$(TargetPlatformVersion_NI)''"'
$goodCompare = 'Condition="$([MSBuild]::VersionGreaterThan(''$(TargetPlatformVersion)'', ''10.0.22621.0''))"'
if ($osXml.Contains($badCompare)) {
    Set-Content -LiteralPath $osProps -Value $osXml.Replace($badCompare, $goodCompare)
} elseif (!$osXml.Contains("VersionGreaterThan('`$(TargetPlatformVersion)', '10.0.22621.0')")) {
    throw 'The staged WDK version comparison has an unknown format; refusing to patch it.'
}

$sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
$sdkInclude = Join-Path $sdkRoot "Include/$wdkVersion"
$temporaryTargets = Join-Path $repoRoot ".task-tmp/staged-wdk-driver-overrides-$Platform.targets"
@'
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemDefinitionGroup>
    <ClCompile>
      <DebugInformationFormat>OldStyle</DebugInformationFormat>
      <EnablePREfast>false</EnablePREfast>
      <RunCodeAnalysis>false</RunCodeAnalysis>
      <TreatWarningAsError>false</TreatWarningAsError>
    </ClCompile>
    <Link><GenerateDebugInformation>false</GenerateDebugInformation><LinkIncremental>false</LinkIncremental></Link>
  </ItemDefinitionGroup>
</Project>
'@ | Set-Content -LiteralPath $temporaryTargets

$driverArgs = @(
    '/t:Rebuild', '/p:Configuration=Release', "/p:Platform=$Platform",
    '/p:PlatformToolset=WindowsKernelModeDriver10.0', '/p:PlatformToolsetVersion=14.44',
    "/p:WindowsTargetPlatformVersion=$wdkVersion", "/p:WDKContentRoot=$WdkPackageRoot\",
    "/p:WDKBuildFolder=$wdkVersion", "/p:WindowsSdkDir=$sdkRoot\",
    "/p:WDKBinRoot=$WdkPackageRoot/bin/$wdkVersion",
    "/p:KM_IncludePath=$wdkIncludes/km", "/p:KIT_SHARED_IncludePath=$sdkInclude/shared",
    "/p:KIT_SHARED_INC_PATH_WDK=$sdkInclude/shared", "/p:UM_IncludePath=$sdkInclude/um",
    "/p:KMDF_INC_PATH=$WdkPackageRoot/Include/wdf/kmdf/",
    "/p:KMDF_LIB_PATH=$kmdfLibraryRoot\", '/p:KMDF_VER_PATH=1.33',
    "/p:DDK_INC_PATH=$wdkIncludes\", "/p:DDK_LibraryPath_DDKPlatform=$wdkLibraries\",
    "/p:VCTargetsPath=$overlay\", "/p:ForceImportAfterCppTargets=$temporaryTargets",
    '/nologo', '/v:minimal')

foreach ($name in 'OpenSidecarUsbDriver', 'OpenSidecarUsb') {
    $project = Join-Path $repoRoot "src/OpenSidecarUsb/$name.vcxproj"
    & $toolchain.MSBuildPath $project @driverArgs
    if ($LASTEXITCODE -ne 0) { throw "Staged WDK rebuild failed: $name ($LASTEXITCODE)" }
}

$userArgs = @('/t:Rebuild', '/p:Configuration=Release', "/p:Platform=$Platform",
    '/p:PlatformToolset=v143', "/p:WindowsTargetPlatformVersion=$wdkVersion", '/nologo', '/v:minimal')
$userProjects = if ($CompileOnly) { @('OpenSidecarUsbCtl') } else { @('OpenSidecarUsbCtl', 'ConfigPlanTest') }
foreach ($name in $userProjects) {
    $project = Join-Path $repoRoot "src/OpenSidecarUsb/$name.vcxproj"
    & $toolchain.MSBuildPath $project @userArgs
    if ($LASTEXITCODE -ne 0) { throw "Staged USB rebuild failed: $name ($LASTEXITCODE)" }
}

if (!$CompileOnly) {
    $testExe = Join-Path $repoRoot "build/$Platform/usb/ConfigPlanTest.exe"
    Invoke-OpenSidecarUsbDescriptorTest -Platform $Platform -TestExe $testExe -Mode3Capture $Mode3Capture -InitialCapture $InitialCapture -Synthetic:$Synthetic
}
Write-Output 'Staged WDK driver, kernel USB library and control utility rebuilt.'
if ($CompileOnly) { Write-Output 'Compile-only mode: descriptor fixture test was skipped.' }
else { Write-Output 'Config-plan descriptor fixture test passed.' }
Write-Output 'PREfast was disabled for this isolated compile. No package was signed or trusted; no driver was installed or loaded.'
