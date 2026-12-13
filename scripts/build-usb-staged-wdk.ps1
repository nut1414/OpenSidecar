[CmdletBinding()]
param(
    [string]$WdkPackageRoot = '.task-tmp/wdk26100/extracted/c',
    [string]$Mode3Capture = 'artifacts/usb-debug/ipad-win-mode3.bin',
    [string]$InitialCapture = 'artifacts/usb-debug/ipad-win-now.bin',
    [switch]$CompileOnly
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
foreach ($name in 'WdkPackageRoot', 'Mode3Capture', 'InitialCapture') {
    $value = Get-Variable -Name $name -ValueOnly
    if (![IO.Path]::IsPathRooted($value)) {
        Set-Variable -Name $name -Value (Join-Path $repoRoot $value)
    }
}
$WdkPackageRoot = [IO.Path]::GetFullPath($WdkPackageRoot)
foreach ($capture in @($Mode3Capture, $InitialCapture)) {
    if (!(Test-Path -LiteralPath $capture -PathType Leaf)) {
        throw "Captured USB fixture is missing: $capture"
    }
}

$wdkVersion = '10.0.26100.0'
$wdkBuild = Join-Path $WdkPackageRoot "build/$wdkVersion"
$wdkImport = Join-Path $wdkBuild 'x64/ImportAfter'
$wdkIncludes = Join-Path $WdkPackageRoot "Include/$wdkVersion"
$wdkLibraries = Join-Path $WdkPackageRoot "Lib/$wdkVersion/km/x64"
$kmdfIncludeRoot = Join-Path $WdkPackageRoot 'Include/wdf/kmdf'
$kmdfLibraryRoot = Join-Path $WdkPackageRoot 'Lib/wdf/kmdf/x64'
foreach ($required in @(
    (Join-Path $wdkImport 'WDK.x64.WindowsKernelModeDriver.Platform.props'),
    (Join-Path $wdkImport 'WDK.x64.WindowsDriverCommonToolset.Platform.Targets'),
    (Join-Path $wdkIncludes 'km/ntddk.h'),
    (Join-Path $wdkLibraries 'usbdex.lib'),
    (Join-Path $kmdfIncludeRoot '1.33/wdf.h'),
    (Join-Path $kmdfLibraryRoot '1.33/wdfldr.lib'))) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Staged WDK input is missing: $required"
    }
}

. (Join-Path $PSScriptRoot 'resolve-windows-build-toolchain.ps1')
$toolchain = Resolve-OpenSidecarWindowsBuildToolchain
if ($toolchain.PlatformToolset -ne 'v143' -or $toolchain.WindowsTargetPlatformVersion -ne $wdkVersion) {
    throw "Expected the local v143 / $wdkVersion compiler and SDK; found $($toolchain.PlatformToolset) / $($toolchain.WindowsTargetPlatformVersion)."
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vsPath = (& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -property installationPath |
    Select-Object -First 1)
$vcTargets = Join-Path $vsPath 'MSBuild/Microsoft/VC/v170'
$overlay = Join-Path $repoRoot '.task-tmp/vc-targets-overlay'
$toolsetRoot = Join-Path $overlay 'Platforms/x64/PlatformToolsets/WindowsKernelModeDriver10.0'
$importAfter = Join-Path $toolsetRoot 'ImportAfter'
if (!(Test-Path -LiteralPath $toolsetRoot -PathType Container)) {
    New-Item -ItemType Directory -Force $overlay | Out-Null
    Copy-Item -LiteralPath $vcTargets -Destination $overlay -Recurse
    New-Item -ItemType Directory -Force $importAfter | Out-Null
}
$v143Root = Join-Path $overlay 'Platforms/x64/PlatformToolsets/v143'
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
Copy-Item (Join-Path $wdkImport 'WDK.x64.WindowsKernelModeDriver.Platform.props') `
    (Join-Path $toolsetRoot 'Platform.props') -Force
Copy-Item (Join-Path $wdkImport 'WDK.x64.WindowsDriverCommonToolset.Platform.Targets') `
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
$temporaryTargets = Join-Path $repoRoot '.task-tmp/staged-wdk-driver-overrides.targets'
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
    '/t:Rebuild', '/p:Configuration=Release', '/p:Platform=x64',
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

$userArgs = @('/t:Rebuild', '/p:Configuration=Release', '/p:Platform=x64',
    '/p:PlatformToolset=v143', "/p:WindowsTargetPlatformVersion=$wdkVersion", '/nologo', '/v:minimal')
$userProjects = if ($CompileOnly) { @('OpenSidecarUsbCtl') } else { @('OpenSidecarUsbCtl', 'ConfigPlanTest') }
foreach ($name in $userProjects) {
    $project = Join-Path $repoRoot "src/OpenSidecarUsb/$name.vcxproj"
    & $toolchain.MSBuildPath $project @userArgs
    if ($LASTEXITCODE -ne 0) { throw "Staged USB rebuild failed: $name ($LASTEXITCODE)" }
}

$testExe = Join-Path $repoRoot 'build/usb/ConfigPlanTest.exe'
if (!$CompileOnly) {
    & $testExe $Mode3Capture $InitialCapture
    if ($LASTEXITCODE -ne 0) { throw "USB descriptor fixture test failed ($LASTEXITCODE)" }
}
Write-Output 'Staged WDK driver, kernel USB library and control utility rebuilt.'
if ($CompileOnly) { Write-Output 'Compile-only mode: descriptor fixture test was skipped.' }
else { Write-Output 'Config-plan descriptor fixture test passed.' }
Write-Output 'PREfast was disabled for this isolated compile. No package was signed or trusted; no driver was installed or loaded.'
