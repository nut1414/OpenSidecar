#Requires -Version 7.0
# Use with the VS 2026 driver extension when the system WDK is for VS 2022.
# The override affects only OpenSidecar driver builds in this shell.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$version = '10.0.28000.3231'
$packages = [ordered]@{
    'microsoft.windows.sdk.cpp' = 'bd4d044d4ebde9841fcb89572f803ecf617f13740c433a87a5c1bab6e275fece'
    'microsoft.windows.sdk.cpp.arm64' = '90e2addb351bdc075567953e025797047782915b3473667b476e71986e089a77'
    'microsoft.windows.wdk.arm64' = 'c91f748d805909294c6d83e3ce921bbd86e090cbcfe2673695b10b4e7cb3eb14'
}
$root = Join-Path (Split-Path $PSScriptRoot -Parent) ".task-tmp/kits-$version"
New-Item $root -ItemType Directory -Force | Out-Null
foreach ($id in $packages.Keys) {
    $zip = Join-Path $root "$id.zip"
    if (!(Test-Path -LiteralPath $zip -PathType Leaf)) {
        $uri = "https://api.nuget.org/v3-flatcontainer/$id/$version/$id.$version.nupkg"
        Invoke-WebRequest -Uri $uri -OutFile $zip
    }
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $packages[$id]) {
        throw "Unexpected digest for $id $version. Remove $zip before retrying."
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, (Join-Path $root $id), $true)
}
$env:OpenSidecarArm64Kits = $root
Write-Host "Using the matching ARM64 SDK and WDK $version for driver builds."
