#Requires -Version 5.1
# Install a pinned portable build locally. No elevation, PATH changes or USB calls.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$directory = Join-Path (Split-Path $PSScriptRoot -Parent) 'build/ARM64/ffmpeg'
$destination = Join-Path $directory 'ffmpeg.exe'
$expected = '8c120809b48d85842bcb3cefbe830d5f31c9b3adadf5364098d4082ef4d796f4'
if (Test-Path -LiteralPath $destination) {
    if ((Get-FileHash -LiteralPath $destination).Hash -ne $expected) {
        throw "Another FFmpeg build is already present. Move $destination before installing this version."
    }
    Write-Output "Verified $destination"
    return
}
$release = 'autobuild-2026-11-30-12-45'
$name = 'ffmpeg-n8.1.3-1018-g945159fc5b-winarm64-gpl-8.1'
$url = "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/$release/$name.zip"
$archive = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
try {
    # Windows PowerShell 5.1 needs the desktop ZIP assembly and can spend
    # most of the download updating the progress bar for this large archive.
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $ProgressPreference = 'SilentlyContinue'
    }
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive).Hash -ne '2c33782b84f6f6693a6a850a0905cfe570cc49016514c72c4c20b71ae52bfdd8') {
        throw 'FFmpeg archive checksum mismatch.'
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        New-Item -ItemType Directory -Force $directory | Out-Null
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry("$name/LICENSE.txt"),
            (Join-Path $directory 'LICENSE.txt'), $true)
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry("$name/bin/ffmpeg.exe"), $destination)
    } finally { $zip.Dispose() }
} finally { Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue }
Assert-OpenSidecarBinaryPlatform -Path $destination -Platform ARM64
if ((Get-FileHash -LiteralPath $destination).Hash -ne $expected) { throw 'FFmpeg checksum mismatch.' }
Write-Output "Installed $destination"
