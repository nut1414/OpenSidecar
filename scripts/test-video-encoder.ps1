#Requires -Version 5.1
# Check three synthetic frames by default, or sample a paced stream for up to 30 seconds.
# This does not capture the screen, connect to a device or require elevation.
[CmdletBinding()]
param(
    [ValidateSet('Auto','Hardware','Software')][string]$Mode = 'Auto',
    [ValidateRange(640,4096)][int]$Width = 1440,
    [ValidateRange(480,4096)][int]$Height = 1080,
    [ValidateRange(5,60)][int]$Fps = 30,
    [ValidateRange(2000000,40000000)][int]$Bitrate = 12000000,
    [ValidateRange(0,120)][int]$Gop = 0,
    [ValidateRange(0,30)][int]$Seconds = 0,
    [string]$FfmpegPath = $env:OPENSIDECAR_FFMPEG_PATH,
    [string]$ProbePath,
    [switch]$ResolveOnly
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$root = Split-Path $PSScriptRoot -Parent
if (!$FfmpegPath) { $FfmpegPath = Join-Path $root "build/$platform/ffmpeg/ffmpeg.exe" }
if (!(Test-Path -LiteralPath $FfmpegPath -PathType Leaf)) {
    throw "FFmpeg missing at $FfmpegPath. Run scripts/get-arm64-ffmpeg.ps1 or set OPENSIDECAR_FFMPEG_PATH."
}
$FfmpegPath = (Get-Item -LiteralPath $FfmpegPath).FullName
Assert-OpenSidecarBinaryPlatform -Path $FfmpegPath -Platform $platform
if ($ResolveOnly) { return $FfmpegPath }
if (!$ProbePath) { $ProbePath = Join-Path $root "build/$platform/Release/OpenSidecarNativeProbe.exe" }
Assert-OpenSidecarBinaryPlatform -Path $ProbePath -Platform $platform
if (($Width % 2) -or ($Height % 2)) { throw 'H.264 width and height must be even.' }
if (!$Gop) { $Gop = if ($Fps -ge 60) { 30 } else { 15 } }
$arguments = @('--test-video-encoder', $FfmpegPath, $Mode, $Width, $Height, $Fps, $Bitrate, $Gop)
if ($Seconds) { $arguments += $Seconds }
$output = & $ProbePath @arguments
$exitCode = $LASTEXITCODE
if (!$output) { throw "The video encoder check could not run (exit $exitCode)." }
$result = $output | ConvertFrom-Json
if ($exitCode -ne 0 -or !$result.video_encoder_check -or $result.encoder -notin 'libx264','h264_mf') {
    if ($Mode -eq 'Hardware' -and $result.hardware_mfts -eq 0) {
        throw 'Windows reported no hardware H.264 encoder and the hardware test failed. Check Surface updates or select CPU.'
    }
    throw "$Mode encoder check failed ($($result.encoder), $($result.error)). Try Software or check the Windows video driver."
}
if ($Mode -eq 'Hardware' -and $result.encoder -ne 'h264_mf') { throw 'Hardware encoding was required.' }
if ($result.hardware_error) { Write-Warning "Hardware check failed ($($result.hardware_error)). Using libx264." }
$result
