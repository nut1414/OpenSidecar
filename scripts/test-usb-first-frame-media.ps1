#Requires -Version 5.1
[CmdletBinding()]
param([ValidateRange(1,10)][int]$PatternSeconds = 2, [ValidateRange(1,30)][int]$Fps = 10)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$platform = Get-OpenSidecarPlatform
$repoRoot = Split-Path $PSScriptRoot -Parent
$binary = Join-Path $repoRoot "build\$platform\Release\OpenSidecarLiveAvcTest.exe"
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Run scripts/build-live-avc.ps1 first.' }
$checks = @(
    '--usb-concurrent-media-self-test',
    '--sidecar-avc-offer-plist-self-test',
    '--sidecar-display-init-defaults-self-test',
    '--sidecar-avc-answer-payload-self-test',
    '--native-sidecar-display-readiness-self-test',
    '--native-sidecar-session-composition-self-test',
    '--sidecar-media-session-self-test',
    '--native-sidecar-avc-playback-self-test'
)
$results = @()
foreach ($check in $checks) {
    Write-Output "MEDIA_CHECK=$check"
    & $binary $check
    $code = $LASTEXITCODE
    $results += [ordered]@{ check=$check; exit_code=$code }
    if ($code -ne 0) { throw "Media check failed: $check (exit $code). No iPad video claim is made." }
}
Write-Output 'MEDIA_CHECK=hardware_encoder_to_synthetic_ncm'
& $binary --native-pattern-to-ncm $PatternSeconds $Fps
$code = $LASTEXITCODE
$results += [ordered]@{ check='hardware_encoder_to_synthetic_ncm'; exit_code=$code }
if ($code -ne 0) { throw "Encoder/NCM pattern check failed ($code)." }
$report = [ordered]@{
    utc=[DateTime]::UtcNow.ToString('o')
    binary_sha256=(Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    checks=$results
    local_media_checks_passed=$true
    transport='synthetic NCM capture; no USB device opened'
    peer_negotiation_verified=$false
    ipad_frame_visible=$false
}
$directory = Join-Path $repoRoot 'artifacts\media-readiness'
[void][IO.Directory]::CreateDirectory($directory)
$path = Join-Path $directory ('usb-media-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff') + '.json')
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
Write-Output "MEDIA_REPORT=$path"
Write-Output 'LOCAL_MEDIA_READY=true; IPAD_FIRST_FRAME_VERIFIED=false'
