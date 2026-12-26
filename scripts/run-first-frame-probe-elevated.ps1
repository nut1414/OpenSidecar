#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$NoFiller, [switch]$Clarity, [switch]$FreshPair, [switch]$PhysicalDpi, [switch]$Cursor, [switch]$Gpu, [ValidateSet('30','50','60')][string]$GpuFps = '30')

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-platform.ps1')
$repoRoot = Split-Path $PSScriptRoot -Parent
Set-Location $repoRoot
$platform = Get-OpenSidecarPlatform
$packageRoot = Get-OpenSidecarPackageRoot $repoRoot $platform
$arm64 = $platform -eq 'ARM64'
if ($arm64 -and $Gpu) { throw 'The GPU profile needs NVIDIA NVENC. Select Hardware or Auto in the ARM64 control panel.' }

$builds = @{
    NoFiller = 'usb-nofiller'
    Clarity = 'usb-clarity'
    FreshPair = 'usb-pair'
    PhysicalDpi = 'usb-dpi'
    Cursor = 'usb-cursor'
    Gpu = 'usb-gpu'
    Next = 'usb-next'
}
$selected = @($builds.Keys | Where-Object { $PSBoundParameters[$_].IsPresent })
if ($selected.Count -gt 1) {
    throw 'Select only one probe build.'
}
$debugDir = Join-Path $repoRoot 'artifacts\usb-debug'
. (Join-Path $PSScriptRoot 'sidecar-connection.ps1')
New-Item -ItemType Directory -Force $debugDir | Out-Null
# Hold exclusive ownership across preparation, active video, retries and cleanup.
# A stale filename after process termination does not retain the lock.
try {
    $owner = [IO.File]::Open((Join-Path $debugDir 'session.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
} catch [IO.IOException] {
    throw 'Could not acquire the Sidecar session. Another runner may be active.'
}
try {
$stopPath = Join-Path $debugDir 'session-stop.txt'
$env:OPENSIDECAR_STOP_FILE = $stopPath
# One Sidecar display session identity per user-initiated connection. Every
# automatic USB reconnect inside this runner reuses it, so the iPad resumes
# the existing display session instead of treating the new RDLink connection
# as a new display request.
$env:OPENSIDECAR_SESSION_UUID = [guid]::NewGuid().ToString('N')
# The SidecarRelay channel is part of the session identity too. Reuse it for
# every automatic reconnect so iPadOS resumes the existing relay session
# instead of closing the Sidecar app on a new channel.
$env:OPENSIDECAR_RELAY_CHANNEL = [string](Get-Random -Minimum 1 -Maximum 2147483647)
if (Test-Path -LiteralPath $stopPath) { Remove-Item -LiteralPath $stopPath -Force }
$captureFile = Join-Path $debugDir 'avc-capture-kind.txt'
# Explicit diagnostic switches take precedence over the shared GUI profile.
$savedProfile = $selected.Count -eq 0 -and (Test-Path -LiteralPath $captureFile -PathType Leaf)
if ($savedProfile) {
    $capture = (Get-Content -LiteralPath $captureFile -Raw).Trim()
    if ($capture -notin 'cpu','gpu') { throw 'Invalid capture profile.' }
    $Gpu = !$arm64 -and $capture -eq 'gpu'
    $env:OPENSIDECAR_AVC_SCALER = 'bicubic'
    $env:OPENSIDECAR_AVC_PRESET = 'p5'
    $env:OPENSIDECAR_STABLE_DESKTOP = '1'
}
if (!$Gpu -and $PSBoundParameters.ContainsKey('GpuFps')) { throw 'Use -GpuFps with GPU capture.' }
$target = Join-Path $packageRoot 'usb-trigger\Release\OpenSidecarNativeProbe.exe'
$gpuBuild = Join-Path $packageRoot 'usb-gpu\Release\OpenSidecarNativeProbe.exe'
if (!$arm64 -and $savedProfile -and (Test-Path -LiteralPath $gpuBuild) -and
    (!(Test-Path -LiteralPath $target) -or
     (Get-Item -LiteralPath $gpuBuild).LastWriteTimeUtc -gt (Get-Item -LiteralPath $target).LastWriteTimeUtc)) {
    $selected = @('Gpu')
}
$nextBuild = Join-Path $packageRoot 'usb-next\Release\OpenSidecarNativeProbe.exe'
if (!$arm64 -and $savedProfile -and (Test-Path -LiteralPath $nextBuild)) {
    $current = if ($selected.Count) { $gpuBuild } else { $target }
    if (!(Test-Path -LiteralPath $current) -or
        (Get-Item -LiteralPath $nextBuild).LastWriteTimeUtc -gt (Get-Item -LiteralPath $current).LastWriteTimeUtc) {
        $selected = @('Next')
    }
}
if ($selected.Count -eq 1) {
    $build = $builds[$selected[0]]
    if (!$savedProfile) {
        $env:OPENSIDECAR_AVC_SCALER = if ($NoFiller) { 'bilinear' } else { 'bicubic' }
        $env:OPENSIDECAR_AVC_PRESET = if ($Cursor -or $Gpu) { 'p5' } elseif ($NoFiller) { 'p1' } else { 'p4' }
        $env:OPENSIDECAR_STABLE_DESKTOP = if ($PhysicalDpi -or $Cursor -or $Gpu) { '1' } else { '0' }
    }
    $candidate = Join-Path $packageRoot "$build\Release\OpenSidecarNativeProbe.exe"
    New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
    $expected = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
    if (!(Test-Path -LiteralPath $target) -or
        (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $expected) {
        Copy-Item -LiteralPath $candidate -Destination $target -Force -ErrorAction Stop
    }
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $expected) {
        throw 'Probe installation failed verification. Launch cancelled.'
    }
    Write-Host "Verified $build probe $expected"
}

$statusPath = Join-Path $debugDir 'first-frame-task-status.json'
$transcriptPath = Join-Path $debugDir 'first-frame-task-transcript.log'
$logPath = Join-Path $debugDir 'first-frame-current-usb.log'

$status = [ordered]@{
    Started = (Get-Date).ToString('o')
    Phase = 'Starting'
    Attempt = 0
    Finished = $null
    ExitCode = $null
    Error = $null
    LogPath = $logPath
    TranscriptPath = $transcriptPath
}
$status | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statusPath -Encoding UTF8

# Optional diagnostic: stream a pre-encoded Annex-B file through the same media
# path instead of the live encoder. The path is read from a local file because
# the Task Scheduler environment cannot be changed from outside.
$replayPathFile = Join-Path $debugDir 'replay-avc-path.txt'
if (Test-Path -LiteralPath $replayPathFile -PathType Leaf) {
    $replayPath = (Get-Content -LiteralPath $replayPathFile -Raw).Trim()
    if ($replayPath -and (Test-Path -LiteralPath $replayPath -PathType Leaf)) {
        $env:OPENSIDECAR_AVC_REPLAY = $replayPath
    }
}
# Optional diagnostic: select the live encoder backend (for example "ffmpeg").
# Select the validated coding mode even with the experimental dual-mode executable.
$env:OPENSIDECAR_AVC_CODER = 'cabac'
$encoderKindFile = Join-Path $debugDir 'avc-encoder-kind.txt'
if (Test-Path -LiteralPath $encoderKindFile -PathType Leaf) {
    $encoderKind = (Get-Content -LiteralPath $encoderKindFile -Raw).Trim()
    if ($encoderKind) {
        $env:OPENSIDECAR_AVC_ENCODER = $encoderKind
    }
}
# Optional diagnostic: "testsrc" replaces desktop capture with an animated
# synthetic pattern.
$sourceKindFile = Join-Path $debugDir 'avc-source-kind.txt'
if (Test-Path -LiteralPath $sourceKindFile -PathType Leaf) {
    $sourceKind = (Get-Content -LiteralPath $sourceKindFile -Raw).Trim()
    if ($sourceKind) {
        $env:OPENSIDECAR_AVC_SOURCE = $sourceKind
    }
}
# Optional diagnostic: aspect policy "fit" (default, bars), "stretch" (fill,
# distorted) or "crop" (fill, edges cut).
$fitKindFile = Join-Path $debugDir 'avc-fit-kind.txt'
if (Test-Path -LiteralPath $fitKindFile -PathType Leaf) {
    $fitKind = (Get-Content -LiteralPath $fitKindFile -Raw).Trim()
    if ($fitKind) {
        $env:OPENSIDECAR_AVC_FIT = $fitKind
    }
}
# Optional diagnostic: persist composed capture frames (0/60/180) as BMPs.
$dumpKindFile = Join-Path $debugDir 'avc-dump-kind.txt'
if (Test-Path -LiteralPath $dumpKindFile -PathType Leaf) {
    $dumpKind = (Get-Content -LiteralPath $dumpKindFile -Raw).Trim()
    if ($dumpKind) {
        $env:OPENSIDECAR_AVC_DUMP_FRAME = $dumpKind
    }
}
# Optional diagnostic: media window length in seconds (5..75, default 30).
$secondsFile = Join-Path $debugDir 'avc-seconds.txt'
if (Test-Path -LiteralPath $secondsFile -PathType Leaf) {
    $mediaSeconds = (Get-Content -LiteralPath $secondsFile -Raw).Trim()
    if ($mediaSeconds) {
        $env:OPENSIDECAR_AVC_SECONDS = $mediaSeconds
    }
}
# Optional feature toggle: show or hide the iPad Sidecar bar (default hide,
# matching a real Mac session). Values: show | hide.
$barKindFile = Join-Path $debugDir 'sidecar-bar-kind.txt'
if (Test-Path -LiteralPath $barKindFile -PathType Leaf) {
    $barKind = (Get-Content -LiteralPath $barKindFile -Raw).Trim()
    if ($barKind) {
        $env:OPENSIDECAR_SIDECAR_BAR = $barKind
    }
}
# RTP NTB batching: one USB bulk write per N packets (1 = per-packet).
$batchFile = Join-Path $debugDir 'rtp-batch-kind.txt'
$batchValue = '20'
if (Test-Path -LiteralPath $batchFile -PathType Leaf) {
    $batchValue = (Get-Content -LiteralPath $batchFile -Raw).Trim()
}
if ($batchValue) {
    $env:OPENSIDECAR_RTP_BATCH = $batchValue
}
# Optional inter-NTB pacing (1..20 ms) for large frames. The iPad's NCM/UDP
# receive path drops a whole NTB when a frame arrives back-to-back.
$paceFile = Join-Path $debugDir 'rtp-pace-kind.txt'
if (Test-Path -LiteralPath $paceFile -PathType Leaf) {
    $paceValue = (Get-Content -LiteralPath $paceFile -Raw).Trim()
    if ($paceValue) {
        $env:OPENSIDECAR_RTP_PACE_MS = $paceValue
    }
}
# Capture geometry: "answer" uses the SidecarCore answer, "native" streams the
# captured monitor at 1:1 (announced as half-size points at scale 2).
$geometryFile = Join-Path $debugDir 'avc-geometry-kind.txt'
$geometryValue = if ($arm64) { '1440x1080' } else { 'answer' }
if (Test-Path -LiteralPath $geometryFile -PathType Leaf) {
    $geometryValue = (Get-Content -LiteralPath $geometryFile -Raw).Trim()
}
if ($geometryValue) {
    $env:OPENSIDECAR_AVC_GEOMETRY = $geometryValue
}
# Capture source monitor: auto prefers the OpenSidecar virtual display, primary
# mirrors the main screen, or a device-name substring (for example DISPLAY5).
$monitorFile = Join-Path $debugDir 'avc-monitor-kind.txt'
$monitorValue = 'auto'
if (Test-Path -LiteralPath $monitorFile -PathType Leaf) {
    $monitorValue = (Get-Content -LiteralPath $monitorFile -Raw).Trim()
}
if ($monitorValue) {
    $env:OPENSIDECAR_AVC_MONITOR = $monitorValue
}
# Pipe the monitor's native frame and scale in ffmpeg (halves the pipe payload).
$pipeSourceFile = Join-Path $debugDir 'avc-pipe-source-kind.txt'
$pipeSourceValue = '1'
if (Test-Path -LiteralPath $pipeSourceFile -PathType Leaf) {
    $pipeSourceValue = (Get-Content -LiteralPath $pipeSourceFile -Raw).Trim()
}
if ($pipeSourceValue) {
    $env:OPENSIDECAR_AVC_PIPE_SOURCE = $pipeSourceValue
}
# Optional bitrate override for latency/bandwidth experiments (2..40 Mbps).
$bitrateFile = Join-Path $debugDir 'avc-bitrate-kind.txt'
if (Test-Path -LiteralPath $bitrateFile -PathType Leaf) {
    $bitrateValue = (Get-Content -LiteralPath $bitrateFile -Raw).Trim()
    if ($bitrateValue) {
        $env:OPENSIDECAR_AVC_BITRATE = $bitrateValue
    }
}
# Read the legacy mode or the UI's versioned input profile. The USB reader
# polls this file so input controls apply during a session.
$hidDebugFile = Join-Path $debugDir 'hidrelay-debug.txt'
if ((Test-Path -LiteralPath $hidDebugFile -PathType Leaf) -and
    (Get-Content -LiteralPath $hidDebugFile -Raw).Trim() -eq '1') {
    $env:OPENSIDECAR_HIDRELAY_DEBUG = '1'
}
$inputKindFile = Join-Path $debugDir 'input-kind.txt'
$env:OPENSIDECAR_INPUT_FILE = $inputKindFile
if (Test-Path -LiteralPath $inputKindFile -PathType Leaf) {
    $inputKind = (Get-Content -LiteralPath $inputKindFile -Raw).Trim()
    if ($inputKind) {
        $env:OPENSIDECAR_INPUT = $inputKind
    }
}
# Optional pointer feel and gesture switches, same file-driven convention.
# pointer-gain-kind.txt is a percent (10..100): how much of the remaining
# distance the cursor covers per sample. pointer-deadband-kind.txt is the
# jitter radius in 1/1000 pixel. gestures-kind.txt = 0 disables Ctrl+wheel
# zoom and two-finger scroll injection.
$pointerGainFile = Join-Path $debugDir 'pointer-gain-kind.txt'
if (Test-Path -LiteralPath $pointerGainFile -PathType Leaf) {
    $pointerGain = (Get-Content -LiteralPath $pointerGainFile -Raw).Trim()
    if ($pointerGain) { $env:OPENSIDECAR_POINTER_GAIN = $pointerGain }
}
$pointerDeadbandFile = Join-Path $debugDir 'pointer-deadband-kind.txt'
if (Test-Path -LiteralPath $pointerDeadbandFile -PathType Leaf) {
    $pointerDeadband = (Get-Content -LiteralPath $pointerDeadbandFile -Raw).Trim()
    if ($pointerDeadband) { $env:OPENSIDECAR_POINTER_DEADBAND = $pointerDeadband }
}
$gesturesFile = Join-Path $debugDir 'gestures-kind.txt'
if (Test-Path -LiteralPath $gesturesFile -PathType Leaf) {
    $gesturesKind = (Get-Content -LiteralPath $gesturesFile -Raw).Trim()
    if ($gesturesKind) { $env:OPENSIDECAR_HIDRELAY_GESTURES = $gesturesKind }
}
# Optional stream frame rate (5..60). The probe derives the keyframe spacing
# from it (0.5 s) and uses 1000/fps as the capture budget.
$fpsFile = Join-Path $debugDir 'avc-fps-kind.txt'
if (Test-Path -LiteralPath $fpsFile -PathType Leaf) {
    $fpsValue = (Get-Content -LiteralPath $fpsFile -Raw).Trim()
    if ($fpsValue) {
        $env:OPENSIDECAR_AVC_FPS = $fpsValue
    }
}
# Optional keyframe interval in frames (1..120). The default is 0.5 s worth.
$gopFile = Join-Path $debugDir 'avc-gop-kind.txt'
if (Test-Path -LiteralPath $gopFile -PathType Leaf) {
    $gopValue = (Get-Content -LiteralPath $gopFile -Raw).Trim()
    if ($gopValue) {
        $env:OPENSIDECAR_AVC_GOP = $gopValue
    }
}
# Optional RTCP sender-report interval in seconds (1..120; default 1).
# The receiver timed out after 3.09 seconds. Allow a missed report.
$env:OPENSIDECAR_RTCP_INTERVAL_SEC = '1'
$rtcpFile = Join-Path $debugDir 'rtcp-interval-kind.txt'
if (Test-Path -LiteralPath $rtcpFile -PathType Leaf) {
    $rtcpValue = (Get-Content -LiteralPath $rtcpFile -Raw).Trim()
    if ($rtcpValue) {
        $env:OPENSIDECAR_RTCP_INTERVAL_SEC = $rtcpValue
    }
}

# Snapdragon does not provide NVIDIA NVENC. Also migrate saved x64 profiles
# when launching directly from Task Scheduler without opening the UI first.
if ($arm64) {
    if ($env:OPENSIDECAR_AVC_ENCODER -notin 'auto','hardware','ffmpeg') {
        $env:OPENSIDECAR_AVC_ENCODER = 'auto'
    }
    if (!$env:OPENSIDECAR_AVC_BITRATE) { $env:OPENSIDECAR_AVC_BITRATE = '12000000' }
    if (!$env:OPENSIDECAR_AVC_FPS) { $env:OPENSIDECAR_AVC_FPS = '30' }
}
$env:OPENSIDECAR_GPU_CAPTURE = if ($Gpu) { '1' } else { '0' }
if ($Gpu) {
    if ($savedProfile -and !$PSBoundParameters.ContainsKey('GpuFps') -and
        $env:OPENSIDECAR_AVC_FPS -in '30','50','60') {
        $GpuFps = $env:OPENSIDECAR_AVC_FPS
    }
    $env:OPENSIDECAR_AVC_ENCODER = 'nvenc'
    $env:OPENSIDECAR_AVC_SOURCE = 'desktop'
    $env:OPENSIDECAR_AVC_GEOMETRY = 'answer'
    $env:OPENSIDECAR_AVC_PIPE_SOURCE = '1'
    $env:OPENSIDECAR_AVC_MONITOR = 'auto'
    $env:OPENSIDECAR_AVC_FPS = $GpuFps
    $env:OPENSIDECAR_AVC_GOP = '1'
    if (!$savedProfile -or !$env:OPENSIDECAR_AVC_BITRATE) {
        $env:OPENSIDECAR_AVC_BITRATE = if ($GpuFps -eq '30') { '36000000' } else { '40000000' }
    }
    Write-Host "GPU target $GpuFps FPS, $env:OPENSIDECAR_AVC_BITRATE bits/s"
}
try {
    Start-Transcript -LiteralPath $transcriptPath -Force | Out-Null
    Assert-OpenSidecarBinaryPlatform -Path $target -Platform $platform
    # Missing setup cannot recover by cycling USB. Check once before the
    # connection loop, including when the scheduled task bypasses the UI.
    $inputs = Get-SidecarSessionInputs -RepoRoot $repoRoot
    if ($inputs.Error) {
        $status.Error = $inputs.Error
        throw $status.Error
    }
    $status.Error = 'Could not validate the display profile.'
    & $target --validate-sidecar-display-init-profile $inputs.DisplayProfilePath 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw $status.Error }
    $status.Error = $null
    if ($arm64 -and !$env:OPENSIDECAR_AVC_REPLAY) {
        $videoCheck = Join-Path $PSScriptRoot 'test-video-encoder.ps1'
        $env:OPENSIDECAR_FFMPEG_PATH = & $videoCheck -ResolveOnly
        # Fixed profiles can be checked before USB setup. Native and Answer
        # require the monitor or receiver size, so the probe checks them later.
        if ($env:OPENSIDECAR_AVC_GEOMETRY -match '^(\d+)x(\d+)$') {
            $videoArgs = @{
                Width = [int]$Matches[1]
                Height = [int]$Matches[2]
                Mode = if ($env:OPENSIDECAR_AVC_ENCODER -eq 'ffmpeg') { 'Software' } else { $env:OPENSIDECAR_AVC_ENCODER }
                Fps = [int]$env:OPENSIDECAR_AVC_FPS
                Bitrate = [int]$env:OPENSIDECAR_AVC_BITRATE
                Gop = [int]$env:OPENSIDECAR_AVC_GOP
                ProbePath = $target
            }
            $video = & $videoCheck @videoArgs
            $env:OPENSIDECAR_AVC_ENCODER = if ($video.encoder -eq 'h264_mf') { 'ffmpeg-mf' } else { 'ffmpeg' }
            Write-Host "Checked $($video.encoder) at $($video.width) x $($video.height), $($video.fps) FPS."
        }
    }
    Invoke-SidecarConnectionLoop -StopPath $stopPath -StopOnAdmissionFailure:$inputs.UseEnrolledPairing -Publish {
        param($phase, $attempt)
        $status.Phase = $phase
        $status.Attempt = $attempt
        $status | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statusPath -Encoding UTF8
    } -Prepare {
        param($requested)
        & (Join-Path $PSScriptRoot 'prepare-pairverify-usb-mode.ps1') -ModeRequested $requested
    } -Connect {
        param($sessionState)
        & (Join-Path $PSScriptRoot 'run-first-frame-rdlink-discovery.ps1') -ActivateBothNcm -StartNotificationProxy -StartAfc -RelayDisplay -SessionState $sessionState
    }
    $status.ExitCode = 0
}
catch {
    $status.ExitCode = 1
    $status.Error = if ($status.Error) { $status.Error }
    elseif ($inputs.UseEnrolledPairing -and $status.Phase -eq 'Connecting') {
        'The direct iPad session did not start. Check the USB report.'
    }
    elseif ($arm64 -and $status.Phase -eq 'Starting') {
        'Startup check failed. Run scripts/test-video-encoder.ps1 and check the transcript.'
    } else { 'Session runner failed.' }
    Write-Warning $status.Error
}
finally {
    try { Stop-Transcript | Out-Null } catch {}
    $status.Phase = 'Stopped'
    $status.Finished = (Get-Date).ToString('o')
    $status | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statusPath -Encoding UTF8
}
} finally {
    $owner.Dispose()
    Remove-Item Env:OPENSIDECAR_SESSION_UUID -ErrorAction SilentlyContinue
    Remove-Item Env:OPENSIDECAR_RELAY_CHANNEL -ErrorAction SilentlyContinue
}

if ($status.ExitCode -ne 0) {
    exit $status.ExitCode
}
