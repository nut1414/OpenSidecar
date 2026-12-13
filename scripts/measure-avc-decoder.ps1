# One trace per run. Count failed frame timestamps once, even if a callback repeats.
[CmdletBinding()]
param(
    [string]$Path = (Join-Path $PSScriptRoot '../artifacts/usb-debug/ipad-ostrace-sanitized.log'),
    [ValidateRange(1,1000000)][int]$ClockHz = 24000,
    [ValidateRange(1,1000)][int]$ClusterGapMs = 60
)
$times = [Collections.Generic.HashSet[long]]::new()
$callbacks = 0
$badSlices = 0
$missingCounts = @{}
$reports = 0
$timeouts = 0
$lastTimeoutGap = $null
$ErrorActionPreference = 'Stop'
$file = [IO.File]::Open((Resolve-Path -LiteralPath $Path).Path, 'Open', 'Read', 'ReadWrite')
$reader = [IO.StreamReader]::new($file)
try {
    while ($null -ne ($line = $reader.ReadLine())) {
        if ($line -match 'VideoDecoder_VTDecompressionCallback.*NULL frame.*RTPTimestamp=(\d+)') {
            [void]$times.Add([long]$Matches[1])
        } elseif ($line -match 'VideoDecoder_VTDecompressionCallback.*Failure status=-12909') {
            $callbacks++
        } elseif ($line -match '_VideoReceiver_SendFIR.*reason=Bad Slice size') {
            $badSlices++
        } elseif ($line -match 'Failed to parse reconstructed packet.*missingMediaPacketsCount=(\d+)') {
            $missingCounts[$Matches[1]]++
        } elseif ($line -match '_VideoReceiver_ProcessVideoRTCPInternal.*VRTCP:') {
            $reports++
        } elseif ($line -match 'Last RTCP packet receive time:([\d.]+) now:([\d.]+)') {
            $lastTimeoutGap = [math]::Round([double]$Matches[2] - [double]$Matches[1], 3)
        } elseif ($line -match 'ContinuityDisplay.*RTCP Timeout') {
            $timeouts++
        }
    }
} finally { $reader.Dispose() }
# A cluster spans nearby failed timestamps. Successful frames can occur within it.
$ordered = @($times | Sort-Object)
$first = 0
$clusters = @(for ($i = 1; $i -le $ordered.Count; $i++) {
    if ($i -eq $ordered.Count -or
        ($ordered[$i] - $ordered[$i-1]) * 1000 -gt $ClusterGapMs * $ClockHz) {
        [pscustomobject]@{
            StartSec = [math]::Round($ordered[$first] / $ClockHz, 3)
            SpanSec = [math]::Round(($ordered[$i-1] - $ordered[$first]) / $ClockHz, 3)
            FailedFrames = $i - $first
        }
        $first = $i
    }
})
[pscustomobject]@{
    NullFrameTimestamps = $ordered.Count
    BadDataCallbacks = $callbacks
    BadSliceRequests = $badSlices
    MissingPacketsHistogram = $missingCounts
    ReceivedReports = $reports
    RtcpTimeouts = $timeouts
    LastTimeoutGapSec = $lastTimeoutGap
    Clusters = $clusters.Count
    Longest = $clusters | Sort-Object SpanSec -Descending | Select-Object -First 1
}
