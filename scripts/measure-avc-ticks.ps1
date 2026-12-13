# Compare sender throughput over complete tick intervals in a single probe run.
[CmdletBinding()]
param(
    [string]$Path = (Join-Path $PSScriptRoot '../artifacts/usb-debug/first-frame-current-usb.log.rdlink-verify.out'),
    [ValidateRange(1,3600)][int]$Seconds = 60
)
$previous = $null
$intervals = foreach ($line in Get-Content -LiteralPath $Path) {
    if ($line -notmatch '^\{"avc_tick":true,.*\}$') { continue }
    $tick = ConvertFrom-Json -InputObject $line
    if ($previous) {
        $ms = $tick.elapsed_ms - $previous.elapsed_ms
        $count = $tick.aus - $previous.aus
        if ($ms -le 0 -or $count -lt 0) { throw 'Expected one continuous probe session.' }
        [pscustomobject]@{
            Bucket = [math]::Floor($previous.elapsed_ms / (1000 * $Seconds))
            Start = $previous.elapsed_ms
            End = $tick.elapsed_ms
            Frames = $count
            InUdp = $tick.in_udp - $previous.in_udp
            Bytes = $tick.octets - $previous.octets
            Send = $tick.send_ms * $count
            Age = $tick.age_max_ms
            Gap = $tick.gap_max_ms
            LongGaps = $tick.long_gaps
            PipeMs = $tick.pipe_ms
            Writes = $tick.writes
            WriteTotal = $tick.write_total_ms
            WriteMax = $tick.write_max_ms
            Waits = $tick.waits
            WaitTotal = $tick.wait_total_ms
            WaitMax = $tick.wait_max_ms
            Skips = $tick.skipped
            Retained = $tick.retained
        }
    }
    $previous = $tick
}
if (!$intervals) { throw 'Need two complete avc_tick records.' }
$intervals | Group-Object Bucket | ForEach-Object {
    $rows = $_.Group
    $duration = ($rows[-1].End - $rows[0].Start) / 1000
    $frames = ($rows | Measure-Object Frames -Sum).Sum
    $bytes = ($rows | Measure-Object Bytes -Sum).Sum
    $writeCount = ($rows | Measure-Object Writes -Sum).Sum
    $waitCount = ($rows | Measure-Object Waits -Sum).Sum
    [pscustomobject]@{
        StartSec = [math]::Round($rows[0].Start / 1000, 1)
        EndSec = [math]::Round($rows[-1].End / 1000, 1)
        FPS = [math]::Round($frames / $duration, 2)
        InUdpPerSec = [math]::Round(($rows | Measure-Object InUdp -Sum).Sum / $duration, 1)
        Mbps = [math]::Round($bytes * 8 / $duration / 1e6, 2)
        KBperFrame = if ($frames) { [math]::Round($bytes / $frames / 1000, 1) }
        SendMs = if ($frames) { [math]::Round(($rows | Measure-Object Send -Sum).Sum / $frames, 1) }
        MaxAgeMs = ($rows | Measure-Object Age -Maximum).Maximum
        MaxGapMs = if ($null -ne $rows[0].Gap) { ($rows | Measure-Object Gap -Maximum).Maximum }
        LongGaps = if ($null -ne $rows[0].LongGaps) { ($rows | Measure-Object LongGaps -Sum).Sum }
        AvgPipeMs = if ($null -ne $rows[0].PipeMs) { [math]::Round(($rows | Measure-Object PipeMs -Average).Average, 2) }
        WriteMs = if ($writeCount) { [math]::Round(($rows | Measure-Object WriteTotal -Sum).Sum / $writeCount, 3) }
        MaxWriteMs = if ($writeCount) { ($rows | Measure-Object WriteMax -Maximum).Maximum }
        WaitMs = if ($waitCount) { [math]::Round(($rows | Measure-Object WaitTotal -Sum).Sum / $waitCount, 3) }
        MaxWaitMs = if ($waitCount) { ($rows | Measure-Object WaitMax -Maximum).Maximum }
        Skipped = if ($null -ne $rows[0].Skips) { ($rows | Measure-Object Skips -Sum).Sum }
        Retained = if ($null -ne $rows[0].Retained) { ($rows | Measure-Object Retained -Sum).Sum }
    }
}
