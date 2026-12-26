# Helpers for one attended iPad pairing. All persisted status is nonsecret.
function Get-SurfacePairingOutcome([int]$Code) {
    switch ($Code) {
        0  { return 'Companion verified the pairing and replied to the session request.' }
        2  { return 'The console, runtime or new file paths are unavailable.' }
        4  { return 'The probe could not validate the measured device and local host information.' }
        20 { return 'The Companion service did not establish a pairing session.' }
        21 { return 'The iPad requested a delay. Stop and wait before any further attempt.' }
        22 { return 'The iPad declined pairing after requesting a code.' }
        23 { return 'The iPad declined direct pairing before offering a code.' }
        24 { return 'No pairing code was submitted.' }
        25 { return 'The pairing exchange did not complete after the code prompt.' }
        26 { return 'The pairing exchange stopped before a valid challenge was received.' }
        27 { return 'The new pairing could not be verified. It was not activated.' }
        28 { return 'The iPad verified pairing but the Companion session did not start.' }
        29 { return 'USB communication failed before the iPad offered a code. Check the cable and USB driver.' }
        30 { return 'The iPad closed the Companion connection before offering a code.' }
        31 { return 'The iPad reset the Companion connection before offering a code.' }
        32 { return 'The pairing request timed out without a full TCP acknowledgement.' }
        33 { return 'The iPad acknowledged the request over TCP, but no complete pairing challenge arrived in time.' }
        default { return 'The pairing probe stopped before confirming a session.' }
    }
}

function Get-SurfacePairingDirectory([string]$Root, [string]$Child) {
    $path = $Root
    foreach ($part in $Child.Split('/')) {
        $path = Join-Path $path $part
        if (!(Test-Path -LiteralPath $path)) { [IO.Directory]::CreateDirectory($path) | Out-Null }
        $dir = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected a regular local pairing directory.'
        }
    }
    return $path
}

function Confirm-SurfacePairing {
    param([hashtable]$Session, [string]$Result, [string]$Destination)
    if ($Session.PairingExitCode -isnot [int] -or $Session.PairingExitCode -ne 0) {
        throw 'Pairing and session confirmation are required.'
    }
    if ($Session.ReleaseExitCode -isnot [int] -or $Session.ReleaseExitCode -ne 0) {
        throw 'USB cleanup must finish before activating pairing.'
    }
    $item = Get-Item -LiteralPath $Result -Force -ErrorAction Stop
    if ($item.PSIsContainer -or !$item.Length -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Missing protected pairing result.'
    }
    # Same directory, no overwrite. The pending file is never a session input.
    [IO.File]::Move($Result, $Destination)
}
