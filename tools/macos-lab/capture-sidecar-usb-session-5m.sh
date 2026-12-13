#!/bin/sh
# Bounded full USB-controller capture for one user-started Sidecar session.
# The raw pcap can contain display data, identity material, and traffic from
# other devices on the same controller. Keep it on the Mac.
set -eu

if [ "$(uname -s)" != Darwin; then
    echo 'Run inside the reference Mac.' >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run in a local Mac Terminal with sudo; do not send the password over SSH.' >&2
    exit 2
fi

interface=XHC20
duration=${1:-300}
output_root=${2:-}
max_packets=130000
minimum_free_kb=41943040 # 40 GiB covers the cap at a 256 KiB maximum snap length.
case "$duration" in ''|*[!0-9]*) echo 'Duration must be numeric.' >&2; exit 2;; esac
[ "$duration" -ge 1 ] && [ "$duration" -le 300 ] || {
    echo 'Duration must be 1..300 seconds.' >&2
    exit 2
}
[ -n "$output_root" ] || {
    echo 'Usage: sudo sh capture-sidecar-usb-session-5m.sh [seconds 1..300] ABSOLUTE_EXISTING_REPORT_DIRECTORY' >&2
    exit 2
}
case "$output_root" in /*) ;; *) echo 'Output directory must be an absolute path.' >&2; exit 2;; esac
[ -d "$output_root" ] || { echo 'Report directory does not exist.' >&2; exit 2; }
available_kb=$(df -Pk "$output_root" | awk 'END { print $4 }')
case "$available_kb" in ''|*[!0-9]*) echo 'Could not determine free space.' >&2; exit 2;; esac
[ "$available_kb" -ge "$minimum_free_kb" ] || {
    echo 'At least 40 GiB free space is required for the bounded full-snap capture.' >&2
    exit 2
}

# XHC20 is not exposed until enabled on this Mac. Restore its prior up/down
# state on every handled exit path.
restore_interface=0
capture_pid=
timer_pid=
directory=
if ifconfig "$interface" >/dev/null 2>&1; then
    if ifconfig "$interface" | sed -n '1p' | grep -Eq '<[^>]*UP'; then
        restore_interface=0
    else
        restore_interface=1
    fi
else
    restore_interface=1
fi

cleanup() {
    status=$?
    trap - 0 HUP INT TERM
    if [ -n "$timer_pid" ]; then
        kill "$timer_pid" 2>/dev/null || true
        wait "$timer_pid" 2>/dev/null || true
    fi
    if [ -n "$capture_pid" ]; then
        kill -INT "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" 2>/dev/null || true
    fi
    if [ "$restore_interface" -eq 1 ]; then
        ifconfig "$interface" down >/dev/null 2>&1 || true
    fi
    exit "$status"
}
trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$restore_interface" -eq 1 ]; then
    ifconfig "$interface" up || {
        echo 'Could not enable the mapped USB controller interface; no capture started.' >&2
        exit 3
    }
fi
if ! tcpdump -D 2>/dev/null | grep -E "[0-9]+\.$interface([[:space:]]|$)" >/dev/null; then
    echo 'XHC20 did not appear in tcpdump interface inventory; no capture started.' >&2
    exit 4
fi

umask 077
directory=$(mktemp -d "$output_root/opensidecar-usb-session.XXXXXX")
output="$directory/usb.pcap"
started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
echo "Capturing all USB-controller traffic on $interface for at most $duration seconds or $max_packets packets. Start the Sidecar reconnect now."

# No USB filter: capture the entire mapped host controller, not one endpoint.
# Full snap length is required to inspect protocol data; the pcap stays private.
tcpdump -nn -i "$interface" -s 0 -c "$max_packets" -w "$output" 2>"$directory/tcpdump-status.txt" &
capture_pid=$!
/usr/bin/perl -e 'my ($seconds, $pid, $marker) = @ARGV; sleep($seconds); if (open my $fh, ">", $marker) { close $fh; kill "INT", $pid; }' \
    "$duration" "$capture_pid" "$directory/duration-limit-reached" &
timer_pid=$!
trap 'kill -INT "$capture_pid" 2>/dev/null || true; kill "$timer_pid" 2>/dev/null || true; exit 130' INT
trap 'kill -INT "$capture_pid" 2>/dev/null || true; kill "$timer_pid" 2>/dev/null || true; exit 143' TERM
result=0
wait "$capture_pid" || result=$?
capture_pid=
kill "$timer_pid" 2>/dev/null || true
wait "$timer_pid" 2>/dev/null || true
timer_pid=
trap - INT TERM
finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

if [ -f "$directory/duration-limit-reached" ]; then
    stop_reason=duration_limit
elif [ "$result" -eq 0 ]; then
    stop_reason=packet_limit_or_capture_exit
else
    stop_reason=capture_error
fi
if [ -f "$output" ]; then
    hash=$(shasum -a 256 "$output" | awk '{print $1}')
    bytes=$(stat -f '%z' "$output")
else
    hash=none
    bytes=0
fi
case "${SUDO_UID:-}" in
    ''|*[!0-9]*) ;;
    *) chown "$SUDO_UID" "$directory" "$output" 2>/dev/null || true;;
esac
printf 'capture_exit=%s\nstop_reason=%s\nstarted_utc=%s\nfinished_utc=%s\ninterface=%s\nfilter=none_usb_controller\npacket_limit=%s\ntime_limit_seconds=%s\nbytes=%s\nfile=%s\nsha256=%s\n' \
    "$result" "$stop_reason" "$started" "$finished" "$interface" \
    "$max_packets" "$duration" "$bytes" "$output" "$hash"
exit "$result"
