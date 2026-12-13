#!/bin/sh
# Enable the mapped USB controller interface, capture a bounded raw USB slice,
# then restore the interface to its previous up/down state.
set -eu

if [ "$(uname -s)" != Darwin ]; then
    echo 'Run inside the reference Mac.' >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run in a local Mac Terminal with sudo; do not send the password over SSH.' >&2
    exit 2
fi

interface=XHC20
duration=${1:-45}
output_root=${2:-${OPENSIDECAR_CAPTURE_DIR:-$HOME/Desktop/OpenSidecar-Captures}}
case "$duration" in ''|*[!0-9]*) echo 'Duration must be numeric.' >&2; exit 2;; esac
[ "$duration" -ge 1 ] && [ "$duration" -le 45 ] || {
    echo 'Duration must be 1..45 seconds.' >&2
    exit 2
}
mkdir -p "$output_root"
chmod 700 "$output_root"
[ -d "$output_root" ] || { echo 'Could not create the capture directory.' >&2; exit 2; }

# XHC20 is not exposed until enabled on this Mac. If it was already up, leave
# it up; otherwise restore it to down on every exit path.
restore_interface=0
capture_pid=
timer_pid=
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
    if [ -n "$capture_pid" ]; then
        kill -INT "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" 2>/dev/null || true
    fi
    if [ -n "$timer_pid" ]; then
        kill "$timer_pid" 2>/dev/null || true
        wait "$timer_pid" 2>/dev/null || true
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
if ! tcpdump -D 2>/dev/null | grep -E "[0-9]+\\.$interface([[:space:]]|$)" >/dev/null; then
    echo 'XHC20 did not appear in tcpdump interface inventory; no capture started.' >&2
    exit 4
fi

umask 077
directory=$(mktemp -d "$output_root/opensidecar-usb.XXXXXX")
output="$directory/usb.pcap"
started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
echo "Capturing raw USB traffic on $interface for at most $duration seconds / 20,000 packets. Start the Sidecar attempt now."

# Deliberately no `udp` filter: XHC20 is a USB bus capture interface, not an
# IP interface. Keep the full USB transfers local in the private Report folder.
tcpdump -nn -i "$interface" -s 0 -c 20000 -w "$output" &
capture_pid=$!
(sleep "$duration"; kill -INT "$capture_pid" 2>/dev/null || true) &
timer_pid=$!
trap 'kill -INT "$capture_pid" 2>/dev/null || true; kill "$timer_pid" 2>/dev/null || true; exit 130' INT
trap 'kill -INT "$capture_pid" 2>/dev/null || true; kill "$timer_pid" 2>/dev/null || true; exit 143' TERM
wait "$capture_pid" || result=$?
result=${result:-0}
kill "$timer_pid" 2>/dev/null || true
wait "$timer_pid" 2>/dev/null || true
trap - INT TERM
finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

case "${SUDO_UID:-}" in
    ''|*[!0-9]*) ;;
    *) chown "$SUDO_UID" "$directory" "$output";;
esac
hash=$(shasum -a 256 "$output" | awk '{print $1}')
bytes=$(stat -f '%z' "$output")
printf 'capture_exit=%s\nstarted_utc=%s\nfinished_utc=%s\ninterface=%s\nfilter=none_usb_bus\nbytes=%s\nfile=%s\nsha256=%s\n' \
    "$result" "$started" "$finished" "$interface" "$bytes" "$output" "$hash"
exit "$result"
