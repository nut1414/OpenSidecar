#!/bin/sh
# Capture a short local UDP slice while the user starts a Sidecar attempt.
# This mode is for discovering the media peer/port when they are not known yet.
set -eu

if [ "$(uname -s)" != Darwin ]; then
    echo 'Run inside the reference Mac.' >&2
    exit 2
fi
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo 'Usage: sudo sh capture-sidecar-attempt.sh INTERFACE SECONDS [OUTPUT_DIRECTORY]' >&2
    exit 2
fi

interface=$1
duration=$2
output_root=${3:-/tmp}
case "$interface" in ''|*[!a-zA-Z0-9_]*) echo 'Invalid interface' >&2; exit 2;; esac
case "$duration" in ''|*[!0-9]*) echo 'Duration must be numeric' >&2; exit 2;; esac
[ "$duration" -ge 1 ] && [ "$duration" -le 45 ] || { echo 'Duration must be 1..45 seconds' >&2; exit 2; }
case "$output_root" in /*) ;; *) echo 'Output directory must be an absolute path' >&2; exit 2;; esac
[ -d "$output_root" ] || { echo 'Output directory must already exist' >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo 'Packet capture needs administrator rights inside the Mac.' >&2; exit 2; }
ifconfig "$interface" >/dev/null

umask 077
directory=$(mktemp -d "$output_root/opensidecar-media.XXXXXX")
output="$directory/media.pcap"
started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
echo "Capturing UDP on $interface for at most $duration seconds / 20,000 packets. Start the Sidecar attempt now."
tcpdump -nn -i "$interface" -s 0 -c 20000 -w "$output" udp &
capture_pid=$!
(sleep "$duration"; kill -INT "$capture_pid" 2>/dev/null || true) &
timer_pid=$!
trap 'kill -INT "$capture_pid" 2>/dev/null || true; kill "$timer_pid" 2>/dev/null || true' INT TERM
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
printf 'capture_exit=%s\nstarted_utc=%s\nfinished_utc=%s\ninterface=%s\nfilter=udp\nfile=%s\nsha256=%s\n' \
    "$result" "$started" "$finished" "$interface" "$output" "$hash"
exit "$result"
