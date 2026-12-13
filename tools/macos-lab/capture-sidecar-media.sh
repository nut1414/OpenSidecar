#!/bin/sh
# Capture a short, peer- and UDP-port-scoped Sidecar media slice for offline
# RTP profile analysis. Run only during a user-started Sidecar attempt.
set -eu

if [ "$(uname -s)" != Darwin ]; then
    echo 'Run inside the reference Mac.' >&2
    exit 2
fi
if [ "$#" -ne 4 ]; then
    echo 'Usage: sudo sh capture-sidecar-media.sh INTERFACE NUMERIC_PEER_IP UDP_PORT SECONDS' >&2
    exit 2
fi

interface=$1
peer=$2
port=$3
duration=$4
case "$interface" in ''|*[!a-zA-Z0-9_]*) echo 'Invalid interface' >&2; exit 2;; esac
case "$peer" in ''|*[!0-9a-fA-F.:]*) echo 'Use a numeric peer IP without a zone suffix' >&2; exit 2;; esac
case "$port" in ''|*[!0-9]*) echo 'UDP port must be numeric' >&2; exit 2;; esac
case "$duration" in ''|*[!0-9]*) echo 'Duration must be numeric' >&2; exit 2;; esac
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { echo 'UDP port out of range' >&2; exit 2; }
[ "$duration" -ge 1 ] && [ "$duration" -le 45 ] || { echo 'Duration must be 1..45 seconds' >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo 'Packet capture needs administrator rights inside the Mac.' >&2; exit 2; }
ifconfig "$interface" >/dev/null

umask 077
directory=$(mktemp -d /tmp/opensidecar-media.XXXXXX)
output="$directory/media.pcap"
filter="host $peer and udp port $port"
tcpdump -nn -i "$interface" -s 0 -c 20000 -w "$output" "$filter" &
capture_pid=$!
(sleep "$duration"; kill -INT "$capture_pid" 2>/dev/null || true) &
timer_pid=$!
trap 'kill -INT "$capture_pid" 2>/dev/null || true; kill "$timer_pid" 2>/dev/null || true' INT TERM
wait "$capture_pid" || result=$?
result=${result:-0}
kill "$timer_pid" 2>/dev/null || true
wait "$timer_pid" 2>/dev/null || true
trap - INT TERM

case "${SUDO_UID:-}" in
    ''|*[!0-9]*) ;;
    *) chown "$SUDO_UID" "$directory" "$output";;
esac
hash=$(shasum -a 256 "$output" | awk '{print $1}')
printf 'capture_exit=%s\ninterface=%s\npeer=%s\nudp_port=%s\nfile=%s\nsha256=%s\n' \
    "$result" "$interface" "$peer" "$port" "$output" "$hash"
exit "$result"
