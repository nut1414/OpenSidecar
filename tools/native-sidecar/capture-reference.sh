#!/bin/sh
# Capture bounded transport evidence on a measured Mac interface/peer only.
# Not run until the user-owned iPad is connected and its actual path is known.
set -u
if [ "$(uname -s)" != Darwin ]; then
    echo 'Run inside the reference Mac.' >&2
    exit 2
fi
if [ "$#" -ne 2 ]; then
    echo 'Usage: sudo sh capture-reference.sh INTERFACE NUMERIC_PEER_IP' >&2
    exit 2
fi
interface=$1
peer=$2
case "$interface" in ''|*[!a-zA-Z0-9_]*) echo 'Invalid interface' >&2; exit 2;; esac
case "$peer" in ''|*[!0-9a-fA-F.:]*) echo 'Use a numeric peer IP without a zone suffix' >&2; exit 2;; esac
if [ "$(id -u)" -ne 0 ]; then
    echo 'Packet capture needs administrator rights inside the Mac.' >&2
    exit 2
fi
ifconfig "$interface" >/dev/null || exit 2
umask 077
directory=$(mktemp -d /tmp/opensidecar-capture.XXXXXX) || exit 2
output="$directory/transport.pcap"
# Header-oriented capture, not a full media/OPACK payload recording.
tcpdump -nn -i "$interface" -s 192 -c 5000 -w "$output" "host $peer" &
capture_pid=$!
(sleep 45; kill -INT "$capture_pid" 2>/dev/null || true) &
timer_pid=$!
trap 'kill -INT "$capture_pid" 2>/dev/null || true' INT TERM
wait "$capture_pid"
result=$?
kill "$timer_pid" 2>/dev/null || true
wait "$timer_pid" 2>/dev/null || true
trap - INT TERM
case "${SUDO_UID:-}" in
    ''|*[!0-9]*) ;;
    *) chown "$SUDO_UID" "$directory" "$output";;
esac
printf 'capture_exit=%s\nfile=%s\n' "$result" "$output"
exit "$result"
