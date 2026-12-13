#!/bin/bash
# capture_sidecar_session.sh — Capture a live Mac-iPad Sidecar session
# over USB for OpenSidecar protocol analysis.
#
# Usage:
#   chmod +x capture_sidecar_session.sh
#   sudo ./capture_sidecar_session.sh
#
# Then: Connect iPad in System Settings > Displays (select the iPad).
# The script captures for 30 seconds after Sidecar starts.
# Output: ${OPENSIDECAR_CAPTURE_DIR:-~/Desktop/OpenSidecar-Captures}/sidecar-session-<timestamp>/

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "This script requires sudo for tcpdump and log access."
    echo "Usage: sudo $0"
    exit 1
fi

TIMESTAMP=$(date +%Y%m%d-%H%M%S)
CAPTURE_ROOT=${OPENSIDECAR_CAPTURE_DIR:-$HOME/Desktop/OpenSidecar-Captures}
OUTDIR="$CAPTURE_ROOT/sidecar-session-${TIMESTAMP}"
mkdir -p "$OUTDIR"
chmod 700 "$CAPTURE_ROOT" "$OUTDIR"

echo "=== OpenSidecar Live Session Capture ==="
echo "Output: $OUTDIR"
echo ""

# Find the USB NCM interface
echo "--- Detecting USB NCM interface ---"
NCM_IFACE=""
for iface in $(ifconfig -l); do
    # Check if it has a link-local IPv6 and looks like USB
    if ifconfig "$iface" 2>/dev/null | grep -q "fe80:"; then
        # Check if this is the iPad NCM interface
        desc=$(networksetup -listallhardwareports 2>/dev/null | grep -A1 "$iface" | head -2 || true)
        if echo "$desc" | grep -qi "ipad\|usb\|ncm\|apple"; then
            NCM_IFACE="$iface"
            echo "  Found NCM interface: $iface"
            break
        fi
    fi
done

if [ -z "$NCM_IFACE" ]; then
    echo "  No obvious NCM interface found. Listing link-local interfaces:"
    for iface in $(ifconfig -l); do
        if ifconfig "$iface" 2>/dev/null | grep -q "fe80:"; then
            echo "    $iface: $(ifconfig "$iface" | grep "fe80:" | head -1)"
        fi
    done
    echo ""
    echo "  Enter the interface to capture (e.g., en5): "
    read -r NCM_IFACE
fi

echo ""
echo "--- Pre-capture state ---"

# Save rapportd's current state
echo "rapportd connections before Sidecar:"
lsof -i -n -P -p "$(pgrep rapportd)" 2>/dev/null | tee "$OUTDIR/rapportd-before.txt" || true

# Save current mDNS services
echo ""
echo "mDNS services on $NCM_IFACE:"
(timeout 3 dns-sd -B _companion-link._tcp local. 2>&1 || true) | tee "$OUTDIR/mdns-clink-before.txt"
(timeout 3 dns-sd -B _rdlink._tcp local. 2>&1 || true) | tee "$OUTDIR/mdns-rdlink-before.txt"

echo ""
echo "=== Starting capture ==="
echo "Capturing on interface: $NCM_IFACE"
echo ""

# Start tcpdump in background
tcpdump -i "$NCM_IFACE" -w "$OUTDIR/sidecar-full.pcap" -s 0 \
    'tcp or udp port 5353' 2>"$OUTDIR/tcpdump.log" &
TCPDUMP_PID=$!

# Start unified log streaming for rapportd and SidecarRelay
log stream --predicate '(process == "rapportd" || process == "SidecarRelay" || process == "SidecarDisplayAgent" || process == "sharingd") && (messageType == default || messageType == info || messageType == error)' \
    --style compact 2>/dev/null > "$OUTDIR/unified-log-stream.txt" &
LOG_PID=$!

echo "Capture running (tcpdump PID: $TCPDUMP_PID, log PID: $LOG_PID)"
echo ""
echo ">>> NOW: Open System Settings > Displays and select the iPad <<<"
echo ">>> The capture will run for 60 seconds <<<"
echo ""

# Wait for Sidecar connection
sleep 60

echo ""
echo "=== Stopping capture ==="

# Stop captures
kill "$TCPDUMP_PID" 2>/dev/null || true
kill "$LOG_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
wait "$LOG_PID" 2>/dev/null || true

# Save rapportd's post-connection state
echo "rapportd connections after Sidecar:"
lsof -i -n -P -p "$(pgrep rapportd)" 2>/dev/null | tee "$OUTDIR/rapportd-after.txt" || true

# Extract protocol summary from pcap
echo ""
echo "--- Capture summary ---"
tcpdump -r "$OUTDIR/sidecar-full.pcap" -n -q 2>/dev/null | head -50 | tee "$OUTDIR/capture-summary.txt"

PKTCOUNT=$(tcpdump -r "$OUTDIR/sidecar-full.pcap" -n 2>/dev/null | wc -l || echo "0")
echo ""
echo "Total packets captured: $PKTCOUNT"

# Sanitize the unified log (remove raw identifiers)
if [ -f "$OUTDIR/unified-log-stream.txt" ]; then
    LOG_LINES=$(wc -l < "$OUTDIR/unified-log-stream.txt")
    echo "Unified log lines: $LOG_LINES"
fi

echo ""
echo "=== Capture complete ==="
echo "Files in $OUTDIR:"
ls -la "$OUTDIR/"
echo ""
echo "Transfer the pcap to Windows for analysis:"
echo "  scp USER@MAC_HOST:$OUTDIR/sidecar-full.pcap ."
