#!/bin/sh
# Run in the macOS guest. Read-only baseline; no Apple-account or pairing data.
# Redirect output to a file outside Git before/after connecting the iPad.
if [ "$(uname -s)" != Darwin ]; then
    echo 'This collector must run inside the macOS guest.' >&2
    exit 2
fi
section() { printf '\n[%s]\n' "$1"; }
section time
date -u '+%Y-%m-%dT%H:%M:%SZ'
section version
sw_vers
section graphics
system_profiler SPDisplaysDataType
section services
launchctl list | grep -Ei 'sidecar|rapport' || true
section usb
# Whitelist USB properties; omit serials, instance paths and pairing records.
ioreg -p IOUSB -l -w 0 | grep -E '"(idVendor|idProduct|USB Product Name|USB Vendor Name|bDeviceClass|bDeviceProtocol|bDeviceSubClass)"' || true
section interfaces
networksetup -listallhardwareports | grep -E '^(Hardware Port|Device):' || true
section recent_sidecar_logs
# macOS retains its normal private-field redaction. Keep the bounded report local.
log show --last 3m --style compact --info \
    --predicate 'process == "SidecarRelay" OR process == "SidecarDisplayAgent" OR process == "rapportd"' \
    2>&1 | tail -n 120
