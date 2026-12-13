#!/bin/sh
# Read-only inspection of the installed Mac sender, before an iPad is available.
# No account, keychain, pairing records or unsupported defaults are accessed.
if [ "$(uname -s)" != Darwin ]; then
    echo 'Run this inside the macOS guest.' >&2
    exit 2
fi
section() { printf '\n[%s]\n' "$1"; }
section version
date -u '+%Y-%m-%dT%H:%M:%SZ'
sw_vers
section model
sysctl -n hw.model
section launch_configuration
for file in /System/Library/LaunchAgents/*[Ss]idecar* /System/Library/LaunchDaemons/*[Ss]idecar*; do
    printf '\n%s\n' "$file"
    if [ -f "$file" ]; then plutil -p "$file"; else echo absent; fi
done
section executable_metadata
for file in /usr/libexec/SidecarRelay /usr/libexec/SidecarDisplayAgent /usr/libexec/rapportd; do
    printf '\n%s\n' "$file"
    if [ ! -f "$file" ]; then echo absent; continue; fi
    shasum -a 256 "$file"
    codesign -d --entitlements - --verbose=2 "$file" 2>&1
done
section sender_symbol_hints
# A bounded whitelist of executable strings, not a trace of any session.
for file in /usr/libexec/SidecarRelay /usr/libexec/SidecarDisplayAgent; do
    printf '\n%s\n' "$file"
    LC_ALL=C grep -aoE 'VT[A-Za-z_]{4,80}|[A-Za-z_]{0,40}(HardwareEncode|HardwareDecode|IsSupported|isSupported|Eligibility|eligibility|Readiness|readiness)[A-Za-z_]{0,60}' "$file" |
        sort -u | head -n 100
done
section video_toolbox_hardware_query
osascript -l JavaScript <<'JXA'
ObjC.import('Foundation');
try {
    ObjC.import('VideoToolbox');
    console.log(JSON.stringify({
        hevcHardwareDecode: $.VTIsHardwareDecodeSupported(0x68766331),
        h264HardwareDecode: $.VTIsHardwareDecodeSupported(0x61766331)
    }));
} catch (error) {
    console.log(JSON.stringify({queryError: String(error)}));
}
JXA
section sidecar_core_local_support
osascript -l JavaScript <<'JXA'
ObjC.import('Foundation');
try {
    var bundle = $.NSBundle.bundleWithPath('/System/Library/PrivateFrameworks/SidecarCore.framework');
    var loaded = Boolean(bundle.load);
    var manager = $.NSClassFromString('SidecarDisplayManager');
    if (!loaded || !manager) throw new Error('SidecarCore bundle/class unavailable');
    console.log(JSON.stringify({
        bundleLoaded: loaded,
        hasSupportSelector: Boolean(manager.respondsToSelector('isSupported')),
        localSupport: Boolean(manager.isSupported)
    }));
} catch (error) {
    console.log(JSON.stringify({localSupportQueryError: String(error)}));
}
JXA
section services
launchctl list | grep -Ei 'sidecar|rapport' || true
