"""Summarize named service starts relative to RDLink discovery on the lab Mac."""
import datetime
import json
import re
import subprocess
import sys


SERVICES = ("com.apple.mobile.notification_proxy", "com.apple.mobileactivationd",
            "com.apple.mobile.house_arrest", "com.apple.mobile.installation_proxy",
            "com.apple.afc", "com.apple.atc")
START = re.compile(r"StartService|start(?:ing|ed)?\s+service", re.I)


def summarize(events):
    found = None
    starts = []
    connects = []
    mentions = []
    for event in events:
        message = event.get("eventMessage") or ""
        process = (event.get("processImagePath") or "").rsplit("/", 1)[-1]
        is_found = process == "rapportd" and "RDLink: Found" in message
        is_connect = "usbmuxconnectbyport" in message.lower()
        is_start = START.search(message)
        labels = [s for s in SERVICES if re.search(r"(?<![\w.-])" + re.escape(s) + r"(?![\w.-])", message)]
        if not (is_found or is_connect or is_start or labels):
            continue
        stamp = datetime.datetime.strptime(event["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z")
        if is_found:
            found = min(found, stamp) if found else stamp
        if is_connect:
            connects.append(stamp)
        mentions.extend((stamp, label) for label in labels)
        if is_start:
            starts.append((stamp, labels))
    before = [(stamp, labels) for stamp, labels in starts if found and stamp < found]
    return {"rdlink_found_marker": found is not None, "service_start_markers": len(starts),
            "connect_markers_before": sum(t < found for t in connects) if found else None,
            "service_mentions_before": sorted({label for t, label in mentions if found and t < found}),
            "unclassified_before": sum(not labels for _, labels in before),
            "named_before": [{"service": label, "ms_before_found": round((found-stamp).total_seconds()*1000)}
                             for stamp, labels in sorted(before) for label in labels]}


def compare_ports(events):
    starts, connects, discoveries = [], [], []
    for event in events:
        message = event.get("eventMessage") or ""
        process = (event.get("processImagePath") or "").rsplit("/", 1)[-1]
        stamp = event.get("timestamp", "")
        if process == "rapportd" and "RDLink: Found" in message:
            discoveries.append(stamp)
        tokens = re.findall(r"(?i)\bport\s*(?:[:=]\s*|\s+)(0x[0-9a-f]{1,4}|[0-9]{1,5})(?![\w.])", message)
        ports = {int(t, 16 if t.lower().startswith("0x") else 10) for t in tokens}
        if len(ports) != 1:
            continue
        port = ports.pop()
        if not 0 < port <= 65535:
            continue
        if "usbmuxconnectbyport" in message.lower():
            connects.append((stamp, port))
        if START.search(message):
            for name in SERVICES:
                if re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", message):
                    starts.append((stamp, port, name))
    cutoff = min(discoveries) if discoveries else ""
    connects = [(t, p) for t, p in connects if t < cutoff]
    def swapped(p):
        return ((p & 255) << 8) | (p >> 8)
    return {"found_marker": bool(cutoff), "connect_markers_with_port": len(connects),
            "literal_lockdown": sum(p == 62078 for _, p in connects),
            "swapped_lockdown": sum(swapped(p) == 62078 for _, p in connects),
            "service_comparisons": [
                {"service": name, "same_before": sum(q == p and t < stamp for t, q in connects),
                 "same_after": sum(q == p and t >= stamp for t, q in connects),
                 "swapped_before": sum(swapped(q) == p and t < stamp for t, q in connects),
                 "swapped_after": sum(swapped(q) == p and t >= stamp for t, q in connects)}
                for stamp, p, name in starts if stamp < cutoff]}


def main():
    predicate = 'process IN {"rapportd","usbmuxd","AMPDeviceDiscoveryAgent","AMPDevicesAgent","MobileDeviceUpdater"}'
    command = ["/usr/bin/log", "show", "--start", "2026-12-04 01:08:55", "--end",
               "2026-12-04 01:09:03", "--info", "--debug", "--style", "json",
               "--predicate", predicate]
    try:
        compare = sys.argv[1:] == ["--compare-fresh-ports"]
        if compare:
            command[3] = "2026-12-04 12:37:29"
            command[5] = "2026-12-04 12:37:36"
        result = subprocess.run(command, capture_output=True, check=True, timeout=45)
        events = json.loads(result.stdout)
        print(json.dumps(compare_ports(events) if compare else summarize(events)))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('{"capture_failed":true}')
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
