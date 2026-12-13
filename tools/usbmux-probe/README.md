# Read-only usbmux protocol probe

```powershell
python -B tools/usbmux-probe/probe.py
python -B -m unittest discover -s tools/usbmux-probe -v
```

Requires Python 3, standard library only. Uses the Windows backend at
127.0.0.1:27015 and sends one `ListDevices` request. It does not install or start
Apple services, pair devices, request pairing records, connect to device service
ports, or start Sidecar. It ignores remote endpoint environment overrides.

Exit 0 means a valid device list (possibly empty); exit 2 means enumeration was
not completed. `backend-result` includes a backend numeric result, not a device
inventory. `backend-unavailable` means the local connection was refused; it does
not mean the physical iPad is absent. Unknown/unsupported versions and malformed
responses are reported without dumping their payloads. Older backends requiring
the legacy Listen protocol are not supported by this diagnostic.

The whole network exchange has a three-second deadline and a 1 MiB packet cap.
Output contains only numeric device/product IDs and allowlisted connection types;
serial numbers, names, network addresses and pairing secrets are omitted.
Even a successful response leaves pairing, trust and native Sidecar UNKNOWN.

Protocol field references, inspected 2026-10-08:

- [libusbmuxd protocol header](https://github.com/libimobiledevice/libusbmuxd/blob/master/include/usbmuxd-proto.h)
- [libusbmuxd ListDevices and property handling](https://github.com/libimobiledevice/libusbmuxd/blob/master/src/libusbmuxd.c)

This is a small independent diagnostic implementation, not a bundled Apple or
libusbmuxd binary. No Sidecar transport is inferred from the usbmux format.

Validation on the development Windows host: six tests passed, including fragmented
reads, malformed packets, deadline expiry, redaction, and a real loopback fake
backend. The production endpoint returned `backend-unavailable`; no real usbmux
server response or native iPad session has been validated.
