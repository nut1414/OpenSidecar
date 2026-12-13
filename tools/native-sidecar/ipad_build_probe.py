"""Read only model/OS/build through Apple USB lockdown; never pairs or reads keys."""
import json
import plistlib
import re
import socket
import struct

from usbmux_probe import HOST, PORT, base, mux_request, recv_exact

KEYS = ("ProductType", "ProductVersion", "BuildVersion")


def safe_value(key, reply):
    if (not isinstance(reply, dict) or reply.get("Request") != "GetValue"
            or "Error" in reply):
        return None
    value = reply.get("Value")
    patterns = {
        "ProductType": r"iPad[0-9]{1,3},[0-9]{1,3}",
        "ProductVersion": r"[0-9]{1,2}(?:\.[0-9]{1,2}){1,2}",
        "BuildVersion": r"[0-9]{1,3}[A-Z][0-9]{1,6}[a-z]?",
    }
    return value if (key in patterns and isinstance(value, str)
                     and re.fullmatch(patterns[key], value)) else None


def main():
    result = {"read_only": True, "native_session_verified": False,
              "build_verified": False, "values": {}}
    try:
        with socket.create_connection((HOST, PORT), 5) as sock:
            devices = mux_request(sock, 1, base("ListDevices")).get("DeviceList")
        if not isinstance(devices, list) or len(devices) > 64:
            raise ValueError("Device list shape")
        targets = [entry for entry in devices if isinstance(entry, dict)
                   and isinstance(entry.get("Properties"), dict)
                   and entry["Properties"].get("ConnectionType") == "USB"
                   and entry["Properties"].get("ProductID") == 0x12AB]
        result["measured_usb_count"] = len(targets)
        if len(targets) != 1 or type(targets[0].get("DeviceID")) is not int:
            raise ValueError("Need one expected USB target")
        with socket.create_connection((HOST, PORT), 5) as sock:
            reply = mux_request(sock, 2, {**base("Connect"),
                "DeviceID": targets[0]["DeviceID"], "PortNumber": socket.htons(62078)})
            if reply.get("Number") != 0:
                raise ConnectionError("Lockdown unavailable")
            for key in KEYS:
                body = plistlib.dumps({"Label": "opensidecar-build-probe",
                                       "Request": "GetValue", "Key": key})
                sock.sendall(struct.pack(">I", len(body)) + body)
                size = struct.unpack(">I", recv_exact(sock, 4))[0]
                if not 0 < size <= 1024 * 1024:
                    raise ValueError("Reply size")
                reply = plistlib.loads(recv_exact(sock, size))
                result["values"][key] = safe_value(key, reply)
        result["build_verified"] = all(result["values"].get(key) for key in KEYS)
    except Exception as error:
        result["error_type"] = type(error).__name__
    print(json.dumps(result))
    return 0 if result["build_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
