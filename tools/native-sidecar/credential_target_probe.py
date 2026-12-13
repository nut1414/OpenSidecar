"""Bind fresh USB inventory to a PnP target; never reads pairing records/keys."""
import argparse
import hashlib
import json
import re
import socket
import uuid
from pathlib import Path
from usbmux_probe import HOST, PORT, mux_request, base


def measured_target(instance, devices):
    match = re.fullmatch(r'USB\\VID_05AC&PID_12AB\\([0-9a-f-]{16,40})', instance, re.I) if isinstance(instance, str) else None
    if not match or not isinstance(devices, list) or len(devices) > 64:
        raise ValueError('Invalid target inventory')
    targets = [d for d in devices if isinstance(d, dict) and isinstance(d.get('Properties'), dict)
               and d['Properties'].get('ConnectionType') == 'USB'
               and d['Properties'].get('ProductID') == 0x12ab]
    if len(targets) != 1:
        raise ValueError('Ambiguous target inventory')
    serial = targets[0]['Properties'].get('SerialNumber')
    if not isinstance(serial, str) or not re.fullmatch(r'[0-9a-f-]{16,40}', serial, re.I):
        raise ValueError('Invalid target identifier')
    # USB descriptors/PnP and usbmux represent the same hexadecimal UDID with
    # optional dash/case formatting. Do not infer identity from PID alone.
    if match[1].replace('-', '').lower() != serial.replace('-', '').lower():
        raise ValueError('USB and PnP target differ')
    return {'version': 1, 'instance_hash': hashlib.sha256(instance.encode()).hexdigest(),
            'usb_binding': hashlib.sha256(serial.encode()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instance-file', type=Path, required=True)
    args = parser.parse_args()
    artifacts = Path(__file__).resolve().parents[2]/'artifacts/usb-debug'
    try:
        source = args.instance_file.resolve(strict=True)
        if not source.is_relative_to(artifacts.resolve()) or source.stat().st_size > 1024:
            raise ValueError('Target file boundary')
        instance = json.loads(source.read_text(encoding='utf-8-sig'))
        with socket.create_connection((HOST, PORT), 5) as mux:
            devices = mux_request(mux, 1, base('ListDevices')).get('DeviceList')
        target = measured_target(instance, devices)
        path = artifacts/'credential-target.json'
        if path.exists():
            if path.stat().st_size > 4096:
                raise ValueError('Previous target budget')
            previous = artifacts/('credential-target-previous-'+uuid.uuid4().hex+'.json')
            previous.write_bytes(path.read_bytes())
        temporary = artifacts/('credential-target-'+uuid.uuid4().hex+'.tmp')
        temporary.write_text(json.dumps(target), encoding='utf-8')
        temporary.replace(path)
        print(json.dumps({'current_usb_target_verified': True, 'credentials_read': False,
                          'native_session_verified': False}))
        return 0
    except Exception as error:
        print(json.dumps({'current_usb_target_verified': False, 'error_type': type(error).__name__,
                          'native_session_verified': False}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
