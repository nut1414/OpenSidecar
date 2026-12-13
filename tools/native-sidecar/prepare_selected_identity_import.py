"""Bind an authorized encrypted selection to current Windows USB inventory.

No USB mode changes or authentication packets. Never prints identity values.
"""
import argparse
import base64
import json
from pathlib import Path
import socket
import subprocess

from credential_target_probe import measured_target
from usbmux_probe import HOST, PORT, mux_request, base
from package_cloned_identity import dpapi_unprotect, package_operator_credential


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selected-bundle', required=True, type=Path)
    parser.add_argument('--output-directory', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.output_directory.exists():
            raise ValueError('Fresh output directory required')
        # Capture raw PnP identifiers privately, never through a tool's output.
        command = r"""$ErrorActionPreference='Stop'
$d=@(Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\[0-9a-f-]{16,40}$'})
if($d.Count -ne 1){exit 2}
$s=(Get-PnpDeviceProperty -InstanceId $d[0].InstanceId -KeyName DEVPKEY_Device_Service).Data
$p=(Get-PnpDeviceProperty -InstanceId $d[0].InstanceId -KeyName DEVPKEY_Device_ProblemCode).Data
if($s -ne 'usbccgp' -or $p -ne 0){exit 3}
ConvertTo-Json -InputObject $d[0].InstanceId -Compress
"""
        result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', command],
                                capture_output=True, timeout=30)
        if result.returncode:
            print(json.dumps({'status': 'usb_inventory_not_ready' if result.returncode in (2, 3)
                              else 'usb_inventory_query_failed', 'inventory_exit': result.returncode}))
            return 2
        instance = json.loads(result.stdout.decode('utf-8-sig'))
        with socket.create_connection((HOST, PORT), 5) as mux:
            devices = mux_request(mux, 1, base('ListDevices')).get('DeviceList')
        target = measured_target(instance, devices)
        if not 0 < args.selected_bundle.stat().st_size <= 1048576:
            raise ValueError('Bundle size rejected')
        selected = json.loads(dpapi_unprotect(args.selected_bundle.read_bytes()))
        if selected.get('version') != 1 or selected.get('phase') != 'selected_mac_identity' or \
                selected.get('selection_source') != 'SidecarDisplayManager.connectedDevices':
            raise ValueError('Expected explicit connected-device selection')
        keys = {key: base64.b64decode(selected[key], validate=True)
                for key in ('host_private_seed', 'host_public_key', 'peer_public_key')}
        args.output_directory.mkdir(parents=False, exist_ok=False)
        package_operator_credential(target['usb_binding'], selected['host_identifier'],
            keys['host_private_seed'], keys['host_public_key'], selected['peer_identifier'],
            keys['peer_public_key'], args.output_directory / 'identity.dpapi')
        with (args.output_directory / 'target.json').open('x', encoding='utf-8') as output:
            json.dump(target, output)
        print(json.dumps({'status': 'import_prepared', 'usb_inventory_cross_checked': True,
                          'active_protocol_requests_sent': False, 'sidecar_admitted': False}))
        return 0
    except Exception:
        print(json.dumps({'status': 'import_preparation_failed', 'sidecar_admitted': False}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
