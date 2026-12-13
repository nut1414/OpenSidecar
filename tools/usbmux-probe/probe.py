"""Read-only Windows usbmux ListDevices diagnostic; Python standard library only."""
import json
import plistlib
import socket
import struct
import time

HEADER = struct.Struct('<IIII')
MAX_PACKET = 1024 * 1024


class ProtocolError(Exception):
    pass


def receive_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProtocolError('truncated-packet')
        data.extend(chunk)
    return bytes(data)


def list_devices(sock, deadline):
    payload = plistlib.dumps({
        'MessageType': 'ListDevices', 'ClientVersionString': 'OpenSidecarProbe 1',
        'ProgName': 'OpenSidecarProbe', 'kLibUSBMuxVersion': 3,
    })
    sock.settimeout(max(0.001, deadline - time.monotonic()))
    sock.sendall(HEADER.pack(HEADER.size + len(payload), 1, 8, 1) + payload)
    length, version, message, tag = HEADER.unpack(receive_exact(sock, HEADER.size, deadline))
    if not HEADER.size < length <= MAX_PACKET:
        raise ProtocolError('invalid-packet-length')
    if (version, message, tag) != (1, 8, 1):
        raise ProtocolError('unexpected-header')
    raw = receive_exact(sock, length - HEADER.size, deadline)
    try:
        response = plistlib.loads(raw)
    except Exception:
        # Never return parser errors containing raw identifiers or response data.
        raise ProtocolError('invalid-plist') from None
    if not isinstance(response, dict):
        raise ProtocolError('expected-dictionary')
    if response.get('MessageType') == 'Result':
        code = response.get('Number')
        if type(code) is not int:
            raise ProtocolError('invalid-result')
        return {'status': 'backend-result', 'resultCode': code, 'devices': None}
    entries = response.get('DeviceList')
    if not isinstance(entries, list):
        raise ProtocolError('missing-device-list')
    devices = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('Properties'), dict):
            raise ProtocolError('invalid-device-entry')
        props = entry['Properties']
        device_id = entry.get('DeviceID', props.get('DeviceID'))
        if type(device_id) is not int or not 0 <= device_id <= 0xffffffff:
            raise ProtocolError('invalid-device-id')
        connection = props.get('ConnectionType')
        # Allowlist output fields: no serial, UDID, address, owner name or pairing data.
        item = {'deviceId': device_id,
                'connectionType': connection if connection in ('USB', 'Network') else 'UNKNOWN'}
        product = props.get('ProductID')
        if type(product) is int and 0 <= product <= 0xffff:
            item['productId'] = product
        devices.append(item)
    return {'status': 'device-list', 'devices': devices}


def probe(port=27015, timeout=3.0):
    result = {'endpoint': f'127.0.0.1:{port}', 'backendReachable': False,
              'usbmuxProtocol': 'UNKNOWN', 'devices': None,
              'pairing': 'UNKNOWN', 'trust': 'UNKNOWN', 'nativeSidecar': 'UNKNOWN'}
    deadline = time.monotonic() + timeout
    try:
        # Always loopback, regardless of environment variables. No device service connection.
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            result['backendReachable'] = True
            result.update(list_devices(sock, deadline))
            result['usbmuxProtocol'] = 'VALID_RESPONSE'
    except ConnectionRefusedError:
        result['status'] = 'backend-unavailable'
    except TimeoutError:
        result['status'] = 'timeout'
    except ProtocolError as exc:
        result['status'] = 'invalid-response'
        result['reason'] = str(exc)
    except OSError:
        result['status'] = 'transport-error'
    return result


if __name__ == '__main__':
    result = probe()
    print(json.dumps(result))
    # 0 = valid inventory (possibly empty), 2 = prerequisite/query not completed.
    raise SystemExit(0 if result['status'] == 'device-list' else 2)
