"""Read-only probe of the local Apple usbmux service (Windows: 127.0.0.1:27015).

Sends usbmux plist `ListDevices`, then for each USB device connects to lockdownd
(port 62078) through usbmux and sends `QueryType`, which needs no pairing.
Never pairs, starts services or reads pairing records. Serials are redacted
unless --show-ids is passed.
"""
import argparse
import json
import plistlib
import socket
import struct

HOST, PORT = '127.0.0.1', 27015


def mux_request(sock, tag, payload):
    body = plistlib.dumps(payload)
    sock.sendall(struct.pack('<IIII', 16 + len(body), 1, 8, tag) + body)
    length, version, kind, reply_tag = struct.unpack('<IIII', recv_exact(sock, 16))
    if not 16 <= length <= 1024 * 1024 or (version, kind, reply_tag) != (1, 8, tag):
        raise ValueError('invalid usbmux reply header')
    return plistlib.loads(recv_exact(sock, length - 16))


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError('connection closed')
        data += chunk
    return bytes(data)


def base(message):
    return {'MessageType': message, 'ClientVersionString': 'opensidecar-probe',
            'ProgName': 'opensidecar-probe', 'kLibUSBMuxVersion': 3}


def diagnose_summary():
    """Return bounded, redacted counters to explain why the fixed preflight is empty.

    This deliberately exposes no device IDs, serials, UDIDs, or arbitrary plist
    fields. Unlike --summary, it separates an empty ListDevices reply from a
    USB/property-filter mismatch, while keeping the established preflight schema
    unchanged for callers that consume it.
    """
    result = {'apple_service_available': False, 'device_list_count': 0,
              'usb_connection_count': 0, 'apple_vendor_count': 0,
              'target_product_count': 0, 'invalid_entry_count': 0,
              'lockdown_attempted': False, 'lockdown_result': 'not_attempted'}
    try:
        with socket.create_connection((HOST, PORT), 5) as sock:
            reply = mux_request(sock, 1, base('ListDevices'))
        result['apple_service_available'] = True
        # Missing DeviceList is a malformed service reply, not evidence that the
        # service successfully enumerated zero devices. Preserve that distinction
        # so the operator can tell a publication failure from a protocol error.
        devices = reply.get('DeviceList') if isinstance(reply, dict) else None
        if not isinstance(devices, list) or len(devices) > 64:
            result['lockdown_result'] = 'invalid_device_list'
            return result
        result['device_list_count'] = len(devices)
        candidates = []
        for entry in devices:
            if not isinstance(entry, dict) or not isinstance(entry.get('Properties'), dict):
                result['invalid_entry_count'] += 1
                continue
            props = entry['Properties']
            connection = props.get('ConnectionType')
            if connection == 'USB':
                result['usb_connection_count'] += 1
            # usbmux Properties normally expose ProductID but not VendorID;
            # classify Apple devices using the known iPad product ID as well.
            if (type(props.get('ProductID')) is int and
                    props.get('ProductID') == 0x12ab):
                result['target_product_count'] += 1
                if connection == 'USB':
                    candidates.append(entry)
            if type(props.get('VendorID')) is int and props.get('VendorID') == 0x05ac:
                result['apple_vendor_count'] += 1
        if len(candidates) != 1:
            result['lockdown_result'] = 'no_unique_target_usb_device'
            return result
        device_id = candidates[0].get('DeviceID')
        if type(device_id) is not int or not 0 < device_id <= 0xffffffff:
            result['lockdown_result'] = 'invalid_target_device_id'
            return result
        result['lockdown_attempted'] = True
        try:
            query = lockdown_query_type(device_id)
        except Exception as error:
            result['lockdown_result'] = f'query_error_{type(error).__name__}'
            return result
        if isinstance(query, dict) and query.get('Type') == 'com.apple.mobile.lockdown' and query.get('Request') == 'QueryType' and 'Error' not in query:
            result['lockdown_result'] = 'query_type_verified'
        elif isinstance(query, dict) and 'Error' in query:
            result['lockdown_result'] = 'lockdown_error_reply'
        else:
            result['lockdown_result'] = 'unexpected_query_reply'
        return result
    except Exception as error:
        result['lockdown_result'] = f'list_error_{type(error).__name__}'
        return result


def lockdown_query_type(device_id):
    with socket.create_connection((HOST, PORT), 5) as sock:
        reply = mux_request(sock, 2, {**base('Connect'), 'DeviceID': device_id,
                                      'PortNumber': socket.htons(62078)})
        if reply.get('Number') != 0:
            return {'connect_result': reply.get('Number')}
        body = plistlib.dumps({'Label': 'opensidecar-probe', 'Request': 'QueryType'})
        sock.sendall(struct.pack('>I', len(body)) + body)
        size = struct.unpack('>I', recv_exact(sock, 4))[0]
        if not 0 < size <= 1024 * 1024:
            raise ValueError('invalid lockdown reply length')
        return plistlib.loads(recv_exact(sock, size))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--show-ids', action='store_true')
    parser.add_argument('--summary', action='store_true', help='Fixed redacted JSON for preflight; no device properties')
    parser.add_argument('--diagnose-summary', action='store_true',
                        help='Redacted aggregate counters explaining ListDevices filtering; no device IDs or properties')
    args = parser.parse_args()
    if args.diagnose_summary:
        result = diagnose_summary()
        print(json.dumps(result))
        return 0 if result['lockdown_result'] == 'query_type_verified' else 1
    if args.summary:
        try:
            with socket.create_connection((HOST, PORT), 5) as sock:
                devices = mux_request(sock, 1, base('ListDevices')).get('DeviceList', [])
            if not isinstance(devices, list) or len(devices) > 64:
                raise ValueError('device list exceeds diagnostic limit')
            targets = [entry for entry in devices if isinstance(entry, dict) and
                       isinstance(entry.get('Properties'), dict) and
                       entry['Properties'].get('ConnectionType') == 'USB' and
                       entry['Properties'].get('ProductID') == 0x12ab]
            result = {'apple_service_available': True, 'measured_usb_count': len(targets),
                      'lockdown_type_verified': False, 'native_session_verified': False}
            if len(targets) == 1 and type(targets[0].get('DeviceID')) is int and targets[0]['DeviceID'] > 0:
                reply = lockdown_query_type(targets[0]['DeviceID'])
                result['lockdown_type_verified'] = (isinstance(reply, dict) and
                    reply.get('Type') == 'com.apple.mobile.lockdown' and
                    reply.get('Request') == 'QueryType' and 'Error' not in reply)
        except Exception as error:
            result = {'apple_probe_error_type': type(error).__name__, 'native_session_verified': False}
        print(json.dumps(result))
        return 0 if result.get('lockdown_type_verified') else 1
    with socket.create_connection((HOST, PORT), 5) as sock:
        devices = mux_request(sock, 1, base('ListDevices')).get('DeviceList', [])
    for entry in devices:
        props = dict(entry.get('Properties', {}))
        if not args.show_ids:
            for key in ('SerialNumber', 'UDID', 'USBSerialNumber'):
                if key in props:
                    props[key] = '<redacted>'
        print('device', entry.get('DeviceID'), props)
        if props.get('ConnectionType') == 'USB':
            print('  lockdown QueryType:', lockdown_query_type(entry['DeviceID']))


if __name__ == '__main__':
    raise SystemExit(main())
