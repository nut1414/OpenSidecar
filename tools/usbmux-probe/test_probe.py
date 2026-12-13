import json
import plistlib
import socket
import threading
import time
import unittest

from probe import HEADER, MAX_PACKET, ProtocolError, list_devices, probe


def packet(value):
    body = plistlib.dumps(value)
    return HEADER.pack(16 + len(body), 1, 8, 1) + body


class FragmentedSocket:
    def __init__(self, response):
        self.response = response
        self.sent = b''

    def settimeout(self, seconds):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, count):
        # Simulate arbitrary TCP fragmentation, including the 16-byte header.
        data, self.response = self.response[:min(count, 3)], self.response[min(count, 3):]
        return data


class ProbeTests(unittest.TestCase):
    def parse(self, data):
        return list_devices(FragmentedSocket(data), time.monotonic() + 1)

    def test_fragmentation_and_redaction(self):
        sock = FragmentedSocket(packet({'DeviceList': [{'DeviceID': 7, 'Properties': {
            'ConnectionType': 'USB', 'ProductID': 4779, 'SerialNumber': 'SECRET_SERIAL',
            'PairRecordData': b'SECRET_KEY', 'DeviceName': 'SECRET_OWNER'}}]}))
        result = list_devices(sock, time.monotonic() + 1)
        self.assertEqual(result['devices'], [{'deviceId': 7, 'connectionType': 'USB', 'productId': 4779}])
        self.assertNotIn('SECRET', json.dumps(result))
        length, version, message, tag = HEADER.unpack(sock.sent[:16])
        self.assertEqual((length, version, message, tag), (len(sock.sent), 1, 8, 1))
        self.assertEqual(plistlib.loads(sock.sent[16:])['MessageType'], 'ListDevices')

    def test_empty_list_is_valid(self):
        self.assertEqual(self.parse(packet({'DeviceList': []}))['devices'], [])

    def test_backend_result_is_not_inventory(self):
        result = self.parse(packet({'MessageType': 'Result', 'Number': 1}))
        self.assertEqual(result['status'], 'backend-result')
        self.assertIsNone(result['devices'])

    def test_rejects_bad_packets(self):
        cases = [b'', HEADER.pack(MAX_PACKET + 1, 1, 8, 1),
                 HEADER.pack(16, 1, 8, 1), HEADER.pack(20, 1, 8, 99) + b'xxxx',
                 HEADER.pack(20, 1, 8, 1) + b'xxxx', packet({'Other': []}),
                 packet({'DeviceList': [False]}), packet({'DeviceList': [{'Properties': {}}]})]
        for data in cases:
            with self.subTest(data=data), self.assertRaises(ProtocolError):
                self.parse(data)

    def test_expired_deadline(self):
        with self.assertRaises(TimeoutError):
            list_devices(FragmentedSocket(packet({'DeviceList': []})), time.monotonic() - 1)

    def test_real_loopback_exchange(self):
        errors = []
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(2)

            def server():
                try:
                    with listener.accept()[0] as connection:
                        connection.settimeout(2)
                        header = b''
                        while len(header) < 16:
                            header += connection.recv(16 - len(header))
                        size = HEADER.unpack(header)[0] - 16
                        body = b''
                        while len(body) < size:
                            body += connection.recv(size - len(body))
                        self.assertEqual(plistlib.loads(body)['MessageType'], 'ListDevices')
                        connection.sendall(packet({'DeviceList': []}))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=server, daemon=True)
            thread.start()
            result = probe(listener.getsockname()[1])
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors)
            self.assertEqual(result['status'], 'device-list')
            self.assertEqual(result['usbmuxProtocol'], 'VALID_RESPONSE')
            self.assertEqual(result['nativeSidecar'], 'UNKNOWN')


if __name__ == '__main__':
    unittest.main()
