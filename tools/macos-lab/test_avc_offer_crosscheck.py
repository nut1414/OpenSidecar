"""Log-free regression tests for the AVC-offer cross-check helpers."""
import json
import os
import plistlib
import tempfile
import unittest

import avc_offer_crosscheck as x


class ClonePort(unittest.TestCase):
    def test_clone_bplist_roundtrips_to_expected_dict(self):
        blob = bytes(range(40))
        call = '8E04CFD2-AB01-4DEE-86F7-04D05DBB3DD1'
        endpoint = bytes.fromhex('080010011a034d6163')  # tiny endpoint protobuf
        out = x.clone_build_avc_bplist(blob, call, endpoint)
        d = plistlib.loads(out)
        self.assertEqual(set(d), {
            'avcMediaStreamNegotiatorMediaBlob', 'avcMediaStreamNegotiatorMode',
            'avcMediaStreamOptionCallID', 'avcMediaStreamOptionRemoteEndpointInfo'})
        self.assertEqual(d['avcMediaStreamNegotiatorMode'], 1)
        self.assertEqual(d['avcMediaStreamOptionCallID'], call)
        self.assertEqual(d['avcMediaStreamNegotiatorMediaBlob'], blob)
        self.assertEqual(d['avcMediaStreamOptionRemoteEndpointInfo'], endpoint)

    def test_remote_endpoint_info_protobuf(self):
        rei = bytes.fromhex(
            '080010011a0e4d6163426f6f6b50726f31362c31220631342e312e302a06323241343030')
        fields = x.pb_fields(rei)
        self.assertEqual(fields[0], (1, 'varint', 0))
        self.assertEqual(fields[1], (2, 'varint', 1))
        self.assertEqual(fields[2][2], b'MacBookPro16,1')
        self.assertEqual(fields[3][2], b'14.1.0')
        self.assertEqual(fields[4][2], b'22A400')


class CaptureLogTests(unittest.TestCase):
    def test_reads_bare_and_marker_prefixed_capture_lines(self):
        payload = bytes.fromhex('deadbeef')
        row = {"event": "bytes_message", "fields": ["#1=d2:0102", "#2=d4:" + payload.hex()]}
        other = {"event": "bytes_capture_ready"}
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'mac-only.log')
            with open(path, 'w', encoding='utf-8') as stream:
                stream.write('OS2_BYTES ' + json.dumps(row) + '\n')
                stream.write('lldb noise that is not JSON\n')
                stream.write(json.dumps(other) + '\n')
            self.assertEqual(x.load_dinit_body(path), payload)

            path2 = os.path.join(directory, 'sanitized.log')
            with open(path2, 'w', encoding='utf-8') as stream:
                stream.write(json.dumps(row) + '\n')
            self.assertEqual(x.load_dinit_body(path2), payload)


if __name__ == '__main__':
    unittest.main()
