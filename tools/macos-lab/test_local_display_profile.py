"""Synthetic media offers only. No Mac, device or existing profile is needed."""
import base64
import json
import os
from pathlib import Path
import plistlib
import stat
import tempfile
import unittest
import zlib

from make_display_init_profile import local_profile, write_local_profile


class LocalDisplayProfileTests(unittest.TestCase):
    def setUp(self):
        self.fields = {
            'avcMediaStreamNegotiatorMode': 1,
            'avcMediaStreamNegotiatorMediaBlob': zlib.compress(b'\x08\x01'),
            'avcMediaStreamOptionCallID': '2DF91954-6BA5-4768-9DF4-4C3A414BB628',
            'avcMediaStreamOptionRemoteEndpointInfo': bytes.fromhex('080010011a034d6163'),
        }

    def build(self, **changes):
        raw = plistlib.dumps({**self.fields, **changes}, fmt=plistlib.FMT_BINARY)
        return local_profile(raw, '15.4.1')

    def test_preserves_offer_and_uses_receiver_defaults(self):
        profile = self.build()
        self.assertEqual(set(profile), {'version', 'sidecarVersion', 'avcOfferBase64', 'defaultsOpackBase64'})
        self.assertEqual(profile['version'], 1)
        self.assertEqual(profile['sidecarVersion'], '15.4.1')
        self.assertEqual(base64.b64decode(profile['defaultsOpackBase64']), b'\xe0')
        self.assertEqual(plistlib.loads(base64.b64decode(profile['avcOfferBase64'])), self.fields)

    def test_rejects_other_modes_and_unknown_fields(self):
        for values in ({'avcMediaStreamNegotiatorMode': 0}, {'avcMediaStreamNegotiatorMode': True},
                       {'avcMediaStreamOptionCallID': 'invalid'}, {'extra': b'ignored'},
                       {'avcMediaStreamOptionRemoteEndpointInfo': b''}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.build(**values)

    def test_rejects_corrupt_or_oversized_settings(self):
        good = self.fields['avcMediaStreamNegotiatorMediaBlob']
        for blob in (b'bad', good[:-1], good + b'extra', zlib.compress(b''),
                     zlib.compress(b'x' * (1024 * 1024 + 1))):
            with self.subTest(size=len(blob)), self.assertRaises(ValueError):
                self.build(avcMediaStreamNegotiatorMediaBlob=blob)

    def test_private_output_cannot_replace_previous_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'private' / 'profile.json'
            profile = self.build()
            write_local_profile(path, profile)
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(SystemExit):
                write_local_profile(path, {})
            self.assertEqual(json.loads(path.read_text()), profile)


if __name__ == '__main__':
    unittest.main()
