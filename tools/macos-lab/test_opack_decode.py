"""Tests for the OPACK decoder, incl. the captured com.apple.sidecar payloads.

The captured message hex comes from run-logs/sidecar-relay-bytes-*.log. Only the
non-identifying control messages are embedded; the per-session UUID inside the
"recents" array is asserted by shape (36-char string), not by value."""
import unittest

import opack_decode as op

# Captured com.apple.sidecar event bodies (key 1), from the gentle bytes capture.
MSG_SERVICE_NAME = bytes.fromhex(
    'e308090e5953696465636172536572766963654e616d65446973706c61790d33cae427ad00000000')
# The ~722B Dinit body, truncated to the captured 256 bytes (avc bplist is cut).
MSG_DINIT_PREFIX = bytes.fromhex(
    'e50f32b4265e37080b0d33cae427ad0000000009d1e20b44696e69740a31ac020ce10892ac02'
    'e4447575696480ad27e4caac4e447984ed388ff94873e04864656661756c7473e650646f7562'
    '6c65546170456e61626c6564014c736964656261725269676874014c7369646562617253686f'
    '776e0247726563656e7473d1612435423631363639422d344544332d344532452d384139302d'
    '3844373944343943394631394c73686f77546f756368626172024b746f756368426172546f70'
    '014361766392ff0162706c6973743030d401020304050607085f10266176634d656469615374'
    '7265616d4f7074696f6e52656d6f7465456e64706f696e74496e666f')


class OpackGrammar(unittest.TestCase):
    def test_bools_none(self):
        self.assertEqual(op.decode(b'\x01'), (True, 1))
        self.assertEqual(op.decode(b'\x02'), (False, 1))
        self.assertEqual(op.decode(b'\x03'), (None, 1))

    def test_fixed_ints_little_endian(self):
        self.assertEqual(op.decode(b'\x30\x7f')[0], 0x7f)
        self.assertEqual(op.decode(b'\x31\x34\x12')[0], 0x1234)
        self.assertEqual(op.decode(b'\x32\x04\x03\x02\x01')[0], 0x01020304)

    def test_short_string(self):
        self.assertEqual(op.decode(bytes([0x47]) + b'recents'), ('recents', 8))

    def test_one_byte_length_string(self):
        s = 'A' * 40
        self.assertEqual(op.decode(bytes([0x61, 40]) + s.encode())[0], s)

    def test_array_and_dict(self):
        self.assertEqual(op.decode(b'\xd2\x01\x02')[0], [True, False])
        blob = bytes([0xE1, 0x43]) + b'key' + b'\x01'
        self.assertEqual(op.decode(blob)[0], {'key': True})

    def test_unknown_tag_raises(self):
        with self.assertRaises(op.OpackError):
            op.decode(b'\xff')


class CapturedPayloads(unittest.TestCase):
    def test_service_name_message_strings(self):
        # Runs keep the 1-byte length marker as a leading char, so match by substring.
        self.assertTrue(any('SidecarServiceNameDisplay' in t
                            for t in op.printable_tokens(MSG_SERVICE_NAME)))

    def test_dinit_defaults_dict(self):
        defaults = op.decode_dict_after(MSG_DINIT_PREFIX, 'defaults')
        self.assertEqual(set(defaults), {
            'doubleTapEnabled', 'sidebarRight', 'sidebarShown',
            'recents', 'showTouchbar', 'touchBarTop'})
        self.assertIs(defaults['doubleTapEnabled'], True)
        self.assertIs(defaults['sidebarShown'], False)
        self.assertIs(defaults['touchBarTop'], True)
        # recents is a one-element array holding a 36-char UUID (value not pinned)
        self.assertEqual(len(defaults['recents']), 1)
        self.assertEqual(len(defaults['recents'][0]), 36)

    def test_dinit_has_avc_media_option_marker(self):
        tokens = op.printable_tokens(MSG_DINIT_PREFIX)
        self.assertTrue(any('avcMediaStreamOptionRemoteEndpointInfo' in t for t in tokens))
        self.assertIn('bplist00', tokens)

    def test_dinit_top_keys_present(self):
        # The Dinit body carries init / uuid / defaults / avc fields.
        tokens = op.printable_tokens(MSG_DINIT_PREFIX)
        for field in ('init', 'uuid', 'defaults', 'avc'):
            self.assertTrue(any(field in t for t in tokens), field)


if __name__ == '__main__':
    unittest.main()
