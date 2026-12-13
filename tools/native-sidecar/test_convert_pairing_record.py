"""Synthetic records only; no keychain access or device communication."""
import base64
import contextlib
import io
import json
from pathlib import Path
import plistlib
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import convert_pairing_record as converter
from opack_inspect import encode


class ConversionTests(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))
        self.public = Ed25519PrivateKey.from_private_bytes(self.seed).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.identifier = 'ABCDEF01-0000-0000-0000-000000000001'
        self.fields = {'sk': self.seed, 'pk': self.public, 'version': 1}
        self.record = {'agrp': 'com.apple.pairing', 'acct': self.identifier,
                       'v_Data': encode(self.fields)}
        self.host = converter.host_bundle(self.identifier, self.fields, 0, 1, 'bytes', 'seed')
        self.base = dict(version=1, phase='operator_import', protocol='companion',
                         trust_source='operator_supplied_peer_key', usb_binding='a' * 64,
                         peer_identifier='synthetic-peer', peer_public_key=base64.b64encode(b'P' * 32).decode(),
                         host_identifier='old', host_private_key='old', host_public_key='old',
                         extra={'preserve': True})

    def test_native_and_envelope_preserve_identifier_case(self):
        for record in (self.record, {'format': 'opensidecar-selected-keychain-record-v1', 'record': self.record}):
            identifier, fields = converter.unpack_record(plistlib.dumps(record))
            self.assertEqual(identifier, self.identifier)
            self.assertEqual(fields, self.fields)

    def test_reject_wrong_group_identifier_and_trailing_opack(self):
        for change in ({'agrp': 'different'}, {'acct': 'invalid'}, {'v_Data': self.record['v_Data'] + b'\x00'}):
            with self.assertRaises(Exception):
                converter.unpack_record(plistlib.dumps(self.record | change))

    def test_inspect_does_not_expose_values_or_unknown_names(self):
        result = converter.inspection({'sensitive-label': b'sensitive-value', 'pk': self.public})
        output = json.dumps(result)
        self.assertNotIn('sensitive', output)
        self.assertEqual(result[0], dict(slot=0, field='unlisted', kind='bytes', length=15))

    def test_validate_supported_formats(self):
        for encoding in ('bytes', 'hex'):
            for form in ('seed', 'seed-public'):
                private = self.seed if form == 'seed' else self.seed + self.public
                pub = self.public
                if encoding == 'hex':
                    private, pub = private.hex(), pub.hex()
                self.assertEqual(converter.validate_pair(private, pub, encoding, form), (self.seed, self.public))

    def test_reject_mismatched_keys_and_suffix(self):
        for private, public, form in ((self.seed, b'X' * 32, 'seed'),
                                      (self.seed + b'X' * 32, self.public, 'seed-public'),
                                      (b'short', self.public, 'seed')):
            with self.assertRaises(ValueError):
                converter.validate_pair(private, public, 'bytes', form)

    def test_reject_ambiguous_slots(self):
        for first, second in ((0, 0), (-1, 1), (0, 10)):
            with self.assertRaises(ValueError):
                converter.host_bundle(self.identifier, self.fields, first, second, 'bytes', 'seed')

    def test_merge_changes_only_three_host_fields(self):
        before = json.dumps(self.base, sort_keys=True)
        result = converter.merge_host(self.base, self.host)
        changed = {key for key in self.base if self.base[key] != result[key]}
        self.assertEqual(changed, {'host_identifier', 'host_private_key', 'host_public_key'})
        self.assertEqual(result['host_identifier'], self.identifier)
        self.assertEqual(json.dumps(self.base, sort_keys=True), before)

    def test_reject_invalid_base(self):
        for change in ({'phase': 'identity_import'}, {'usb_binding': 'bad'}, {'peer_identifier': ''},
                       {'peer_public_key': 'invalid'}):
            with self.assertRaises(Exception):
                converter.merge_host(self.base | change, self.host)

    def test_audit_exact_schema_and_pair(self):
        base = {key: value for key, value in self.base.items() if key != 'extra'}
        record = converter.merge_host(base, self.host)
        result = converter.audit_import(record, base)
        self.assertTrue(result['base_non_host_fields_preserved'])
        self.assertFalse(result['receiver_acceptance_verified'])
        self.assertFalse(result['usb_binding_live_verified'])
        self.assertIsNone(converter.audit_import(record)['base_non_host_fields_preserved'])
        for change in ({'extra': 1}, {'version': True}, {'host_public_key': base['peer_public_key']}):
            with self.assertRaises(ValueError):
                converter.audit_import(record | change)

    def test_audit_rejects_changed_peer_and_binding(self):
        base = {key: value for key, value in self.base.items() if key != 'extra'}
        record = converter.merge_host(base, self.host)
        for change in ({'peer_identifier': 'other-peer'}, {'usb_binding': 'b' * 64}):
            with self.assertRaises(ValueError):
                converter.audit_import(record | change, base)

    def test_existing_dpapi_output_is_not_overwritten(self):
        import package_cloned_identity as package
        argv = ['convert', 'merge-dpapi', '--host-bundle', 'host', '--base-credential', 'base', '--output', 'existing']
        with patch('sys.argv', argv), patch.object(converter.sys, 'platform', 'win32'), \
                patch.object(converter, 'read_private', side_effect=[json.dumps(self.host).encode(), b'cipher']), \
                patch.object(package, 'dpapi_unprotect', return_value=json.dumps(self.base).encode()), \
                patch.object(package, 'dpapi_protect', return_value=b'new-cipher'), \
                patch.object(Path, 'open', side_effect=FileExistsError) as output, \
                contextlib.redirect_stdout(io.StringIO()) as status:
            self.assertEqual(converter.main(), 1)
        output.assert_called_once_with('xb')
        self.assertNotIn(self.identifier, status.getvalue())


if __name__ == '__main__':
    unittest.main()
