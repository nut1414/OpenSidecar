"""Synthetic import checks; never read a real credential or contact a device."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import mock_open, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import package_cloned_identity as package


class IdentityImportTests(unittest.TestCase):
    def setUp(self):
        seed = b"K" * 32
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.args = dict(
            usb_binding="a" * 64,
            host_identifier="00000000-0000-0000-0000-000000000001",
            host_private_seed=seed, host_public_key=public,
            peer_identifier="synthetic-peer", peer_public_key=b"Q" * 32,
            peer_signature=b"S" * 64, output_path=Path("unused.bin"))

    def test_import_does_not_claim_enrollment(self):
        output = mock_open()
        with patch.object(package, "dpapi_protect", return_value=b"protected") as protect, \
                patch.object(Path, "mkdir"), patch.object(Path, "open", output):
            self.assertEqual(package.package_credential(**self.args), 9)
        record = json.loads(protect.call_args.args[0])
        self.assertEqual(record["phase"], "identity_import")
        for name in ("m6_aead_verified", "peer_signature_verified", "peer_identity_trusted"):
            self.assertIs(record[name], False)
        self.assertNotIn("peer_identity_category", record)
        output.assert_called_once_with("xb")
        output().write.assert_called_once_with(b"protected")

    def test_invalid_inputs_never_reach_encryption(self):
        cases = [dict(host_public_key=b"P" * 32), dict(host_private_seed=b"short"),
                 dict(host_identifier="-" * 36), dict(usb_binding="invalid"),
                 dict(peer_identifier=""), dict(peer_identifier="é" * 128),
                 dict(peer_public_key=b"short"), dict(peer_signature=None),
                 dict(peer_signature=b"short")]
        for changes in cases:
            with self.subTest(field=next(iter(changes))), \
                    patch.object(package, "dpapi_protect") as protect:
                with self.assertRaises(ValueError):
                    package.package_credential(**(self.args | changes))
                protect.assert_not_called()

    def test_existing_output_is_not_overwritten(self):
        with patch.object(package, "dpapi_protect", return_value=b"protected"), \
                patch.object(Path, "mkdir"), \
                patch.object(Path, "open", side_effect=FileExistsError):
            with self.assertRaises(FileExistsError):
                package.package_credential(**self.args)

    def test_operator_import_has_distinct_schema_without_enrollment_claims(self):
        args = self.args.copy()
        args.pop("peer_signature")
        args["host_identifier"] = "synthetic-non-uuid-host"
        output = mock_open()
        with patch.object(package, "dpapi_protect", return_value=b"protected") as protect, \
                patch.object(Path, "open", output):
            package.package_operator_credential(**args)
        record = json.loads(protect.call_args.args[0])
        self.assertEqual(len(record), 10)
        self.assertEqual(record["phase"], "operator_import")
        self.assertEqual(record["trust_source"], "operator_supplied_peer_key")
        self.assertNotIn("peer_proof_tlv", record)
        self.assertNotIn("m6_aead_verified", record)
        self.assertNotIn("peer_identity_category", record)
        output.assert_called_once_with("xb")

    def test_operator_import_rejects_missing_identity_and_mismatched_seed(self):
        args = self.args.copy()
        args.pop("peer_signature")
        for changes in (dict(peer_identifier=""), dict(host_identifier="a\0b"),
                        dict(peer_identifier="é" * 129), dict(host_public_key=b"P" * 32)):
            with self.subTest(field=next(iter(changes))), patch.object(package, "dpapi_protect") as protect:
                with self.assertRaises(ValueError):
                    package.package_operator_credential(**(args | changes))
                protect.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI required")
    def test_real_dpapi_roundtrip(self):
        plaintext = b"synthetic identity staging test"
        protected = package.dpapi_protect(plaintext)
        self.assertNotEqual(protected, plaintext)
        self.assertEqual(package.dpapi_unprotect(protected), plaintext)


if __name__ == "__main__":
    unittest.main()
