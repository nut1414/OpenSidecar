"""No network or real identity data used by these tests."""
import json
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from inspect_mac_identity_capture import summarize
from opack_inspect import encode


class CaptureTests(unittest.TestCase):
    def test_matching_keys_and_redaction(self):
        seed = b"K" * 32
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        data = encode({"edSK": seed, "edPK": public, "dIRK": b"I" * 16,
                       "identifier": "synthetic-secret-identifier"})
        rows = summarize(data.hex().encode())
        self.assertTrue(rows[0]["signing_key_pair_matches"])
        self.assertEqual(rows[0]["known_fields"]["dIRK"]["length"], 16)
        report = json.dumps(rows)
        for secret in (seed.hex(), public.hex(), "synthetic-secret-identifier"):
            self.assertNotIn(secret, report)

    def test_mismatched_keys(self):
        rows = summarize(encode({"edSK": b"K" * 32, "edPK": b"P" * 32}).hex().encode())
        self.assertFalse(rows[0]["signing_key_pair_matches"])

    def test_malformed_data_is_not_an_identity(self):
        self.assertFalse(summarize(b"ff" * 32)[0]["opack"])
        self.assertEqual(summarize(b"no capture"), [])


if __name__ == "__main__":
    unittest.main()
