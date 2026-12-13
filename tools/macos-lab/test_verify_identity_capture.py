"""Synthetic checks for the Mac identity capture validator.

No real capture is read and no key value is printed; the fixtures are generated
in a temporary directory for each test.
"""
import base64
import json
import tempfile
import unittest
import uuid
from pathlib import Path

from verify_identity_capture import (
    Invalid, check_identity, check_profile, ed25519_public_key,
)


def identity_document(seed: bytes, **overrides):
    document = {
        "source": "synthetic",
        "host_identifier": str(uuid.UUID("6f2c1a4b-8d3e-4f5a-9b7c-1d2e3f4a5b6c")),
        "host_public_key": base64.b64encode(ed25519_public_key(seed)).decode(),
        "host_private_seed": base64.b64encode(seed).decode(),
        "local_alt_irk": base64.b64encode(bytes(range(16))).decode(),
    }
    document.update(overrides)
    return document


def profile_document(**overrides):
    document = {
        "version": 1, "rpMac": 4321, "deviceFlags": "0", "statusFlags": "0",
        "coreDeviceClass": True, "communal": True, "coreDeviceEnabled": True,
        "coreDevicePaired": True, "serverBonjourInfraPairing": True,
        "mediaControlEnabled": True, "touchEnabled": True, "rpFl": "0x1234",
    }
    document.update(overrides)
    return document


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_test_vector_1(self):
        # RFC 8032, section 7.1, TEST 1 public key.
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(
            ed25519_public_key(seed).hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

    def test_rfc8032_test_vector_2(self):
        seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        self.assertEqual(
            ed25519_public_key(seed).hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))

    def test_accepts_a_valid_capture(self):
        result = check_identity(identity_document(self.seed))
        self.assertTrue(result["irk"])

    def test_accepts_a_missing_irk(self):
        document = identity_document(self.seed)
        del document["local_alt_irk"]
        self.assertFalse(check_identity(document)["irk"])

    def test_rejects_a_mismatched_public_key(self):
        document = identity_document(self.seed, host_public_key=base64.b64encode(bytes(32)).decode())
        with self.assertRaisesRegex(Invalid, "does not belong"):
            check_identity(document)

    def test_rejects_a_non_uuid_identifier(self):
        with self.assertRaisesRegex(Invalid, "not a UUID"):
            check_identity(identity_document(self.seed, host_identifier="self"))

    def test_accepts_an_uppercase_uuid(self):
        result = check_identity(identity_document(
            self.seed, host_identifier="6F2C1A4B-8D3E-4F5A-9B7C-1D2E3F4A5B6C"))
        self.assertTrue(result["irk"])

    def test_rejects_a_non_canonical_uuid(self):
        with self.assertRaisesRegex(Invalid, "canonical"):
            check_identity(identity_document(
                self.seed, host_identifier="6f2c1a4b8d3e4f5a9b7c1d2e3f4a5b6c"))

    def test_rejects_wrong_seed_and_irk_lengths(self):
        for value in (b"\x01" * 16, b"\x01" * 64):
            with self.subTest(length=len(value)), self.assertRaisesRegex(Invalid, "expected 32"):
                check_identity(identity_document(
                    self.seed, host_private_seed=base64.b64encode(value).decode()))
        with self.assertRaisesRegex(Invalid, "expected 16"):
            check_identity(identity_document(
                self.seed, local_alt_irk=base64.b64encode(b"\x02" * 8).decode()))

    def test_rejects_non_strict_base64(self):
        with self.assertRaisesRegex(Invalid, "strict base64"):
            check_identity(identity_document(self.seed, host_private_seed="not base64!!"))


class ProfileTests(unittest.TestCase):
    def test_accepts_the_minimum_key_set(self):
        result = check_profile(profile_document())
        self.assertEqual(result["keys"], 12)

    def test_accepts_optional_rotating_ids(self):
        self.assertEqual(check_profile(profile_document(rpHA="00AA11BB22CC"))["keys"], 13)

    def test_rejects_unknown_and_missing_keys(self):
        with self.assertRaisesRegex(Invalid, "unsupported"):
            check_profile(profile_document(extra=1))
        document = profile_document()
        del document["touchEnabled"]
        with self.assertRaisesRegex(Invalid, "missing"):
            check_profile(document)

    def test_rejects_bad_types_and_conflicts(self):
        with self.assertRaisesRegex(Invalid, "rpMac"):
            check_profile(profile_document(rpMac="4321"))
        with self.assertRaisesRegex(Invalid, "rpMac"):
            check_profile(profile_document(rpMac=True))
        with self.assertRaisesRegex(Invalid, "rpHA"):
            check_profile(profile_document(rpHA="zz"))
        with self.assertRaisesRegex(Invalid, "must be true or false"):
            check_profile(profile_document(communal="true"))
        with self.assertRaisesRegex(Invalid, "incomplete"):
            check_profile(profile_document(homeKitLongTermPublicKey="00" * 32))
        with self.assertRaisesRegex(Invalid, "mixes"):
            check_profile(profile_document(
                homeKitLongTermPublicKey="00" * 32, homeKitHostUniqueId="00" * 6,
                rpHI="00AA11BB22CC"))


class CommandLineTests(unittest.TestCase):
    def test_exit_codes_and_no_secret_output(self):
        import contextlib
        import io
        import sys
        import verify_identity_capture as tool

        seed = bytes(range(32))
        with tempfile.TemporaryDirectory() as directory:
            good = Path(directory, "mac-identity-test.json")
            good.write_text(json.dumps(identity_document(seed)), encoding="utf-8")
            profile = Path(directory, "host-profile-test.json")
            profile.write_text(json.dumps(profile_document()), encoding="utf-8")
            bad = Path(directory, "mac-identity-bad.json")
            bad.write_text(json.dumps(identity_document(seed, host_public_key=base64.b64encode(bytes(32)).decode())),
                           encoding="utf-8")

            def run(*arguments):
                original = sys.argv
                sys.argv = ["verify_identity_capture.py", *arguments]
                output = io.StringIO()
                try:
                    with contextlib.redirect_stdout(output):
                        code = tool.main()
                finally:
                    sys.argv = original
                return code, output.getvalue()

            code, text = run("--identity", str(good), "--profile", str(profile))
            self.assertEqual(code, 0)
            self.assertIn("PASS", text)
            encoded = base64.b64encode(seed).decode()
            self.assertNotIn(encoded, text)
            self.assertNotIn(encoded[:16], text)

            code, text = run("--identity", str(bad))
            self.assertEqual(code, 1)
            self.assertIn("FAIL", text)


if __name__ == "__main__":
    unittest.main()
