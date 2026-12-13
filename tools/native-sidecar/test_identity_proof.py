"""Offline domain/context/trust checks; these do not demonstrate iPad acceptance."""
import hashlib
import hmac
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from identity_proof import derive_proof_data, sign_proof, verify_proof


class IdentityProofTests(unittest.TestCase):
    def setUp(self):
        self.secret = bytes(range(32))
        self.identity = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))

    def test_matches_independent_hmac_extract_expand(self):
        # Separate standard-library HMAC computation controls SHA512, full labels,
        # the first HKDF expansion counter, output length, and role separation.
        for role, name in [('client', b'Client'), ('server', b'Server')]:
            with self.subTest(role=role):
                prk = hmac.new(b'IdentityProof' + name + b'-Salt',
                               self.secret, hashlib.sha512).digest()
                expected = hmac.new(prk, b'IdentityProof' + name + b'-Info\x01',
                                    hashlib.sha512).digest()[:32]
                self.assertEqual(derive_proof_data(self.secret, role), expected)
        self.assertNotEqual(derive_proof_data(self.secret, 'client'),
                            derive_proof_data(self.secret, 'server'))

    def test_rejects_wrong_role_session_key_and_tampering(self):
        public = self.identity.public_key()
        for role, other in [('client', 'server'), ('server', 'client')]:
            with self.subTest(role=role):
                signature = sign_proof(self.secret, role, self.identity)
                self.assertTrue(verify_proof(self.secret, role, public, signature))
                self.assertFalse(verify_proof(self.secret, other, public, signature))
                self.assertFalse(verify_proof(b'\x02' * 32, role, public, signature))
                wrong_key = Ed25519PrivateKey.from_private_bytes(b'\x09' * 32).public_key()
                self.assertFalse(verify_proof(self.secret, role, wrong_key, signature))
                changed = bytes([signature[0] ^ 1]) + signature[1:]
                self.assertFalse(verify_proof(self.secret, role, public, changed))
                for malformed in [b'', signature[:-1], signature + b'\x00', None]:
                    self.assertFalse(verify_proof(self.secret, role, public, malformed))

    def test_requires_explicit_context_and_key_types(self):
        for role in ['', 'Client', 'peer', None]:
            with self.assertRaises(ValueError):
                derive_proof_data(self.secret, role)
        for secret in [b'', b'\x00' * 31, b'\x00' * 33, 'secret', None, bytearray(32)]:
            with self.assertRaises(ValueError):
                derive_proof_data(secret, 'client')
        with self.assertRaises(ValueError):
            sign_proof(self.secret, 'client', self.identity.public_key())
        with self.assertRaises(ValueError):
            verify_proof(self.secret, 'client', self.identity, b'\x00' * 64)


if __name__ == '__main__':
    unittest.main()
