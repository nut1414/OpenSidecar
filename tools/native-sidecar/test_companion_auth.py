"""Synthetic public-format tests; no Apple device acceptance is claimed."""
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_auth import AuthError, PairVerifyClient, derive, pack_tlv, unpack_tlv
from identity_proof import derive_proof_data


def raw(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.local = ed25519.Ed25519PrivateKey.generate()
        self.peer = ed25519.Ed25519PrivateKey.generate()
        self.client = PairVerifyClient(b'local-test', b'peer-test', raw(self.peer), self.local.sign)
        self.m1 = self.client.start()
        self.client_public = unpack_tlv(self.m1['_pd'])[3]
        self.server = x25519.X25519PrivateKey.generate()
        self.server_public = raw(self.server)
        self.secret = self.server.exchange(x25519.X25519PublicKey.from_public_bytes(self.client_public))
        key = derive(self.secret, 'Pair-Verify-Encrypt-Salt', 'Pair-Verify-Encrypt-Info')
        self.cipher = ChaCha20Poly1305(key)

    def m2(self, identity=b'peer-test', signer=None):
        signer = signer or self.peer
        signature = signer.sign(self.server_public + identity + self.client_public)
        inner = pack_tlv({1: identity, 10: signature})
        encrypted = self.cipher.encrypt(b'\0' * 4 + b'PV-Msg02', inner, None)
        return {'_pd': pack_tlv({6: b'\x02', 3: self.server_public, 5: encrypted})}

    def test_mutual_transcript_and_no_keys_before_m4(self):
        m3 = self.client.receive_m2(self.m2())
        self.assertEqual(self.client.state, 'waiting_m4')
        proof = unpack_tlv(self.cipher.decrypt(b'\0' * 4 + b'PV-Msg03', unpack_tlv(m3['_pd'])[5], None))
        self.assertEqual(proof[1], b'local-test')
        self.local.public_key().verify(proof[10], self.client_public + b'local-test' + self.server_public)
        outgoing, incoming = self.client.finish({'_pd': b'\x06\x01\x04'})
        self.assertEqual(outgoing, derive(self.secret, '', 'ClientEncrypt-main'))
        self.assertEqual(incoming, derive(self.secret, '', 'ServerEncrypt-main'))
        self.assertNotEqual(outgoing, incoming)
        self.assertEqual(self.client.state, 'companion_verified')

    def test_m4_identity_proof_uses_same_x25519_secret_before_erasure(self):
        self.client.receive_m2(self.m2())
        outgoing, incoming, signature = self.client.finish_with_identity_proof(
            {'_pd': b'\x06\x01\x04'}, 'client'
        )
        self.local.public_key().verify(
            signature, derive_proof_data(self.secret, 'client')
        )
        self.assertEqual(outgoing, derive(self.secret, '', 'ClientEncrypt-main'))
        self.assertEqual(incoming, derive(self.secret, '', 'ServerEncrypt-main'))
        self.assertEqual(self.client.state, 'companion_verified')
        self.assertIsNone(self.client._secret)

    def test_malformed_m4_does_not_create_identity_proof(self):
        self.client.receive_m2(self.m2())
        signed = []
        self.client._signer = lambda data: signed.append(data) or self.local.sign(data)
        with self.assertRaises(AuthError):
            self.client.finish_with_identity_proof(
                {'_pd': pack_tlv({6: b'\x04', 7: b'\x02'})}, 'client'
            )
        self.assertEqual(signed, [])
        self.assertEqual(self.client.state, 'failed')

    def test_session_paired_auth_type_is_explicit_and_restricted(self):
        session = PairVerifyClient(b'local-test', b'peer-test', raw(self.peer), self.local.sign, auth_type=8)
        self.assertEqual(session.start()['_auTy'], 8)
        with self.assertRaises(AuthError):
            PairVerifyClient(b'local-test', b'peer-test', raw(self.peer), self.local.sign, auth_type=3)

    def test_wrong_peer_identifier(self):
        with self.assertRaises(AuthError): self.client.receive_m2(self.m2(identity=b'other-peer'))
        self.assertEqual(self.client.state, 'failed')

    def test_wrong_long_term_signature_key(self):
        with self.assertRaises(AuthError): self.client.receive_m2(self.m2(signer=self.local))

    def test_tampered_ciphertext(self):
        message = self.m2(); data = bytearray(message['_pd']); data[-1] ^= 1; message['_pd'] = bytes(data)
        with self.assertRaises(AuthError): self.client.receive_m2(message)

    def test_peer_error_and_no_restart(self):
        with self.assertRaises(AuthError): self.client.receive_m2({'_pd': pack_tlv({6: b'\x02', 7: b'\x02'})})
        with self.assertRaises(AuthError): self.client.start()

    def test_final_error_never_produces_keys(self):
        self.client.receive_m2(self.m2())
        with self.assertRaises(AuthError): self.client.finish({'_pd': pack_tlv({6: b'\x04', 7: b'\x02'})})
        self.assertEqual(self.client.state, 'failed')

    def test_missing_or_out_of_order_final_state(self):
        with self.assertRaises(AuthError): self.client.finish({'_pd': b'\x06\x01\x04'})
        self.assertEqual(self.client.state, 'failed')

    def test_low_order_public_key_rejected(self):
        with self.assertRaises(AuthError): self.client.receive_m2({'_pd': pack_tlv({6: b'\x02', 3: bytes(32), 5: bytes(16)})})

    def test_envelope_error_overrides_valid_proof(self):
        message = self.m2(); message['_ec'] = 123
        with self.assertRaises(AuthError): self.client.receive_m2(message)

    def test_final_unknown_fields_fail_closed(self):
        self.client.receive_m2(self.m2())
        with self.assertRaises(AuthError): self.client.finish({'_pd': pack_tlv({6: b'\x04', 19: b'\x01'})})

    def test_tlv_fragment_bounds_and_duplicate_rejection(self):
        self.assertEqual(unpack_tlv(pack_tlv({1: b'x' * 512}))[1], b'x' * 512)
        for bad in [b'\x06', b'\x06\x02\x01', b'\x06\x01\x01\x06\x01\x02', b'x' * 4097]:
            with self.assertRaises(AuthError): unpack_tlv(bad)


if __name__ == '__main__':
    unittest.main()
