"""Synthetic trusted identities only; these tests do not enroll an Apple peer."""
import unittest

from cryptography.hazmat.primitives.asymmetric import ed25519

from companion_auth import AuthError, PairVerifyClient, pack_tlv, unpack_tlv
from companion_verify_server import PairVerifyServer
from identity_proof import derive_proof_data
from rapport_stream import RapportStreamState


class PairVerifyServerTests(unittest.TestCase):
    def setUp(self):
        self.client_key = ed25519.Ed25519PrivateKey.generate()
        self.server_key = ed25519.Ed25519PrivateKey.generate()
        self.client = PairVerifyClient(b'client', b'server',
            self.server_key.public_key().public_bytes_raw(), self.client_key.sign, auth_type=8)
        self.server = self.new_server()

    def new_server(self, **options):
        return PairVerifyServer(b'server', b'client',
            options.get('peer_key', self.client_key.public_key().public_bytes_raw()),
            options.get('signer', self.server_key.sign), auth_type=options.get('auth_type', 8))

    def m3(self):
        return self.client.receive_m2(self.server.receive_m1(self.client.start()))

    def test_mutual_transcript_and_direction_correct_encrypted_messages(self):
        m4 = self.server.receive_m3(self.m3())
        self.assertEqual(self.server.state, 'pending_m4_write')
        proof_data = derive_proof_data(self.server._secret, 'server')
        client_send, client_receive = self.client.finish(m4)
        server_send, server_receive, proof = self.server.finish_after_m4_write(include_identity_proof=True)
        self.assertEqual(server_send, client_receive)
        self.assertEqual(server_receive, client_send)
        self.assertNotEqual(server_send, server_receive)
        self.assertEqual(len(proof), 64)
        self.server_key.public_key().verify(proof, proof_data)
        client = RapportStreamState.from_keys(client_send, client_receive)
        server = RapportStreamState.from_keys(server_send, server_receive)
        self.assertEqual(server.decrypt_frame(client.encrypt_frame(8, b'client request')), (8, b'client request'))
        self.assertEqual(client.decrypt_frame(server.encrypt_frame(8, b'server reply')), (8, b'server reply'))
        self.assertEqual(self.server.state, 'companion_verified')
        self.assertIsNone(self.server._secret)
        self.assertIsNone(self.server._signer)

    def test_valid_signature_with_unenrolled_identifier_is_rejected(self):
        self.client = PairVerifyClient(b'unknown-client', b'server',
            self.server_key.public_key().public_bytes_raw(), self.client_key.sign, auth_type=8)
        with self.assertRaises(AuthError):
            self.server.receive_m3(self.m3())
        self.assertEqual(self.server.state, 'failed')

    def test_auth4_exchange_and_explicit_profile_validation(self):
        self.client = PairVerifyClient(b'client', b'server',
            self.server_key.public_key().public_bytes_raw(), self.client_key.sign, auth_type=4)
        self.server = self.new_server(auth_type=4)
        m4 = self.server.receive_m3(self.m3())
        client_send, client_receive = self.client.finish(m4)
        self.assertEqual(self.server.finish_after_m4_write(), (client_receive, client_send))
        with self.assertRaises(AuthError):
            self.server.finish_after_m4_write()
        for profile in (True, 0, 13):
            with self.assertRaises(AuthError):
                self.new_server(auth_type=profile)

    def test_unknown_client_key_fails_before_m4(self):
        self.server = self.new_server(peer_key=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaises(AuthError):
            self.server.receive_m3(self.m3())
        self.assertEqual(self.server.state, 'failed')
        self.assertIsNone(self.server._secret)

    def test_tampered_m3_fails_and_cannot_finish(self):
        message = self.m3()
        fields = unpack_tlv(message['_pd'])
        fields[5] = fields[5][:-1] + bytes([fields[5][-1] ^ 1])
        with self.assertRaises(AuthError):
            self.server.receive_m3({'_pd': pack_tlv(fields)})
        with self.assertRaises(AuthError):
            self.server.finish_after_m4_write()

    def test_auth_profile_mismatch_and_low_order_key_fail(self):
        for message in ({'_auTy': 4, '_pd': pack_tlv({6: b'\x01', 3: bytes(32)})},
                        {'_auTy': 8, '_pd': pack_tlv({6: b'\x01', 3: bytes(32)})}):
            server = self.new_server()
            with self.assertRaises(AuthError):
                server.receive_m1(message)
            self.assertEqual(server.state, 'failed')

    def test_no_early_keys_or_reuse(self):
        with self.assertRaises(AuthError):
            self.server.finish_after_m4_write()
        self.server = self.new_server()
        m1 = self.client.start()
        self.server.receive_m1(m1)
        with self.assertRaises(AuthError):
            self.server.receive_m1(m1)
        self.assertIsNone(self.server._signer)

    def test_invalid_local_signer_never_sends_m2(self):
        self.server = self.new_server(signer=lambda _: b'bad')
        with self.assertRaises(AuthError):
            self.server.receive_m1(self.client.start())
        self.assertIsNone(self.server._secret)


if __name__ == '__main__':
    unittest.main()
