import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519

from companion_auth import derive as derive_companion_stream_key
from rapport_stream import (
    AUTH_TAG_SIZE,
    ChaCha20Poly1305Aead,
    RapportStreamState,
    avc_video_stream_parameters,
    derive_rapport_stream_psk,
    derive_rapport_stream_keys,
    generate_rapport_stream_curve_keypair,
    increment_nonce,
    rapport_stream_key_labels,
)


class _RecordingAead:
    def __init__(self, fail_encrypt=False, fail_decrypt=False):
        self.calls = []
        self.fail_encrypt = fail_encrypt
        self.fail_decrypt = fail_decrypt

    def encrypt(self, nonce, plaintext, aad):
        self.calls.append(("encrypt", nonce, plaintext, aad))
        if self.fail_encrypt:
            raise RuntimeError("simulated encryption failure")
        return plaintext + b"T" * 16

    def decrypt(self, nonce, ciphertext_and_tag, aad):
        self.calls.append(("decrypt", nonce, ciphertext_and_tag, aad))
        if self.fail_decrypt:
            raise RuntimeError("simulated authentication failure")
        return ciphertext_and_tag[:-16]


class RapportStreamSelectionTests(unittest.TestCase):
    def test_exact_build_avc_stream_parameters_follow_low_latency_value(self):
        cases = (
            (None, (3, 2)),
            (0, (1, 0)),
            (1, (3, 2)),
            (2, (3, 2)),
            (3, (3, 2)),
            (254, (1, 0)),
            (255, (3, 2)),
        )
        for low_latency, expected in cases:
            with self.subTest(low_latency=low_latency):
                self.assertEqual(avc_video_stream_parameters(low_latency), expected)

    def test_avc_stream_parameters_reject_non_byte_values(self):
        for invalid in (True, False, -1, 256, 1.0, "1"):
            with self.subTest(invalid=invalid), self.assertRaises((TypeError, ValueError)):
                avc_video_stream_parameters(invalid)


class RapportNonceTests(unittest.TestCase):
    def test_role_specific_key_labels_match_native_selection(self):
        self.assertEqual(
            rapport_stream_key_labels("system-info", is_client=True),
            ("ClientEncrypt-system-info", "ServerEncrypt-system-info"),
        )
        self.assertEqual(
            rapport_stream_key_labels("system-info", is_client=False),
            ("ServerEncrypt-system-info", "ClientEncrypt-system-info"),
        )
        for name, role, error in (("", True, ValueError), ("x", 1, TypeError), (None, True, TypeError)):
            with self.subTest(name=name, role=role), self.assertRaises(error):
                rapport_stream_key_labels(name, role)

    def test_hkdf_keys_are_32_bytes_and_role_mapping_is_reversed(self):
        psk = bytes(range(32))
        client_send, client_receive = derive_rapport_stream_keys(psk, "system-info", True)
        server_send, server_receive = derive_rapport_stream_keys(psk, "system-info", False)
        self.assertEqual(len(client_send), 32)
        self.assertEqual(len(client_receive), 32)
        self.assertNotEqual(client_send, client_receive)
        self.assertEqual(client_send, server_receive)
        self.assertEqual(client_receive, server_send)
        self.assertEqual(
            (client_send, client_receive),
            (
                derive_companion_stream_key(psk, "", "ClientEncrypt-system-info"),
                derive_companion_stream_key(psk, "", "ServerEncrypt-system-info"),
            ),
        )
        for invalid in (b"", bytes(31)):
            with self.subTest(length=len(invalid)), self.assertRaises(ValueError):
                derive_rapport_stream_keys(invalid, "system-info", True)

    def test_native_stream_psk_agrees_for_both_ephemeral_x25519_peers(self):
        client_private, client_public = generate_rapport_stream_curve_keypair()
        server_private, server_public = generate_rapport_stream_curve_keypair()

        self.assertEqual(len(client_private), 32)
        self.assertEqual(len(client_public), 32)
        self.assertEqual(len(server_private), 32)
        self.assertEqual(len(server_public), 32)
        client_psk = derive_rapport_stream_psk(client_private, server_public)
        server_psk = derive_rapport_stream_psk(server_private, client_public)

        self.assertEqual(len(client_psk), 32)
        self.assertEqual(client_psk, server_psk)
        client = RapportStreamState.from_psk(client_psk, "system-info", True)
        server = RapportStreamState.from_psk(server_psk, "system-info", False)
        frame = client.encrypt_frame(0x08, b"stream key agreement")
        self.assertEqual(server.decrypt_frame(frame), (0x08, b"stream key agreement"))

    def test_native_stream_psk_rejects_invalid_key_sizes_and_low_order_peer_key(self):
        private_key = bytes(range(32))
        public_key = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        for private, public in (
            (bytes(31), public_key),
            (bytes(33), public_key),
            (private_key, bytes(31)),
            (private_key, bytes(33)),
        ):
            with self.subTest(private_length=len(private), public_length=len(public)):
                with self.assertRaises(ValueError):
                    derive_rapport_stream_psk(private, public)
        with self.assertRaises(ValueError):
            derive_rapport_stream_psk(private_key, bytes(32))

    def test_verified_chacha20_poly1305_adapter_round_trip(self):
        key = bytes(range(32))
        nonce = bytes(range(12))
        aad = b"\x08\x00\x00\x04"
        aead = ChaCha20Poly1305Aead(key)
        encrypted = aead.encrypt(nonce, b"opack", aad)
        self.assertEqual(len(encrypted), len(b"opack") + AUTH_TAG_SIZE)
        self.assertEqual(aead.decrypt(nonce, encrypted, aad), b"opack")
        with self.assertRaises(InvalidTag):
            aead.decrypt(nonce, encrypted, b"wrong-aad")

    def test_role_derived_streams_interoperate_with_distinct_directional_keys(self):
        psk = bytes(range(32))
        client = RapportStreamState.from_psk(psk, "system-info", is_client=True)
        server = RapportStreamState.from_psk(psk, "system-info", is_client=False)
        aad = b"\x08\x00\x00\x09"

        request = client.encrypt(b"client request", aad)
        self.assertEqual(server.decrypt(request, aad), b"client request")
        response = server.encrypt(b"server response", aad)
        self.assertEqual(client.decrypt(response, aad), b"server response")

    def test_companion_label_cross_check_with_same_synthetic_psk(self):
        psk = bytes(range(32))
        send_key = derive_companion_stream_key(psk, "", "ClientEncrypt-main")
        receive_key = derive_companion_stream_key(psk, "", "ServerEncrypt-main")
        client = RapportStreamState.from_keys(send_key, receive_key)
        server = RapportStreamState.from_psk(psk, "main", is_client=False)
        frame = client.encrypt_frame(0x08, b"verified session payload")
        self.assertEqual(server.decrypt_frame(frame), (0x08, b"verified session payload"))

    def test_complete_encrypted_frame_uses_four_byte_header_as_aad(self):
        psk = bytes(range(32))
        client = RapportStreamState.from_psk(psk, "main", is_client=True)
        server = RapportStreamState.from_psk(psk, "main", is_client=False)
        plaintext = b"\x04\x01\x01x"

        frame = client.encrypt_frame(0x08, plaintext)

        self.assertEqual(frame[:4], bytes.fromhex("08 00 00 14"))
        self.assertEqual(server.decrypt_frame(frame), (0x08, plaintext))

        priority = server.encrypt_frame(0x0C, plaintext)
        self.assertEqual(priority[:1], b"\x0c")
        self.assertEqual(client.decrypt_frame(priority), (0x0C, plaintext))

    def test_frame_validation_and_header_authentication(self):
        psk = bytes(range(32))
        client = RapportStreamState.from_psk(psk, "main", is_client=True)
        server = RapportStreamState.from_psk(psk, "main", is_client=False)
        frame = client.encrypt_frame(0x08, b"request")

        with self.assertRaisesRegex(ValueError, "shorter than its header"):
            server.decrypt_frame(b"\x08\x00")
        malformed_length = frame[:3] + b"\x01" + frame[4:]
        before = server.decrypt_nonce
        with self.assertRaisesRegex(ValueError, "does not match frame body"):
            server.decrypt_frame(malformed_length)
        self.assertEqual(server.decrypt_nonce, before)

        tampered_header = bytes((0x0C,)) + frame[1:]
        with self.assertRaises(InvalidTag):
            server.decrypt_frame(tampered_header)
        self.assertEqual(server.decrypt_nonce, increment_nonce(before))

        with self.assertRaisesRegex(ValueError, "tag must be 0x08 or 0x0c"):
            client.encrypt_frame(0x22, b"request")

    def test_little_endian_increment_and_carry(self):
        self.assertEqual(increment_nonce(bytes(12)), b"\x01" + bytes(11))
        self.assertEqual(increment_nonce(b"\xff" + bytes(11)), b"\x00\x01" + bytes(10))
        self.assertEqual(increment_nonce(bytes(11) + b"\xff"), b"\x01" + bytes(10) + b"\xff")
        self.assertEqual(increment_nonce(b"\xff" * 12), bytes(12))

    def test_requires_exact_96_bit_nonce(self):
        for nonce in (b"", bytes(11), bytes(13)):
            with self.subTest(nonce=nonce), self.assertRaises(ValueError):
                increment_nonce(nonce)
        with self.assertRaises(TypeError):
            increment_nonce("\0" * 12)

    def test_encrypt_and_decrypt_use_separate_counters_and_pass_aad(self):
        aead = _RecordingAead()
        send_nonce = bytes(12)
        receive_nonce = b"\x09" + bytes(11)
        stream = RapportStreamState(aead, aead, send_nonce, receive_nonce, 16)

        encrypted = stream.encrypt(b"request", b"header")
        decrypted = stream.decrypt(encrypted, b"reply-header")

        self.assertEqual(decrypted, b"request")
        self.assertEqual(aead.calls, [
            ("encrypt", send_nonce, b"request", b"header"),
            ("decrypt", receive_nonce, encrypted, b"reply-header"),
        ])
        self.assertEqual(stream.encrypt_nonce, increment_nonce(send_nonce))
        self.assertEqual(stream.decrypt_nonce, increment_nonce(receive_nonce))

    def test_native_stream_defaults_are_zero_nonces_and_sixteen_byte_tag(self):
        aead = _RecordingAead()
        stream = RapportStreamState(aead, aead)
        self.assertEqual(stream.encrypt_nonce, bytes(12))
        self.assertEqual(stream.decrypt_nonce, bytes(12))
        self.assertEqual(stream.auth_tag_length, 16)

    def test_counters_advance_even_when_aead_fails(self):
        send_nonce = bytes(12)
        receive_nonce = b"\x07" + bytes(11)
        send_aead = _RecordingAead(fail_encrypt=True)
        send = RapportStreamState(send_aead, send_aead, send_nonce, receive_nonce, 16)
        with self.assertRaisesRegex(RuntimeError, "encryption failure"):
            send.encrypt(b"payload")
        self.assertEqual(send.encrypt_nonce, increment_nonce(send_nonce))

        receive_aead = _RecordingAead(fail_decrypt=True)
        receive = RapportStreamState(receive_aead, receive_aead, send_nonce, receive_nonce, 16)
        with self.assertRaisesRegex(RuntimeError, "authentication failure"):
            receive.decrypt(b"C" * 16)
        self.assertEqual(receive.decrypt_nonce, increment_nonce(receive_nonce))

    def test_rejects_invalid_tag_or_short_ciphertext(self):
        aead = _RecordingAead()
        for tag_length in (0, -1, True, 1.5):
            with self.subTest(tag_length=tag_length), self.assertRaises(ValueError):
                RapportStreamState(aead, aead, bytes(12), bytes(12), tag_length)
        stream = RapportStreamState(aead, aead, bytes(12), bytes(12), 16)
        with self.assertRaisesRegex(ValueError, "shorter than the configured tag"):
            stream.decrypt(b"tiny")
        self.assertEqual(aead.calls, [])

    def test_rejects_non_bytes_payloads_before_advancing(self):
        aead = _RecordingAead()
        stream = RapportStreamState(aead, aead, bytes(12), bytes(12), 16)
        with self.assertRaises(TypeError):
            stream.encrypt(bytearray(b"data"))
        self.assertEqual(stream.encrypt_nonce, bytes(12))


if __name__ == "__main__":
    unittest.main()
