import unittest

from srtp_suite5 import (
    aes256_ctr_crypt,
    build_srtp_counter_block,
    decrypt_srtcp_packet,
    derive_suite5_session_material,
    encrypt_srtcp_packet,
    transform_rtp_packet,
)


class Suite5KeyDerivationTests(unittest.TestCase):
    def test_exact_46_byte_context_matches_frozen_ecb_reference(self):
        # Independently generated with the Windows .NET AES ECB provider.
        context = bytes(range(32)) + bytes(range(0x40, 0x4E))
        session_key, session_salt = derive_suite5_session_material(context)
        self.assertEqual(
            session_key.hex(),
            "b4ccd705fe68c18c06e02a7ce98c4af2"
            "4784ebe5a2ae870227cccc8306be4d6a",
        )
        self.assertEqual(session_salt.hex(), "c0208b4ba76d4aef1e6053765591")

    def test_context_type_and_length_are_strict(self):
        with self.assertRaises(TypeError):
            derive_suite5_session_material(bytearray(46))
        for size in (0, 45, 47):
            with self.subTest(size=size), self.assertRaises(ValueError):
                derive_suite5_session_material(bytes(size))


class Suite5AesCtrTests(unittest.TestCase):
    def test_nist_aes256_ctr_vector_and_round_trip(self):
        key = bytes.fromhex(
            "603deb1015ca71be2b73aef0857d7781"
            "1f352c073b6108d72d9810a30914dff4"
        )
        counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        plaintext = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
        )
        ciphertext = bytes.fromhex(
            "601ec313775789a5b7a7f504bbf3d228"
            "f443e3ca4d62b59aca84e990cacaf5c5"
        )
        self.assertEqual(aes256_ctr_crypt(key, counter, plaintext), ciphertext)
        self.assertEqual(aes256_ctr_crypt(key, counter, ciphertext), plaintext)

    def test_counter_and_key_lengths_are_strict(self):
        with self.assertRaises(ValueError):
            aes256_ctr_crypt(bytes(31), bytes(16), b"")
        with self.assertRaises(ValueError):
            aes256_ctr_crypt(bytes(32), bytes(15), b"")


class SrtpCounterBlockTests(unittest.TestCase):
    def test_counter_uses_network_order_fields_and_right_padded_salt(self):
        result = build_srtp_counter_block(
            bytes(range(14)), 0x11223344, 0x5566778899AA
        )
        self.assertEqual(result.hex(), "00010203152735435d6f7d8395a70000")

    def test_counter_fields_are_range_checked(self):
        with self.assertRaises(ValueError):
            build_srtp_counter_block(bytes(14), 1 << 32, 0)
        with self.assertRaises(ValueError):
            build_srtp_counter_block(bytes(14), 0, 1 << 48)
        with self.assertRaises(ValueError):
            build_srtp_counter_block(bytes(13), 0, 0)


class Suite5PacketTransformTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.salt = bytes(range(14))

    def test_rtp_keeps_caller_selected_prefix_clear_and_round_trips(self):
        packet = bytes.fromhex("806000071122334455667788") + b"media payload"
        encrypted = transform_rtp_packet(
            self.key, self.salt, 0x11223344, 0x00010007, packet, 12
        )
        self.assertEqual(encrypted[:12], packet[:12])
        self.assertNotEqual(encrypted[12:], packet[12:])
        self.assertEqual(
            transform_rtp_packet(
                self.key, self.salt, 0x11223344, 0x00010007, encrypted, 12
            ),
            packet,
        )

    def test_rtp_rejects_a_clear_prefix_shorter_than_fixed_header(self):
        with self.assertRaises(ValueError):
            transform_rtp_packet(self.key, self.salt, 1, 1, bytes(20), 11)

    def test_srtcp_preserves_header_and_round_trips_appended_index(self):
        packet = bytes.fromhex("80c8000311223344") + b"rtcp data"
        encrypted = encrypt_srtcp_packet(self.key, self.salt, 7, packet)
        self.assertEqual(encrypted[:8], packet[:8])
        self.assertEqual(encrypted[-4:].hex(), "80000007")
        self.assertNotEqual(encrypted[8:-4], packet[8:])
        self.assertEqual(
            decrypt_srtcp_packet(self.key, self.salt, encrypted),
            (packet, 7, True),
        )

    def test_srtcp_clear_index_skips_decryption_and_drops_trailer(self):
        packet = bytes.fromhex("80c8000311223344") + b"clear" + bytes.fromhex("00000005")
        self.assertEqual(
            decrypt_srtcp_packet(self.key, self.salt, packet),
            (packet[:-4], 5, False),
        )

    def test_srtcp_rejects_index_above_observed_send_limit(self):
        with self.assertRaises(ValueError):
            encrypt_srtcp_packet(self.key, self.salt, 0x7FFFFFFF, bytes(8))


if __name__ == "__main__":
    unittest.main()
