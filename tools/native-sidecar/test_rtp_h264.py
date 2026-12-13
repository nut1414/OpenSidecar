import unittest

from rtp_h264 import (
    H264RtpPacketizer,
    encrypt_rtp_packets_suite5,
    split_annex_b_access_unit,
)
from srtp_suite5 import transform_rtp_packet


class AnnexBParsingTests(unittest.TestCase):
    def test_splits_mixed_three_and_four_byte_start_codes(self):
        access_unit = b"\0\0\0\1\x67sps\0\0\0\0\1\x68pps\0\0\0\1\x65slice"
        self.assertEqual(
            split_annex_b_access_unit(access_unit),
            (b"\x67sps", b"\x68pps", b"\x65slice"),
        )

    def test_ignores_leading_zero_bytes_but_rejects_nonzero_preamble(self):
        self.assertEqual(split_annex_b_access_unit(b"\0\0\0\0\0\1\x67x"), (b"\x67x",))
        with self.assertRaises(ValueError):
            split_annex_b_access_unit(b"x\0\0\1\x67x")

    def test_rejects_missing_and_empty_nalus_and_forbidden_bit(self):
        for access_unit in (b"", b"\x67no-prefix", b"\0\0\1\0\0\1\x67x", b"\0\0\1\xe7x"):
            with self.subTest(access_unit=access_unit), self.assertRaises(ValueError):
                split_annex_b_access_unit(access_unit)


class H264RtpPacketizerTests(unittest.TestCase):
    def test_single_nals_get_rtp_headers_and_marker_only_on_last_packet(self):
        packetizer = H264RtpPacketizer(
            payload_type=102, ssrc=0x11223344, mtu=1200, initial_sequence=7
        )
        packets = packetizer.packetize(
            b"\0\0\1\x67sps\0\0\1\x68pps\0\0\1\x65slice",
            timestamp=0x55667788,
        )
        self.assertEqual(len(packets), 3)
        self.assertEqual([packet.data[12:] for packet in packets], [b"\x67sps", b"\x68pps", b"\x65slice"])
        self.assertEqual([packet.sequence for packet in packets], [7, 8, 9])
        self.assertEqual([packet.marker for packet in packets], [False, False, True])
        self.assertEqual(packets[-1].data[:12], bytes.fromhex("80e600095566778811223344"))

    def test_oversized_nal_uses_fu_a_and_reassembles(self):
        nal = b"\x65" + bytes(range(1, 18))
        packetizer = H264RtpPacketizer(
            payload_type=96, ssrc=1, mtu=20, initial_sequence=0
        )
        packets = packetizer.packetize(b"\0\0\1" + nal, timestamp=90_000)
        self.assertEqual(len(packets), 3)
        self.assertTrue(all(len(packet.data) <= 20 for packet in packets))
        payloads = [packet.data[12:] for packet in packets]
        self.assertEqual([payload[0] for payload in payloads], [0x7C] * 3)
        self.assertEqual([payload[1] for payload in payloads], [0x85, 0x05, 0x45])
        restored_header = (payloads[0][0] & 0xE0) | (payloads[0][1] & 0x1F)
        restored = bytes((restored_header,)) + b"".join(payload[2:] for payload in payloads)
        self.assertEqual(restored, nal)
        self.assertEqual([packet.marker for packet in packets], [False, False, True])

    def test_sequence_wrap_advances_srtp_rollover_counter(self):
        packetizer = H264RtpPacketizer(
            payload_type=96,
            ssrc=1,
            mtu=20,
            initial_sequence=0xFFFE,
            initial_roc=3,
        )
        packets = packetizer.packetize(
            b"\0\0\1\x65" + bytes(range(1, 18)), timestamp=1
        )
        self.assertEqual([packet.sequence for packet in packets], [0xFFFE, 0xFFFF, 0])
        self.assertEqual([packet.rollover_counter for packet in packets], [3, 3, 4])
        self.assertEqual([packet.packet_index for packet in packets], [0x3FFFE, 0x3FFFF, 0x40000])

    def test_suite5_encryption_preserves_header_and_round_trips(self):
        packetizer = H264RtpPacketizer(
            payload_type=96, ssrc=0x12345678, mtu=1200, initial_sequence=12
        )
        packets = packetizer.packetize(b"\0\0\1\x65synthetic-slice", timestamp=33)
        key, salt = bytes(range(32)), bytes(range(14))
        encrypted = encrypt_rtp_packets_suite5(packets, key, salt)
        self.assertEqual(len(encrypted), 1)
        self.assertEqual(encrypted[0][:12], packets[0].data[:12])
        self.assertNotEqual(encrypted[0][12:], packets[0].data[12:])
        self.assertEqual(
            transform_rtp_packet(
                key,
                salt,
                0x12345678,
                packets[0].packet_index,
                encrypted[0],
                12,
            ),
            packets[0].data,
        )


if __name__ == "__main__":
    unittest.main()
