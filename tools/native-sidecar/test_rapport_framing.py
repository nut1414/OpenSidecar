import unittest

from rapport_framing import RapportFrameDecoder, decode_header, encode_header


class RapportHeaderTests(unittest.TestCase):
    def test_native_tag_vectors_use_big_endian_24_bit_length(self):
        self.assertEqual(encode_header(0x08, 0x123456), bytes.fromhex("08 12 34 56"))
        self.assertEqual(encode_header(0x0C, 0x010203), bytes.fromhex("0c 01 02 03"))
        self.assertEqual(encode_header(0x22, 0), bytes.fromhex("22 00 00 00"))

    def test_round_trip_boundary_lengths(self):
        for tag in (0x08, 0x0C, 0x22, 0xFF):
            for length in (0, 1, 0xFFFF, 0x10000, 0xFFFFFF):
                with self.subTest(tag=tag, length=length):
                    self.assertEqual(decode_header(encode_header(tag, length)), (tag, length))

    def test_rejects_invalid_tag_or_length(self):
        for tag in (-1, 256, True, 1.0):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                encode_header(tag, 0)
        for length in (-1, 0x1000000, True, 1.0):
            with self.subTest(length=length), self.assertRaises(ValueError):
                encode_header(0x08, length)

    def test_decode_requires_exactly_four_bytes(self):
        for header in (b"", b"\x08\x00\x00", b"\x08\x00\x00\x00\x00"):
            with self.subTest(header=header), self.assertRaises(ValueError):
                decode_header(header)
        with self.assertRaises(TypeError):
            decode_header("\x08\x00\x00\x00")


class RapportFrameDecoderTests(unittest.TestCase):
    def test_handles_split_header_and_body(self):
        frame = encode_header(0x08, 5) + b"hello"
        decoder = RapportFrameDecoder()

        self.assertEqual(decoder.feed(frame[:2]), [])
        self.assertEqual(decoder.pending_bytes, 2)
        self.assertEqual(decoder.feed(frame[2:7]), [])
        self.assertEqual(decoder.pending_bytes, 7)
        self.assertEqual(decoder.feed(frame[7:]), [frame])
        self.assertEqual(decoder.pending_bytes, 0)

    def test_returns_coalesced_frames_in_order_and_keeps_partial_tail(self):
        first = encode_header(0x08, 2) + b"ab"
        second = encode_header(0x0C, 3) + b"xyz"
        third = encode_header(0x22, 4) + b"tail"
        decoder = RapportFrameDecoder()

        self.assertEqual(decoder.feed(first + second + third[:6]), [first, second])
        self.assertEqual(decoder.pending_bytes, 6)
        self.assertEqual(decoder.feed(third[6:]), [third])
        self.assertEqual(decoder.pending_bytes, 0)

    def test_zero_length_frame_and_empty_reads(self):
        decoder = RapportFrameDecoder()
        frame = encode_header(0x22, 0)
        self.assertEqual(decoder.feed(b""), [])
        self.assertEqual(decoder.feed(frame), [frame])

    def test_rejects_oversized_advertised_body_and_clears_buffer(self):
        decoder = RapportFrameDecoder(max_frame_length=8)
        with self.assertRaisesRegex(ValueError, "exceeds configured limit"):
            decoder.feed(encode_header(0x08, 9))
        self.assertEqual(decoder.pending_bytes, 0)

    def test_validates_limit_and_input_types(self):
        for value in (-1, 0x1000000, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                RapportFrameDecoder(value)
        decoder = RapportFrameDecoder()
        with self.assertRaises(TypeError):
            decoder.feed("not bytes")


if __name__ == "__main__":
    unittest.main()
