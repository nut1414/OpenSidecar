"""Wire vectors and hostile inputs, independent of an attached iPad."""
import random
import struct
import unittest
import zlib

from ncm_codec import Block, Limits, NcmError, Parameters, Receiver, decode, encode


FRAME = bytes.fromhex("ffffffffffff0200000000010800") + b"hello"
LIMIT = Limits(131072, 4, 0, 4)
PARAMS = Parameters(3, LIMIT, LIMIT)


def wire16():
    # NTH12 + NDP16 + two pad bytes: Ethernet payload offset 30+14=44.
    return bytes.fromhex("4e434d480c002a0031000c00"
                         "4e434d30100000001e001300000000000000") + FRAME


def wire32():
    return (bytes.fromhex("6e636d6810002a004300000010000000"
                          "6e636d30200000000000000000000000"
                          "30000000130000000000000000000000") + FRAME)


def change(data, offset, fmt, value):
    data = bytearray(data)
    struct.pack_into(fmt, data, offset, value)
    return bytes(data)


class CodecTests(unittest.TestCase):
    def test_handwritten_16(self):
        self.assertEqual(decode(wire16(), PARAMS), Block(16, 42, (FRAME,)))
        self.assertEqual(encode([FRAME], PARAMS, sequence=42), wire16())

    def test_handwritten_32(self):
        # Divisor2 allows frame start48 (payload62) without padding.
        limits = Limits(131072, 2, 0, 4)
        params = Parameters(3, limits, limits)
        self.assertEqual(decode(wire32(), params, bits=32), Block(32, 42, (FRAME,)))
        self.assertEqual(encode([FRAME], params, bits=32, sequence=42), wire32())

    def test_parameters_reserved_ignored(self):
        raw = struct.pack("<HHIHHHHIHHHH", 28, 0xffff, 16384, 4, 0, 4,
                          0xffff, 32768, 8, 2, 8, 0)
        params = Parameters.parse(raw)
        self.assertEqual(params.formats, 3)
        self.assertEqual(params.incoming.max_size, 16384)
        self.assertEqual(params.outgoing.max_size, 32768)
        self.assertEqual(params.outgoing.frame_cap, 256)
        for n in range(28):
            with self.assertRaises(NcmError):
                Parameters.parse(raw[:n])
        for offset, fmt, value in ((0, "<H", 27), (2, "<H", 2), (8, "<H", 0),
                                   (10, "<H", 4), (12, "<H", 3), (24, "<H", 12)):
            with self.assertRaises(NcmError):
                Parameters.parse(change(raw, offset, fmt, value))

    def test_all_truncations_and_header_mutations(self):
        for data, bits in ((wire16(), 16), (encode([FRAME], PARAMS, bits=32), 32)):
            for n in range(len(data)):
                with self.assertRaises(NcmError):
                    decode(data[:n], PARAMS, bits=bits)
            with self.assertRaises(NcmError):
                decode(data + b"\0", PARAMS, bits=bits)
            for offset, fmt, value in ((0, "<I", 0), (4, "<H", 0),
                                       (8, "<H" if bits == 16 else "<I", len(data) + 1)):
                with self.assertRaises(NcmError):
                    decode(change(data, offset, fmt, value), PARAMS, bits=bits)

    def test_alignment_uses_payload_and_outgoing_limits(self):
        params = Parameters(3, Limits(32768, 4, 0, 4), Limits(32768, 16, 3, 8))
        data = encode([FRAME, FRAME], params)
        ndp = struct.unpack_from("<H", data, 10)[0]
        self.assertEqual(ndp % 8, 0)
        for pos in (ndp + 8, ndp + 12):
            start = struct.unpack_from("<H", data, pos)[0]
            self.assertEqual((start + 14) % 16, 3)
        peer = Parameters(3, params.outgoing, params.incoming)
        self.assertEqual(decode(data, peer).frames, (FRAME, FRAME))
        with self.assertRaises(NcmError):
            decode(data, params)

    def test_crc_padding_and_known_checksum(self):
        self.assertEqual(zlib.crc32(b"123456789"), 0xcbf43926)
        for bits in (16, 32):
            data = encode([FRAME], PARAMS, crc=True, bits=bits)
            self.assertEqual(decode(data, PARAMS, crc=True, bits=bits).frames,
                             (FRAME.ljust(60, b"\0"),))
            with self.assertRaises(NcmError):
                decode(data, PARAMS, bits=bits)  # Wrong negotiated CRC mode.
            with self.assertRaises(NcmError):
                decode(data[:-1] + bytes([data[-1] ^ 1]), PARAMS, crc=True, bits=bits)
        with self.assertRaises(NcmError):
            encode([FRAME], PARAMS, crc=True, max_frame=59)

    def test_zero_length_needs_actual_short_packet(self):
        for bits in (16, 32):
            data = encode([FRAME], PARAMS, bits=bits)
            data = change(data, 8, "<H" if bits == 16 else "<I", 0)
            with self.assertRaises(NcmError):
                decode(data, PARAMS, bits=bits)
            self.assertEqual(decode(data, PARAMS, bits=bits, short_packet=True).frames, (FRAME,))
            exact = Parameters(3, Limits(len(data), 4, 0, 4), LIMIT)
            with self.assertRaises(NcmError):
                decode(data, exact, bits=bits, short_packet=True)

    def test_chained_tables_and_cycles(self):
        for bits in (16, 32):
            header, table_size, entry_pos = (12, 16, 8) if bits == 16 else (16, 32, 16)
            first, second = header, header + table_size
            start1 = second + table_size
            start1 += (-(start1 + 14)) % 4
            start2 = start1 + len(FRAME)
            start2 += (-(start2 + 14)) % 4
            data = bytearray(start2 + len(FRAME))
            nth = "<4sHHHH" if bits == 16 else "<4sHHII"
            struct.pack_into(nth, data, 0, b"NCMH" if bits == 16 else b"ncmh",
                             header, 0, len(data), first)
            for table, nxt, start in ((first, second, start1), (second, 0, start2)):
                if bits == 16:
                    struct.pack_into("<4sHHHHHH", data, table, b"NCM0", table_size,
                                     nxt, start, len(FRAME), 0, 0)
                else:
                    struct.pack_into("<4sHHIIIIII", data, table, b"ncm0", table_size,
                                     0, nxt, 0, start, len(FRAME), 0, 0)
                data[start:start + len(FRAME)] = FRAME
            self.assertEqual(decode(bytes(data), PARAMS, bits=bits).frames, (FRAME, FRAME))
            link_pos = second + (6 if bits == 16 else 8)
            with self.assertRaises(NcmError):
                decode(change(data, link_pos, "<H" if bits == 16 else "<I", first), PARAMS, bits=bits)
            with self.assertRaises(NcmError):
                decode(change(data, second + entry_pos, "<H" if bits == 16 else "<I", start1), PARAMS, bits=bits)

    def test_table_and_entry_corruption(self):
        data = wire16()
        for offset, fmt, value in ((10, "<H", 13), (12, "<I", 0), (16, "<H", 12),
                                   (16, "<H", 100), (18, "<H", 12), (20, "<H", 14),
                                   (20, "<H", 31), (22, "<H", 13), (22, "<H", 100),
                                   (24, "<H", 30), (26, "<H", 1)):
            with self.assertRaises(NcmError):
                decode(change(data, offset, fmt, value), PARAMS)
        # Frame points to the NDP itself, with otherwise valid alignment/length.
        with self.assertRaises(NcmError):
            decode(change(data, 20, "<H", 14), PARAMS)
        longer = change(data + b"\0" * 4, 8, "<H", len(data) + 4)
        longer = change(longer, 16, "<H", 20)
        longer = change(longer, 28, "<I", (19 << 16) | 30)
        with self.assertRaises(NcmError):
            decode(longer, PARAMS)  # Valid-looking entry after zero terminator.

    def test_format_size_and_count_limits(self):
        with self.assertRaises(NcmError):
            encode([FRAME], Parameters(1, LIMIT, LIMIT), bits=32)
        for frames in ([], [b"x" * 13], [b"x" * 1515], [FRAME] * 257):
            with self.assertRaises(NcmError):
                encode(frames, PARAMS)
        restricted = Parameters(3, Limits(128, 4, 0, 4), Limits(128, 4, 0, 4, 1))
        with self.assertRaises(NcmError):
            encode([FRAME, FRAME], restricted)
        with self.assertRaises(NcmError):
            encode([b"x" * 200], restricted)
        frames = [b"x" * 16014] * 5
        with self.assertRaises(NcmError):
            encode(frames, PARAMS, bits=16, max_frame=16014)
        data = encode(frames, PARAMS, bits=32, max_frame=16014)
        self.assertGreater(len(data), 65535)
        self.assertEqual(decode(data, PARAMS, bits=32, max_frame=16014).frames, tuple(frames))

    def test_deterministic_mutations_are_bounded(self):
        rng = random.Random(20261009)
        for bits in (16, 32):
            original = encode([FRAME] * 3, PARAMS, bits=bits, crc=True)
            for _ in range(1000):
                data = bytearray(original)
                for _ in range(rng.randrange(1, 5)):
                    data[rng.randrange(len(data))] ^= rng.randrange(1, 256)
                try:
                    decoded = decode(bytes(data), PARAMS, bits=bits, crc=True)
                    self.assertLessEqual(len(decoded.frames), 256)
                except NcmError:
                    pass  # Structural/CRC failures must not leak struct/index errors.

    def test_reassembly_every_split_and_multiple_blocks(self):
        for bits in (16, 32):
            data = encode([FRAME], PARAMS, bits=bits)
            for split in range(len(data) + 1):
                receiver = Receiver(PARAMS, bits=bits)
                result = receiver.feed(data[:split]) + receiver.feed(data[split:], short_packet=True)
                self.assertEqual(result, (Block(bits, 0, (FRAME,)),))
            receiver = Receiver(PARAMS, bits=bits)
            self.assertEqual(len(receiver.feed(data + data + data, short_packet=True)), 3)

    def test_reassembly_zero_length_and_terminal_errors(self):
        data = change(wire16(), 8, "<H", 0)
        receiver = Receiver(PARAMS)
        self.assertEqual(receiver.feed(data[:20]), ())
        self.assertEqual(receiver.feed(data[20:]), ())
        self.assertEqual(receiver.feed(b"", short_packet=True), (Block(16, 42, (FRAME,)),))
        receiver = Receiver(PARAMS)
        with self.assertRaises(NcmError):
            receiver.feed(wire16()[:-1], short_packet=True)
        self.assertTrue(receiver.failed)
        with self.assertRaises(NcmError):
            receiver.feed(wire16())
        receiver = Receiver(PARAMS)
        with self.assertRaises(NcmError):
            receiver.feed(wire16() + b"broken", short_packet=True)
        # No partial successes escape when a later block in the call is broken.
        self.assertTrue(receiver.failed)
        receiver = Receiver(PARAMS)
        with self.assertRaises(NcmError):
            receiver.feed(b"x" * (1024 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
