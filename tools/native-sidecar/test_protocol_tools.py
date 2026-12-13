import socket
import struct
import unittest

from dns_probe import ParseError, name_at, parse_dns, summarize
from media_inspect import MediaError, hevc_config, inspect_hevc_payload, parse_rtp
from opack_inspect import AbsoluteTimeRaw, DecodeError, decode, encode, shape
from uuid import UUID


def dns_name(name):
    return b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\0'


def rr(name, kind, value, ttl=120):
    return dns_name(name) + struct.pack('!HHIH', kind, 1, ttl, len(value)) + value


class DnsTests(unittest.TestCase):
    def test_compressed_name_and_resume(self):
        data = dns_name('_rdlink._tcp.local') + b'\x04Test\xc0\x00'
        name, end = name_at(data, len(dns_name('_rdlink._tcp.local')))
        self.assertEqual(name, 'test._rdlink._tcp.local.')
        self.assertEqual(end, len(data))

    def test_cycle_and_truncation(self):
        for value in [b'\xc0\x00', b'\xc0', b'\x05a', b'\x40']:
            with self.subTest(value=value), self.assertRaises(ParseError):
                name_at(value, 0)

    def test_discovery_association_and_txt_redaction(self):
        instance = 'Tablet._rdlink._tcp.local'
        records = [rr('_rdlink._tcp.local', 12, dns_name(instance)),
            rr(instance, 33, struct.pack('!HHH', 0, 0, 12345) + dns_name('Mac.local')),
            rr(instance, 16, b'\x0daccount=TEST!'),
            rr('Mac.local', 1, socket.inet_aton('192.0.2.1')),
            rr('unrelated.local', 1, socket.inet_aton('192.0.2.99'))]
        packet = struct.pack('!6H', 1, 0x8400, 0, 5, 0, 0) + b''.join(records)
        _, response, parsed = parse_dns(packet)
        result = summarize(parsed)
        self.assertTrue(response)
        self.assertEqual(result[0]['txt_keys'], ['account'])
        self.assertEqual(result[0]['endpoints'][0]['addresses'], ['192.0.2.1'])
        self.assertNotIn('TEST!', str(result))
        self.assertNotIn('Tablet', str(result))

    def test_goodbye_is_not_advertised(self):
        item = {'owner': '_rdlink._tcp.local.', 'type': 12, 'target': 'x.local.', 'ttl': 0}
        self.assertFalse(summarize([item])[0]['advertised'])

    def test_bad_record_and_count(self):
        for value in [struct.pack('!6H', 0, 0x8400, 0, 513, 0, 0),
                      struct.pack('!6H', 0, 0x8400, 0, 1, 0, 0) + rr('x', 16, b'\x04a')]:
            with self.assertRaises(ParseError):
                parse_dns(value)


class OpackTests(unittest.TestCase):
    def test_known_vectors_and_reference(self):
        # Handwritten public-format vectors, not a synthetic Sidecar session.
        self.assertEqual(decode(bytes.fromhex('e1436d736701')), {'msg': True})
        self.assertEqual(decode(bytes.fromhex('d243616263a0')), ['abc', 'abc'])
        self.assertEqual(decode(bytes.fromhex('df090a03')), [1, 2])
        self.assertEqual(decode(bytes.fromhex('ef41610403')), {'a': None})
        self.assertEqual(decode(bytes.fromhex('31ffff')), 65535)

    def test_invalid_inputs(self):
        for value in [b'', b'\xa0', b'\x61', b'\x44abc', b'\x41\xff',
                      b'\xd1', b'\xef\x41a', b'\x01\x01', b'\xe1\xd0\x01',
                      b'\xe2\x41a\x01\x41a\x02', b'\xd1' * 34 + b'\x04']:
            with self.subTest(value=value), self.assertRaises(DecodeError):
                decode(value)

    def test_shape_omits_values(self):
        result = shape({'msg': 'PRIVATE', 'payload': b'PRIVATE', 'PRIVATE': None})
        self.assertNotIn('PRIVATE', str(result))

    def test_encoder_golden_vectors(self):
        vectors = [
            (None, '04'), (False, '02'), (True, '01'), (0, '08'),
            (39, '2f'), (40, '3028'), (255, '30ff'), (256, '310001'),
            (65535, '31ffff'), (65536, '3200000100'),
            (2**32, '330000000001000000'), ('abc', '43616263'),
            (b'abc', '73616263'), ({'a': True}, 'e1416101'),
            (['abc', 'abc'], 'd24361626343616263'),
            (UUID(int=1), '05' + '00' * 15 + '01'),
            (AbsoluteTimeRaw(bytes(range(8))), '06' + bytes(range(8)).hex()),
        ]
        for value, expected in vectors:
            with self.subTest(value=repr(value)):
                encoded = encode(value)
                self.assertEqual(encoded.hex(), expected)
                self.assertEqual(decode(encoded), value)

    def test_encoder_long_values_and_indefinite_containers(self):
        text = 'é' * 20
        raw = text.encode('utf-8')
        self.assertEqual(encode(text), b'\x61' + bytes([len(raw)]) + raw)
        self.assertEqual(decode(encode(text)), text)
        data = bytes(range(256))
        self.assertEqual(encode(data), b'\x92\x00\x01' + data)
        self.assertEqual(decode(encode(data)), data)
        values = list(range(15))
        self.assertEqual(encode(values)[0], 0xDF)
        self.assertEqual(encode(values)[-1], 0x03)
        self.assertEqual(decode(encode(values)), values)
        mapping = {str(i): i for i in range(15)}
        self.assertEqual(encode(mapping)[0], 0xEF)
        self.assertEqual(encode(mapping)[-1], 0x03)
        self.assertEqual(decode(encode(mapping)), mapping)

    def test_encoder_rejects_ambiguous_or_unbounded_values(self):
        for value in [-1, float('inf'), object(), AbsoluteTimeRaw(b'bad')]:
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                encode(value)
        with self.assertRaises(ValueError):
            encode(bytes(2 * 1024 * 1024 + 1))
        nested = []
        for _ in range(34):
            nested = [nested]
        with self.assertRaises(ValueError):
            encode(nested)


class MediaTests(unittest.TestCase):
    def test_rtp_extension_and_padding(self):
        header = struct.pack('!BBHII', 0xB1, 0xE0, 65535, 123, 456)
        packet = header + bytes(4) + struct.pack('!HH', 0xBEDE, 1) + bytes(4) + b'\x40\x01x' + b'\0\x02'
        meta, payload = parse_rtp(packet)
        self.assertTrue(meta['marker'])
        self.assertEqual(meta['sequence'], 65535)
        self.assertEqual(payload, b'\x40\x01x')

    def test_bad_rtp_bounds(self):
        for packet in [b'', bytes(12), b'\x91\x60' + bytes(10),
                       b'\xa0\x60' + bytes(10) + b'\0',
                       b'\x90\x60' + bytes(10) + b'\xbe\xde\xff\xff']:
            with self.assertRaises(MediaError):
                parse_rtp(packet)

    def test_hevc_single_fragment_aggregation(self):
        self.assertEqual(inspect_hevc_payload(b'\x40\x01x')['nal_type'], 32)
        fu = inspect_hevc_payload(b'\x62\x01\x93x')
        self.assertTrue(fu['start'])
        self.assertFalse(fu['end'])
        self.assertEqual(fu['original_nal_type'], 19)
        ap = inspect_hevc_payload(b'\x60\x01\x00\x03\x40\x01x\x00\x03\x42\x01y')
        self.assertEqual(ap['units'][0]['nal_type'], 32)
        for data in [b'\x40\0', b'\x62\x01\xd3x', b'\x60\x01', b'\x60\x01\x00\x05x',
                     b'\x60\x01\x00\x03\x40\x01x']:
            with self.assertRaises(MediaError):
                inspect_hevc_payload(data)

    def test_hvcc_bounds_and_type(self):
        header = bytearray(23)
        header[0], header[1], header[12], header[21], header[22] = 1, 1, 120, 3, 1
        config = bytes(header) + b'\xa0\x00\x01\x00\x03\x40\x01x'
        parsed = hevc_config(config)
        self.assertEqual(parsed['nal_length_bytes'], 4)
        self.assertEqual(parsed['arrays'][0]['nal_type'], 32)
        with self.assertRaises(MediaError):
            hevc_config(config[:-1])


if __name__ == '__main__':
    unittest.main()
