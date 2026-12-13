"""Bounded, offline OPACK decoding using pyatv's documented public subset.

No encryption, account authentication or live messages. Output reports structure,
field names and lengths, never values. Sidecar compatibility remains unverified.
See THIRD_PARTY.md for the reference implementation and MIT notice.
"""
import argparse
from dataclasses import dataclass
import json
import math
from pathlib import Path
import struct
from uuid import UUID


class DecodeError(ValueError):
    pass


MAX_OPACK_BYTES = 2 * 1024 * 1024


FIELD_NAMES = set('msg code error underlyingError sessionUUID serverCapabilities '
    'displayCapabilities displayModes resolution width height scale Codec MinBitrate '
    'MaxBitrate LowLatency Transport SRTPCipherSuite idsDeviceIdentifier accountID '
    'replyRequired remoteInitiation ProductType deviceGeneration payload '
    '_i _t _c _x _em _ec _sid'.split())


@dataclass(frozen=True)
class AbsoluteTimeRaw:
    data: bytes


class Decoder:
    def __init__(self, data):
        if len(data) > MAX_OPACK_BYTES:
            raise DecodeError('OPACK input exceeds 2 MiB')
        self.data, self.offset, self.objects, self.nodes = data, 0, [], 0

    def take(self, n):
        if n < 0 or self.offset + n > len(self.data):
            raise DecodeError('Truncated OPACK value')
        data = self.data[self.offset:self.offset + n]
        self.offset += n
        return data

    def value(self, depth=0):
        self.nodes += 1
        if depth > 32 or self.nodes > 10000:
            raise DecodeError('OPACK nesting/node budget exceeded')
        tag = self.take(1)[0]
        cache = True
        if tag in (1, 2, 4):
            return {1: True, 2: False, 4: None}[tag]
        if 8 <= tag <= 0x2F:
            return tag - 8
        if tag == 5:
            value = UUID(bytes=self.take(16))
        elif tag == 6:
            value = AbsoluteTimeRaw(self.take(8))
        elif 0x30 <= tag <= 0x33:
            value = int.from_bytes(self.take(1 << (tag - 0x30)), 'little')
        elif tag in (0x35, 0x36):
            value = struct.unpack('<f' if tag == 0x35 else '<d', self.take(4 if tag == 0x35 else 8))[0]
        elif 0x40 <= tag <= 0x64 or 0x70 <= tag <= 0x94:
            is_text = tag <= 0x64
            base = 0x40 if is_text else 0x70
            if tag <= base + 0x20:
                n = tag - base
            else:
                width = tag - (0x60 if is_text else 0x90)
                if not is_text:
                    width = 1 << (width - 1)
                n = int.from_bytes(self.take(width), 'little')
            value = self.take(n)
            if is_text:
                try:
                    value = value.decode('utf-8')
                except UnicodeDecodeError as error:
                    raise DecodeError('Invalid OPACK UTF-8') from error
        elif 0xD0 <= tag <= 0xEF:
            is_dict = tag >= 0xE0
            count = tag & 15
            value = {} if is_dict else []
            cache = False
            index = 0
            while count == 15 or index < count:
                if count == 15 and self.data[self.offset:self.offset + 1] == b'\x03':
                    self.offset += 1
                    break
                item = self.value(depth + 1)
                if is_dict:
                    try:
                        if item in value:
                            raise DecodeError('Duplicate OPACK dictionary key')
                        value[item] = self.value(depth + 1)
                    except TypeError as error:
                        raise DecodeError('Unhashable OPACK dictionary key') from error
                else:
                    value.append(item)
                index += 1
        elif 0xA0 <= tag <= 0xC4:
            index = tag - 0xA0 if tag <= 0xC0 else int.from_bytes(self.take(tag - 0xC0), 'little')
            if index >= len(self.objects):
                raise DecodeError('Invalid OPACK object reference')
            return self.objects[index]
        else:
            raise DecodeError(f'Unsupported OPACK tag 0x{tag:02x}')
        if cache and value not in self.objects:
            self.objects.append(value)
        return value


def encode(value):
    """Encode a bounded OPACK subset without object-reference compression.

    This is a general serialization primitive only. Sidecar request schemas and
    encrypted Rapport framing remain separate and unverified.
    """
    nodes = 0

    def length_prefix(length, *, text):
        if length <= 32:
            return bytes([(0x40 if text else 0x70) + length])
        if text:
            width = max(1, (length.bit_length() + 7) // 8)
            if width > 4:
                raise ValueError('OPACK string length exceeds four-byte prefix')
            return bytes([0x60 + width]) + length.to_bytes(width, 'little')
        for width, tag in ((1, 0x91), (2, 0x92), (4, 0x93), (8, 0x94)):
            if length < 1 << (8 * width):
                return bytes([tag]) + length.to_bytes(width, 'little')
        raise ValueError('OPACK data length exceeds eight-byte prefix')

    def pack(item, depth=0):
        nonlocal nodes
        nodes += 1
        if depth > 32 or nodes > 10000:
            raise ValueError('OPACK nesting/node budget exceeded')
        if item is True:
            return b'\x01'
        if item is False:
            return b'\x02'
        if item is None:
            return b'\x04'
        if isinstance(item, UUID):
            return b'\x05' + item.bytes
        if isinstance(item, AbsoluteTimeRaw):
            if len(item.data) != 8:
                raise ValueError('OPACK absolute-time payload must be eight bytes')
            return b'\x06' + item.data
        if isinstance(item, int):
            if item < 0:
                raise ValueError('Negative OPACK integer encoding is not verified')
            if item < 40:
                return bytes([item + 8])
            for width, tag in ((1, 0x30), (2, 0x31), (4, 0x32), (8, 0x33)):
                if item < 1 << (8 * width):
                    return bytes([tag]) + item.to_bytes(width, 'little')
            raise ValueError('OPACK integer exceeds eight-byte representation')
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ValueError('Non-finite OPACK floats are not supported')
            return b'\x36' + struct.pack('<d', item)
        if isinstance(item, str):
            if len(item) > MAX_OPACK_BYTES:
                raise ValueError('OPACK string exceeds 2 MiB')
            raw = item.encode('utf-8')
            if len(raw) > MAX_OPACK_BYTES:
                raise ValueError('OPACK string exceeds 2 MiB')
            return length_prefix(len(raw), text=True) + raw
        if isinstance(item, bytes):
            if len(item) > MAX_OPACK_BYTES:
                raise ValueError('OPACK data exceeds 2 MiB')
            return length_prefix(len(item), text=False) + item
        if isinstance(item, (list, tuple, dict)):
            is_dict = isinstance(item, dict)
            entries = list(item.items()) if is_dict else list(item)
            marker = 0xE0 if is_dict else 0xD0
            if len(entries) <= 14:
                prefix = bytes([marker + len(entries)])
                terminator = b''
            else:
                prefix = bytes([marker + 15])
                terminator = b'\x03'
            result = bytearray(prefix)
            children = (part for pair in entries for part in pair) if is_dict else iter(entries)
            for child in children:
                encoded = pack(child, depth + 1)
                if len(result) + len(encoded) + len(terminator) > MAX_OPACK_BYTES:
                    raise ValueError('OPACK output exceeds 2 MiB')
                result.extend(encoded)
            result.extend(terminator)
            return bytes(result)
        raise ValueError('Unsupported OPACK value type: ' + type(item).__name__)

    result = pack(value)
    if len(result) > MAX_OPACK_BYTES:
        raise ValueError('OPACK output exceeds 2 MiB')
    return result


def decode(data):
    reader = Decoder(data)
    value = reader.value()
    if reader.offset != len(data):
        raise DecodeError('Trailing OPACK bytes')
    return value


def shape(value):
    if isinstance(value, dict):
        return {'type': 'dictionary', 'entries': [
            {'key': key if isinstance(key, str) and key in FIELD_NAMES else
                {'type': type(key).__name__, **({'length': len(key)} if isinstance(key, (str, bytes)) else {})},
             'value': shape(item)} for key, item in value.items()]}
    if isinstance(value, list):
        return {'type': 'array', 'items': [shape(item) for item in value]}
    if isinstance(value, (str, bytes)):
        return {'type': 'string' if isinstance(value, str) else 'bytes', 'length': len(value)}
    return {'type': type(value).__name__}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='A plaintext OPACK payload, not an encrypted stream')
    args = parser.parse_args()
    try:
        if args.input.stat().st_size > 2 * 1024 * 1024:
            raise DecodeError('OPACK input exceeds 2 MiB')
        print(json.dumps({'profile': 'pyatv-public-opack-subset',
            'sidecar_wire_compatibility': 'unverified', 'structure': shape(decode(args.input.read_bytes()))}, indent=2))
    except (OSError, DecodeError) as error:
        parser.exit(2, str(error) + '\n')
