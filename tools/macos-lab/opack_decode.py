"""Offline decoder for the Sidecar relay event payloads (Apple OPACK).

The `com.apple.sidecar` event bodies captured by sidecar_relay_bytes_capture.py
are serialized with Apple's OPACK format (the same compact encoding RapportKit /
CompanionLink use), with an embedded CFBinaryPlist (`bplist00`) for the AVC
media options. This module decodes OPACK values and offers a lenient token
walker plus helpers to pull out the readable structure from a framed message.

Confirmed tag grammar (derived from the captured data and cross-checked):
  0x01            -> True
  0x02            -> False
  0x03            -> None
  0x30..0x33      -> unsigned int, 1/2/4/8 little-endian bytes
  0x40..0x60      -> UTF-8 string, length = tag - 0x40
  0x61            -> UTF-8 string, 1-byte length prefix
  0x62            -> UTF-8 string, 2-byte LE length prefix
  0x70..0x90      -> data (bytes), length = tag - 0x70
  0x91 / 0x92     -> data, 1 / 2-byte LE length prefix
  0xD0..0xDF      -> array, count = tag - 0xD0
  0xE0..0xEF      -> dict,  count = tag - 0xE0  (count key/value pairs)
0x08..0x2F are treated as small integers (tag - 0x08); this range is not
exercised by the captured config dicts and is best-effort. Unknown tags raise.
"""
import json
import sys


class OpackError(Exception):
    pass


def decode(data, i=0):
    """Decode one OPACK value at offset i; returns (value, next_offset)."""
    if i >= len(data):
        raise OpackError('eof')
    b = data[i]
    i += 1
    if b == 0x01:
        return True, i
    if b == 0x02:
        return False, i
    if b == 0x03:
        return None, i
    if 0x08 <= b <= 0x2F:
        return b - 0x08, i
    if 0x30 <= b <= 0x33:
        n = 1 << (b - 0x30)
        return int.from_bytes(data[i:i + n], 'little'), i + n
    if 0x40 <= b <= 0x60:
        n = b - 0x40
        return data[i:i + n].decode('utf-8', 'replace'), i + n
    if b == 0x61:
        n = data[i]
        return data[i + 1:i + 1 + n].decode('utf-8', 'replace'), i + 1 + n
    if b == 0x62:
        n = int.from_bytes(data[i:i + 2], 'little')
        return data[i + 2:i + 2 + n].decode('utf-8', 'replace'), i + 2 + n
    if 0x70 <= b <= 0x90:
        n = b - 0x70
        return {'data_hex': data[i:i + n].hex()}, i + n
    if b == 0x91:
        n = data[i]
        return {'data_hex': data[i + 1:i + 1 + n].hex()}, i + 1 + n
    if b == 0x92:
        n = int.from_bytes(data[i:i + 2], 'little')
        return {'data_hex': data[i + 2:i + 2 + n].hex(), 'data_len': n}, i + 2 + n
    if 0xD0 <= b <= 0xDF:
        count = b - 0xD0
        out = []
        for _ in range(count):
            value, i = decode(data, i)
            out.append(value)
        return out, i
    if 0xE0 <= b <= 0xEF:
        count = b - 0xE0
        out = {}
        for _ in range(count):
            key, i = decode(data, i)
            value, i = decode(data, i)
            out[key if isinstance(key, str) else str(key)] = value
        return out, i
    raise OpackError('unknown tag 0x%02x at offset %d' % (b, i - 1))


def decode_dict_after(data, key):
    """Decode the OPACK dict that immediately follows the OPACK string `key`
    (e.g. b'defaults'). Returns the dict, or None if not found/parsable."""
    marker = bytes([0x40 + len(key)]) + key.encode()
    at = data.find(marker)
    if at < 0:
        return None
    try:
        value, _ = decode(data, at + len(marker))
        return value
    except OpackError:
        return None


def printable_tokens(data, min_run=3):
    """ASCII runs in the payload (service names, field names), for orientation."""
    runs, cur = [], []
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            cur.append(chr(byte))
        else:
            if len(cur) >= min_run:
                runs.append(''.join(cur))
            cur = []
    if len(cur) >= min_run:
        runs.append(''.join(cur))
    return runs


if __name__ == '__main__':
    raw = bytes.fromhex(sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read().strip())
    print(json.dumps({'strings': printable_tokens(raw),
                      'defaults': decode_dict_after(raw, 'defaults')}, indent=2))
