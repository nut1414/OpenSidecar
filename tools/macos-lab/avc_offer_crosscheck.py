"""Offline cross-check: the Windows clone's AVC-offer bplist vs the captured Mac.

Device-free. Pulls the captured avc bplist out of a bytes-capture log, decodes
the RemoteEndpointInfo and (decompressed) MediaBlob protobufs for reference, and
re-encodes an AVC offer with a faithful Python port of the clone's
`BuildSidecarAvcOfferBinaryPlist` (src/OpenSidecarEncoder/SidecarAvcOfferBinaryPlist.h)
using the captured inputs. It then reports whether the clone's output is
byte-identical and, regardless, whether it is semantically equal (same
CFDictionary) to the Mac's.

Usage: python avc_offer_crosscheck.py [run-logs/sidecar-relay-bytes-*.log]
"""
import glob
import json
import plistlib
import re
import sys
import zlib

sys.path.insert(0, __import__('os').path.dirname(__file__))
import opack_decode as op


def load_dinit_body(log_path):
    best = b''
    with open(log_path, encoding='utf-8') as stream:
        for line in stream:
            if '"bytes_message"' not in line:
                continue
            # Accept both the sanitized capture log (bare JSON per line) and a
            # direct lldb observer log, whose lines start with the OS2_BYTES marker.
            line = line.strip()
            if line.startswith('OS2_BYTES '):
                line = line[len('OS2_BYTES '):]
            try:
                row = json.loads(line)
            except ValueError:
                continue
            for field in row.get('fields', []):
                m = re.match(r'#\d+=d\d+:([0-9a-f]*)$', field)
                if m and len(m.group(1)) > len(best) * 2:
                    best = bytes.fromhex(m.group(1))
    return best


def extract_avc_bplist(dinit_body):
    h = dinit_body.hex()
    at = h.find('62706c6973743030')
    if at < 0:
        return None
    bp = bytes.fromhex(h[at:])
    for cut in range(len(bp), 8, -1):
        try:
            plistlib.loads(bp[:cut])
            return bp[:cut]
        except Exception:
            pass
    return None


def pb_varint(data, i):
    shift = result = 0
    while True:
        b = data[i]; i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7


def pb_fields(data):
    i, out = 0, []
    while i < len(data):
        tag, i = pb_varint(data, i)
        field, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = pb_varint(data, i); out.append((field, 'varint', v))
        elif wt == 2:
            n, i = pb_varint(data, i); out.append((field, 'bytes', data[i:i + n])); i += n
        elif wt == 5:
            out.append((field, 'i32', int.from_bytes(data[i:i + 4], 'little'))); i += 4
        elif wt == 1:
            out.append((field, 'i64', int.from_bytes(data[i:i + 8], 'little'))); i += 8
        else:
            raise ValueError('wiretype %d' % wt)
    return out


def _append_length(objects, marker, length):
    if length < 15:
        objects.append(marker | length); return
    objects.append(marker | 0x0F)
    width = 1 if length <= 0xFF else 2 if length <= 0xFFFF else 4 if length <= 0xFFFFFFFF else 8
    exponent = {1: 0, 2: 1, 4: 2, 8: 3}[width]
    objects.append(0x10 | exponent)
    objects += list(length.to_bytes(width, 'big'))


def clone_build_avc_bplist(compressed_blob, call_id, endpoint_info):
    """Faithful port of the clone's BuildSidecarAvcOfferBinaryPlist."""
    objects, offsets = [], []
    offsets.append(8)
    objects.append(0xD4)
    objects += [1, 3, 5, 7, 2, 4, 6, 8]

    def append_string(s):
        b = s.encode('ascii')
        _append_length(objects, 0x50, len(b)); objects.extend(b)

    def append_object(fn):
        offsets.append(8 + len(objects)); fn()

    append_object(lambda: append_string('avcMediaStreamNegotiatorMediaBlob'))
    append_object(lambda: (_append_length(objects, 0x40, len(compressed_blob)), objects.extend(compressed_blob)))
    append_object(lambda: append_string('avcMediaStreamNegotiatorMode'))
    append_object(lambda: objects.extend([0x10, 0x01]))
    append_object(lambda: append_string('avcMediaStreamOptionCallID'))
    append_object(lambda: append_string(call_id))
    append_object(lambda: append_string('avcMediaStreamOptionRemoteEndpointInfo'))
    append_object(lambda: (_append_length(objects, 0x40, len(endpoint_info)), objects.extend(endpoint_info)))

    largest = max(offsets)
    ow = 1 if largest <= 0xFF else 2 if largest <= 0xFFFF else 4
    table_pos = 8 + len(objects)
    out = bytearray(b'bplist00') + bytes(objects)
    for off in offsets:
        out += off.to_bytes(ow, 'big')
    out += bytes(6) + bytes([ow, 1]) + (9).to_bytes(8, 'big') + (0).to_bytes(8, 'big') + table_pos.to_bytes(8, 'big')
    return bytes(out)


def main():
    logs = sys.argv[1:] or sorted(glob.glob('run-logs/sidecar-relay-bytes-*.log'))
    if not logs:
        print('no bytes-capture log found'); return 2
    body = load_dinit_body(logs[-1])
    bp = extract_avc_bplist(body)
    if not bp:
        print('no avc bplist in', logs[-1]); return 2
    mac = plistlib.loads(bp)
    rei = mac['avcMediaStreamOptionRemoteEndpointInfo']
    blob = mac['avcMediaStreamNegotiatorMediaBlob']
    call = mac['avcMediaStreamOptionCallID']

    print('== captured avc keys ==', sorted(mac))
    print('mode =', mac['avcMediaStreamNegotiatorMode'])
    print('callID len =', len(call))
    print('RemoteEndpointInfo protobuf:')
    for f, t, v in pb_fields(rei):
        print('   field', f, t, v if t != 'bytes' else v.decode('latin-1'))
    print('MediaBlob: zlib hdr', blob[:2].hex(), 'comp', len(blob), '-> raw', len(zlib.decompress(blob)))

    clone = clone_build_avc_bplist(blob, call, rei)
    print('\n== clone port vs captured ==')
    print('byte-identical:', clone == bp, '(clone %d B, mac %d B)' % (len(clone), len(bp)))
    print('semantically equal (same CFDictionary):', plistlib.loads(clone) == mac)
    print('mac key/object order :', _key_order(bp))
    print('clone key/object order:', _key_order(clone))
    return 0


def _key_order(bp):
    d = plistlib.loads(bp)
    # order of key objects as they appear in the object table
    order = []
    for k in d:
        if bp.find(k.encode()) >= 0:
            order.append((bp.find(k.encode()), k))
    return [k for _, k in sorted(order)]


if __name__ == '__main__':
    raise SystemExit(main())
