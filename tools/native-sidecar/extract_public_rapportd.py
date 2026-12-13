"""Bounded AA01/YAA1 + PBZX reader for the documented public 23H128 OTA.

The AEA-decrypted OTA is a nested Apple Archive. The rapportd binary lives three
levels down:

    outer AA01 record ("main" chunk)
      -> nested AA01 file  AssetData/payloadv2/payload.026   (pbzx compressed)
        -> expands to AA01 containing  usr/libexec/rapportd   (raw Mach-O)

So payload.026 is NOT a top-level record (top-level records carry no PAT, only a
LBL="main" and a nested-archive DAT blob). We walk one level of "main" chunks,
find the payload.026 file entry inside them, PBZX-expand it, then pull rapportd.

No archive-controlled paths are written. Unknown codecs/field types fail closed.
"""
import argparse
import hashlib
import io
import lzma
from pathlib import Path
import struct
import uuid

HASH = '252a5458575883d390668431b3fd2277d6869fe530ca3269e0a79287ab610f2f'
SIZE = 2469184
LIMIT = 64 * 1024 * 1024
PAYLOAD = b'payload.026'
FILE_TYP = 70  # 'F' Apple Archive file entry


def exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise ValueError('Truncated archive')
    return data


def records(f, start, end):
    """Yield (fields, blobs, data_begin) for AA01/YAA1 records within [start, end).

    data_begin is the absolute offset of the first blob byte. Blob-kind fields
    (A/B/C) append their bytes after the header; others are stored inline.
    """
    f.seek(start)
    while f.tell() < end:
        magic = f.read(4)
        if not magic:
            return
        if magic not in (b'AA01', b'YAA1'):
            raise ValueError('Unsupported archive magic')
        length = int.from_bytes(exact(f, 2), 'little')
        if length < 6:
            raise ValueError('Invalid header length')
        h = io.BytesIO(exact(f, length - 6))
        fields, blobs = {}, []
        while h.tell() < length - 6:
            tag = exact(h, 4)
            key, kind = tag[:3], chr(tag[3])
            if key in fields:
                raise ValueError('Duplicate archive field')
            if kind in '1248':
                value = int.from_bytes(exact(h, int(kind)), 'little')
            elif kind in 'ABC':
                value = int.from_bytes(exact(h, {'A': 2, 'B': 4, 'C': 8}[kind]), 'little')
                blobs.append((key, value))
            elif kind == 'P':
                value = exact(h, int.from_bytes(exact(h, 2), 'little'))
            elif kind in ('T', 'S'):
                value = exact(h, 12 if kind == 'T' else 8)
            else:
                raise ValueError('Unsupported archive field type: ' + kind)
            fields[key] = value
        begin = f.tell()
        total = sum(size for _, size in blobs)
        if total > end - begin:
            raise ValueError('Archive blob exceeds bound')
        yield fields, blobs, begin
        f.seek(begin + total)


def dat_span(blobs, begin):
    """Absolute (begin, length) of the DAT blob, or None when absent."""
    offset = 0
    for name, length in blobs:
        if name == b'DAT':
            return begin + offset, length
        offset += length
    return None


def basename(fields):
    return fields.get(b'PAT', b'').replace(b'\\', b'/').rsplit(b'/', 1)[-1]


def locate_payload(f, size):
    """Descend one level of 'main' chunks and return the (begin, length) DAT span
    of the AssetData/payloadv2/payload.026 file entry."""
    for _, oblobs, obegin in records(f, 0, size):
        outer = dat_span(oblobs, obegin)
        if outer is None:
            continue
        odb, ods = outer
        for fields, blobs, begin in records(f, odb, odb + ods):
            if basename(fields) == PAYLOAD and fields.get(b'TYP') == FILE_TYP:
                span = dat_span(blobs, begin)
                if span is not None and span[1] > 0:
                    return span
    raise ValueError('payload.026 was not found')


def expand_pbzx(f, size, output):
    end = f.tell() + size
    if exact(f, 4) != b'pbzx':
        raise ValueError('Expected PBZX payload (PBZM is not supported)')
    chunk = struct.unpack('>Q', exact(f, 8))[0]
    if not 0 < chunk <= LIMIT:
        raise ValueError('Invalid PBZX chunk size')
    count = 0
    while f.tell() < end:
        if end - f.tell() < 16:
            raise ValueError('Truncated PBZX block header')
        unpacked, packed = struct.unpack('>QQ', exact(f, 16))
        if not 0 < unpacked <= LIMIT or not 0 < packed <= LIMIT or packed > end - f.tell():
            raise ValueError('Invalid PBZX block sizes')
        data = exact(f, packed)
        if data.startswith(b'\xfd7zXZ\x00'):
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256 * 1024 * 1024)
            data = decoder.decompress(data, max_length=unpacked + 1)
            if not decoder.eof or decoder.unused_data:
                raise ValueError('Invalid or oversized XZ block')
        if len(data) != unpacked:
            raise ValueError('PBZX expanded size mismatch')
        output.write(data)
        count += 1
        if count % 32 == 0:
            print('PBZX_BLOCKS=' + str(count), flush=True)
    if f.tell() != end:
        raise ValueError('PBZX boundary mismatch')


def extract(archive, output):
    if output.exists():
        if output.stat().st_size == SIZE and hashlib.sha256(output.read_bytes()).hexdigest() == HASH:
            print('RAPPORTD_VERIFIED=' + str(output))
            return
        raise ValueError('Output exists with unexpected content; preserved')
    size = archive.stat().st_size
    expanded = output.parent / ('payload026-expanded-' + uuid.uuid4().hex + '.aa')
    with archive.open('rb') as f:
        begin, length = locate_payload(f, size)
        f.seek(begin)
        # Exclusive create preserves previous interrupted attempts.
        with expanded.open('xb') as dest:
            expand_pbzx(f, length, dest)
    esize = expanded.stat().st_size
    with expanded.open('rb') as f:
        for fields, blobs, begin in records(f, 0, esize):
            if basename(fields) != b'rapportd':
                continue
            span = dat_span(blobs, begin)
            if span is None:
                continue
            db, length = span
            if length != SIZE:
                raise ValueError('Unexpected rapportd size')
            f.seek(db)
            binary = exact(f, length)
            if binary[:4] != b'\xcf\xfa\xed\xfe' or hashlib.sha256(binary).hexdigest() != HASH:
                raise ValueError('rapportd hash mismatch; output not published')
            with output.open('xb') as dest:
                dest.write(binary)
            print('RAPPORTD_VERIFIED=' + str(output), flush=True)
            return
    raise ValueError('rapportd not found in payload.026')


def _record(type_byte, dat, pat=None, lbl=None):
    """Build a minimal AA01 record (for the self-test fixtures only)."""
    body = b'TYP1' + bytes([type_byte])
    if pat is not None:
        body += b'PATP' + struct.pack('<H', len(pat)) + pat
    if lbl is not None:
        body += b'LBLP' + struct.pack('<H', len(lbl)) + lbl
    body += b'DATB' + struct.pack('<I', len(dat))
    return b'AA01' + struct.pack('<H', len(body) + 6) + body + dat


def self_test():
    # Flat parsing + blob span.
    fields = b'TYP1F' + b'PATP\x01\x00x' + b'DATB' + struct.pack('<I', 3)
    record = b'AA01' + struct.pack('<H', len(fields) + 6) + fields + b'abc'
    entries = list(records(io.BytesIO(record), 0, len(record)))
    assert len(entries) == 1 and entries[0][0][b'PAT'] == b'x'
    assert dat_span(entries[0][1], entries[0][2]) == (len(record) - 3, 3)

    # PBZX round-trip, raw and XZ blocks.
    for raw in (False, True):
        source = b'test block' * 100
        packed = source if raw else lzma.compress(source)
        wire = b'pbzx' + struct.pack('>QQQ', 16 * 1024 * 1024, len(source), len(packed)) + packed
        result = io.BytesIO()
        expand_pbzx(io.BytesIO(wire), len(wire), result)
        assert result.getvalue() == source

    # Three-level descent: main chunk -> payload.026 (pbzx) -> rapportd.
    rapportd = b'\xcf\xfa\xed\xfe' + b'rapportd-body' * 7
    inner = _record(FILE_TYP, rapportd, pat=b'usr/libexec/rapportd')
    pbzx = b'pbzx' + struct.pack('>QQQ', 16 * 1024 * 1024, len(inner), len(inner)) + inner
    nested = (_record(68, b'', pat=b'AssetData/payloadv2') +
              _record(FILE_TYP, pbzx, pat=b'AssetData/payloadv2/payload.026'))
    outer = _record(77, nested, lbl=b'main')
    f = io.BytesIO(outer)
    begin, length = locate_payload(f, len(outer))
    f.seek(begin)
    exp = io.BytesIO()
    expand_pbzx(f, length, exp)
    assert exp.getvalue() == inner
    exp.seek(0)
    hit = [b for fields, b, g in records(exp, 0, len(inner))
           if basename(fields) == b'rapportd' for b in [dat_span(b, g)]]
    assert hit and exp.getvalue()[hit[0][0]:hit[0][0] + hit[0][1]] == rapportd

    # payload.026 entries without a DAT blob (directory-style duplicates) are skipped.
    no_dat = b'AA01' + struct.pack('<H', len(b'TYP1D' + b'PATP\x1b\x00AssetData/payloadv2/payload.026') + 6) \
             + b'TYP1D' + b'PATP\x1b\x00AssetData/payloadv2/payload.026'
    try:
        locate_payload(io.BytesIO(_record(77, no_dat, lbl=b'main')),
                       len(_record(77, no_dat, lbl=b'main')))
    except ValueError:
        pass
    else:
        raise AssertionError('DAT-less payload.026 entry was accepted')

    # Malformed archives fail closed.
    for invalid in (record[:-1], b'BAD!', b'AA01\x05\x00'):
        try:
            list(records(io.BytesIO(invalid), 0, len(invalid)))
        except ValueError:
            pass
        else:
            raise AssertionError('Malformed archive accepted')
    print('PUBLIC_OTA_READER_SELF_TEST=passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
    elif args.archive and args.output:
        extract(args.archive, args.output)
    else:
        parser.error('--archive and --output are required')
