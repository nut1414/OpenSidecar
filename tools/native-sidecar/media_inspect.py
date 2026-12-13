"""Offline HEVC configuration and clear RTP inspection, not a Sidecar sender."""
import argparse
import json
from pathlib import Path
import struct


class MediaError(ValueError):
    pass


def boxes(data, start=0, end=None):
    end = len(data) if end is None else end
    count = 0
    while start < end:
        count += 1
        if count > 10000:
            raise MediaError('MP4 box budget exceeded')
        if start + 8 > end:
            raise MediaError('Truncated MP4 box')
        size, kind = struct.unpack('!I4s', data[start:start + 8])
        header = 8
        if size == 1:
            if start + 16 > end:
                raise MediaError('Truncated extended MP4 box')
            size = struct.unpack('!Q', data[start + 8:start + 16])[0]
            header = 16
        elif size == 0:
            size = end - start
        if size < header or start + size > end:
            raise MediaError('Invalid MP4 box size')
        yield kind, start + header, start + size
        start += size


def hevc_config(data):
    if len(data) < 23 or data[0] != 1:
        raise MediaError('Invalid HEVC decoder configuration')
    arrays, offset, total_nals = [], 23, 0
    for _ in range(data[22]):
        if offset + 3 > len(data):
            raise MediaError('Truncated HEVC array')
        kind = data[offset] & 63
        count = struct.unpack('!H', data[offset + 1:offset + 3])[0]
        total_nals += count
        if total_nals > 4096:
            raise MediaError('HEVC configuration NAL budget exceeded')
        offset += 3
        sizes = []
        for _ in range(count):
            if offset + 2 > len(data):
                raise MediaError('Truncated HEVC NAL length')
            size = struct.unpack('!H', data[offset:offset + 2])[0]
            offset += 2
            if size < 2 or offset + size > len(data):
                raise MediaError('Invalid HEVC NAL length')
            header = nal_header(data[offset:offset + size])
            if header['nal_type'] != kind:
                raise MediaError('HEVC configuration NAL type mismatch')
            sizes.append(size)
            offset += size
        arrays.append({'nal_type': kind, 'count': count, 'sizes': sizes})
    if offset != len(data):
        raise MediaError('Trailing HEVC configuration bytes')
    return {'profile_idc': data[1] & 31, 'tier_flag': (data[1] >> 5) & 1,
        'level_idc': data[12], 'nal_length_bytes': (data[21] & 3) + 1,
        'arrays': arrays}


def inspect_mp4(data):
    configs = []
    def visit(start, end, depth=0):
        if depth > 12:
            raise MediaError('MP4 nesting exceeds limit')
        for kind, body, limit in boxes(data, start, end):
            if kind in (b'moov', b'trak', b'mdia', b'minf', b'stbl'):
                visit(body, limit, depth + 1)
            elif kind == b'stsd':
                if limit - body < 8:
                    raise MediaError('Truncated sample descriptions')
                count = struct.unpack('!I', data[body + 4:body + 8])[0]
                entries = list(boxes(data, body + 8, limit))
                if len(entries) != count:
                    raise MediaError('Sample-description count mismatch')
                for entry, value, end_entry in entries:
                    if entry not in (b'hvc1', b'hev1'):
                        continue
                    if end_entry - value < 78:
                        raise MediaError('Truncated HEVC visual sample entry')
                    for child, payload, end_child in boxes(data, value + 78, end_entry):
                        if child == b'hvcC':
                            configs.append({'sample_entry': entry.decode(),
                                **hevc_config(data[payload:end_child])})
    visit(0, len(data))
    return {'hevc_configurations': configs,
            'sidecar_media_compatibility': 'unverified'}


def nal_header(data):
    if len(data) < 2 or data[0] & 0x80 or data[1] & 7 == 0:
        raise MediaError('Invalid HEVC NAL header')
    return {'nal_type': (data[0] >> 1) & 63,
        'layer_id': ((data[0] & 1) << 5) | (data[1] >> 3),
        'temporal_id_plus_one': data[1] & 7}


def parse_rtp(data):
    if not 12 <= len(data) <= 65535 or data[0] >> 6 != 2:
        raise MediaError('Invalid RTP header')
    offset = 12 + 4 * (data[0] & 15)
    if offset > len(data):
        raise MediaError('Truncated RTP CSRC list')
    if data[0] & 0x10:
        if offset + 4 > len(data):
            raise MediaError('Truncated RTP extension')
        words = struct.unpack('!H', data[offset + 2:offset + 4])[0]
        offset += 4 + words * 4
        if offset > len(data):
            raise MediaError('Truncated RTP extension body')
    end = len(data)
    if data[0] & 0x20:
        padding = data[-1]
        if padding == 0 or padding > end - offset:
            raise MediaError('Invalid RTP padding')
        end -= padding
    sequence, timestamp, ssrc = struct.unpack('!HII', data[2:12])
    return {'marker': bool(data[1] & 0x80), 'payload_type': data[1] & 127,
        'sequence': sequence, 'timestamp': timestamp, 'ssrc': ssrc}, data[offset:end]


def inspect_hevc_payload(data):
    # RFC 7798 profile with no DONL/DOND. Negotiated Sidecar profile is UNKNOWN.
    header = nal_header(data)
    kind = header['nal_type']
    if kind < 48:
        return {**header, 'packetization': 'single', 'bytes': len(data)}
    if kind == 49:
        if len(data) < 4 or data[2] & 0xC0 == 0xC0 or data[2] & 63 >= 48:
            raise MediaError('Invalid HEVC fragmentation unit')
        return {**header, 'packetization': 'fragment', 'start': bool(data[2] & 0x80),
            'end': bool(data[2] & 0x40), 'original_nal_type': data[2] & 63,
            'fragment_bytes': len(data) - 3}
    if kind == 48:
        offset, units = 2, []
        while offset < len(data):
            if offset + 2 > len(data):
                raise MediaError('Truncated HEVC aggregation length')
            size = int.from_bytes(data[offset:offset + 2], 'big')
            offset += 2
            if size < 2 or offset + size > len(data):
                raise MediaError('Truncated HEVC aggregation unit')
            inner = nal_header(data[offset:offset + size])
            if inner['nal_type'] >= 48:
                raise MediaError('Nested HEVC aggregation/fragmentation')
            units.append({**inner, 'bytes': size})
            offset += size
        if len(units) < 2:
            raise MediaError('HEVC aggregation requires at least two units')
        if header['layer_id'] != min(unit['layer_id'] for unit in units) or \
                header['temporal_id_plus_one'] != min(unit['temporal_id_plus_one'] for unit in units):
            raise MediaError('HEVC aggregation header does not match minimum layer/TID')
        return {**header, 'packetization': 'aggregation', 'units': units}
    raise MediaError('Unsupported HEVC payload type')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=['mp4', 'clear-rtp-hevc-no-donl'])
    parser.add_argument('input', type=Path)
    args = parser.parse_args()
    try:
        if args.input.stat().st_size > 64 * 1024 * 1024:
            raise MediaError('Input exceeds 64 MiB')
        data = args.input.read_bytes()
        if args.kind == 'mp4':
            result = inspect_mp4(data)
        else:
            rtp, payload = parse_rtp(data)
            result = {'rtp': rtp, 'hevc': inspect_hevc_payload(payload),
                'assumptions': 'clear RTP, RFC 7798, no DONL/DOND',
                'sidecar_media_compatibility': 'unverified'}
        print(json.dumps(result, indent=2))
    except (OSError, MediaError) as error:
        parser.exit(2, str(error) + '\n')
