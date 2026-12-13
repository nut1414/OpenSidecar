"""Browse the observed _rdlink._tcp service with one standard mDNS query.

No service connection or Sidecar request is made. TXT values and device names
are omitted from output. A discovered advertisement is not an accepted session.
"""
import argparse
import hashlib
import ipaddress
import json
import secrets
import socket
import struct
import time

SERVICE = '_rdlink._tcp.local.'


class ParseError(ValueError):
    pass


def name_at(data, offset):
    labels, seen, resume = [], set(), None
    length = 1
    while True:
        if offset in seen or offset >= len(data):
            raise ParseError('DNS name cycle or truncation')
        seen.add(offset)
        size = data[offset]
        if size & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                raise ParseError('Truncated DNS pointer')
            if resume is None:
                resume = offset + 2
            offset = ((size & 0x3F) << 8) | data[offset + 1]
            continue
        if size & 0xC0:
            raise ParseError('Unsupported DNS label encoding')
        offset += 1
        if size == 0:
            return '.'.join(labels) + '.', resume if resume is not None else offset
        if offset + size > len(data):
            raise ParseError('Truncated DNS label')
        length += size + 1
        if length > 255:
            raise ParseError('Oversized DNS name')
        try:
            label = data[offset:offset + size].decode('utf-8')
        except UnicodeDecodeError as error:
            raise ParseError('Invalid DNS label') from error
        labels.append(label.replace('\\', '\\\\').replace('.', '\\.').lower())
        offset += size


def parse_dns(data):
    if not 12 <= len(data) <= 65535:
        raise ParseError('Invalid DNS packet size')
    ident, flags, questions, answers, authority, additional = struct.unpack('!6H', data[:12])
    if flags & 0x780F or flags & 0x0200:
        raise ParseError('DNS error, opcode or truncated response')
    if questions > 128 or answers + authority + additional > 512:
        raise ParseError('Too many DNS records')
    offset = 12
    for _ in range(questions):
        _, offset = name_at(data, offset)
        offset += 4
        if offset > len(data):
            raise ParseError('Truncated question')
    records = []
    for _ in range(answers + authority + additional):
        owner, offset = name_at(data, offset)
        if offset + 10 > len(data):
            raise ParseError('Truncated RR header')
        kind, klass, ttl, size = struct.unpack('!HHIH', data[offset:offset + 10])
        offset += 10
        end = offset + size
        if end > len(data):
            raise ParseError('Truncated RR data')
        record = {'owner': owner, 'type': kind, 'ttl': ttl}
        if klass & 0x7FFF != 1:
            offset = end
            continue
        if kind == 12:
            record['target'], consumed = name_at(data, offset)
            if consumed != end:
                raise ParseError('Invalid PTR data')
        elif kind == 33:
            if size < 7:
                raise ParseError('Truncated SRV data')
            record['priority'], record['weight'], record['port'] = struct.unpack('!HHH', data[offset:offset + 6])
            record['target'], consumed = name_at(data, offset + 6)
            if consumed != end:
                raise ParseError('Invalid SRV data')
        elif kind == 16:
            keys = []
            cursor = offset
            while cursor < end:
                n = data[cursor]
                cursor += 1
                if cursor + n > end:
                    raise ParseError('Truncated TXT item')
                key = data[cursor:cursor + n].split(b'=', 1)[0]
                if key and all(32 <= c < 127 for c in key):
                    keys.append(key.decode('ascii'))
                cursor += n
            record['txt_keys'] = sorted(set(keys))
        elif kind in (1, 28):
            if size != (4 if kind == 1 else 16):
                raise ParseError('Invalid address RR')
            record['address'] = str(ipaddress.ip_address(data[offset:end]))
        else:
            offset = end
            continue
        records.append(record)
        offset = end
    if offset != len(data):
        raise ParseError('Trailing DNS bytes')
    return ident, bool(flags & 0x8000), records


def summarize(records):
    instances = {r['target']: r['ttl'] for r in records
                 if r['type'] == 12 and r['owner'] == SERVICE}
    result = []
    for instance, ttl in sorted(instances.items()):
        endpoints = []
        for srv in records:
            if srv['type'] != 33 or srv['owner'] != instance:
                continue
            endpoints.append({'port': srv['port'], 'ttl': srv['ttl'],
                'addresses': sorted({r['address'] for r in records
                    if r['type'] in (1, 28) and r['owner'] == srv['target'] and r['ttl'] > 0})})
        result.append({'instance_hash': hashlib.sha256(instance.encode()).hexdigest()[:16],
            'ttl': ttl, 'advertised': ttl > 0, 'endpoints': endpoints,
            'txt_keys': sorted({key for r in records
                if r['type'] == 16 and r['owner'] == instance for key in r['txt_keys']})})
    return result


def probe(interface, seconds):
    ipaddress.IPv4Address(interface)
    ident = secrets.randbelow(65535) + 1
    name = b''.join(bytes([len(x)]) + x.encode() for x in SERVICE.rstrip('.').split('.')) + b'\0'
    query = struct.pack('!6H', ident, 0, 1, 0, 0, 0) + name + struct.pack('!HH', 12, 1)
    records, received, malformed, limited = [], 0, 0, False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((interface, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.sendto(query, ('224.0.0.251', 5353))
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and received < 512:
            sock.settimeout(max(.001, deadline - time.monotonic()))
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                break
            received += 1
            try:
                reply_id, response, items = parse_dns(data)
                if response and reply_id in (0, ident):
                    if len(records) + len(items) > 4096:
                        limited = True
                        break
                    records.extend(items)
            except ParseError:
                malformed += 1
    return {'service': SERVICE, 'interface': interface, 'query_sent': True,
        'datagrams_received': received, 'malformed_datagrams': malformed,
        'record_budget_exceeded': limited,
        'advertisements': summarize(records), 'native_session_verified': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', required=True, help='Local IPv4 address')
    parser.add_argument('--seconds', type=float, default=5)
    args = parser.parse_args()
    if not 0 < args.seconds <= 30:
        parser.error('seconds must be between 0 and 30')
    try:
        print(json.dumps(probe(args.interface, args.seconds), indent=2))
    except (OSError, ValueError) as error:
        print(json.dumps({'query_sent': None, 'error': str(error),
                          'native_session_verified': False}))
        raise SystemExit(2)
