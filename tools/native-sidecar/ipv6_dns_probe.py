"""Send one bounded, interface-scoped IPv6 mDNS PTR query for Sidecar services.

Output contains aggregate counts only. It omits service-instance names, TXT
values, hostnames, addresses, and device identifiers. This is discovery
evidence only; it does not authenticate a peer or open an application session.
"""
import argparse
import ipaddress
import json
import socket
import struct
import sys
import time

from dns_probe import ParseError, parse_dns

SERVICES = {
    'companion_instance_count': '_companion-link._tcp.local.',
    'remoted_instance_count': '_remoted._tcp.local.',
    'rdlink_instance_count': '_rdlink._tcp.local.',
}


def _tcp_connect_only(records, service, interface_index, timeout_ms):
    instances = {record['target'] for record in records
        if record['type'] == 12 and record['owner'] == service and record['ttl'] > 0}
    candidates = set()
    for srv in records:
        if srv['type'] != 33 or srv['owner'] not in instances or srv['ttl'] <= 0:
            continue
        for address in records:
            if address['type'] != 28 or address['owner'] != srv['target'] or address['ttl'] <= 0:
                continue
            try:
                if ipaddress.IPv6Address(address['address']).is_link_local:
                    candidates.add((address['address'], srv['port']))
            except (KeyError, ValueError):
                continue
    if len(candidates) != 1:
        return {'attempted': False, 'connected': False,
            'result': 'no_unique_link_local_endpoint', 'error_code': None}
    address, port = next(iter(candidates))
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP) as stream:
            stream.settimeout(timeout_ms / 1000.0)
            stream.connect((address, port, 0, interface_index))
        return {'attempted': True, 'connected': True,
            'result': 'connected_then_closed', 'error_code': None}
    except OSError as error:
        return {'attempted': True, 'connected': False,
            'result': 'connect_failed', 'error_code': getattr(error, 'winerror', None)}


def probe(interface_index, seconds, tcp_connect_only, tcp_timeout_ms):
    questions = bytearray()
    for service in SERVICES.values():
        labels = service.rstrip('.').encode('ascii').split(b'.')
        questions.extend(b''.join(bytes((len(label),)) + label for label in labels) + b'\0')
        questions.extend(struct.pack('!HH', 12, 1))
    query = struct.pack('!6H', 0, 0, len(SERVICES), 0, 0, 0) + questions
    received = malformed = response_count = 0
    records = []
    sent = False
    group = socket.inet_pton(socket.AF_INET6, 'ff02::fb')
    join_option = getattr(socket, 'IPV6_JOIN_GROUP', 12)  # Winsock IPV6_JOIN_GROUP

    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('::', 5353))
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, interface_index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.setsockopt(socket.IPPROTO_IPV6, join_option, struct.pack('=16sI', group, interface_index))
        sock.sendto(query, ('ff02::fb', 5353, 0, interface_index))
        sent = True
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and received < 512:
            sock.settimeout(max(.01, deadline - time.monotonic()))
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                break
            received += 1
            try:
                ident, is_response, parsed = parse_dns(data)
                if is_response and ident == 0:
                    response_count += 1
                    if len(records) + len(parsed) <= 4096:
                        records.extend(parsed)
            except ParseError:
                malformed += 1

    counts = {}
    tcp_results = {}
    for field, service in SERVICES.items():
        instances = {record['target'] for record in records
            if record['type'] == 12 and record['owner'] == service and record['ttl'] > 0}
        endpoints = {record['owner'] for record in records
            if record['type'] == 33 and record['owner'] in instances and record['ttl'] > 0}
        counts[field] = len(instances)
        counts[field.replace('_instance_', '_endpoint_')] = len(endpoints)
        if tcp_connect_only:
            tcp_results[field.replace('_instance_count', '')] = _tcp_connect_only(
                records, service, interface_index, tcp_timeout_ms)
    tcp_connected = any(item['connected'] for item in tcp_results.values())
    return {
        'mode': 'read_only_ipv6_mdns_sidecar_service_probe',
        'interface_index': interface_index,
        'query_sent': sent,
        'datagrams_received': received,
        'response_datagrams': response_count,
        'malformed_datagrams': malformed,
        'tcp_connect_only_requested': tcp_connect_only,
        'tcp_connect_only_results': tcp_results,
        'tcp_connected': tcp_connected,
        'tcp_payload_bytes_sent': 0,
        'application_request_sent': False,
        'peer_authenticated': False,
        'sidecar_admitted': False,
        **counts,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface-index', type=int, required=True)
    parser.add_argument('--seconds', type=float, default=5)
    parser.add_argument('--tcp-connect-only', action='store_true',
        help='after discovery, connect to each unique link-local Sidecar-service endpoint and close without sending data')
    parser.add_argument('--tcp-timeout-ms', type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.interface_index <= 65535:
        parser.error('interface index must be between 1 and 65535')
    if not 0 < args.seconds <= 10:
        parser.error('seconds must be greater than 0 and at most 10')
    if not 100 <= args.tcp_timeout_ms <= 2000:
        parser.error('TCP timeout must be between 100 and 2000 milliseconds')
    try:
        print(json.dumps(probe(args.interface_index, args.seconds,
            args.tcp_connect_only, args.tcp_timeout_ms), sort_keys=True))
    except OSError as error:
        print(json.dumps({
            'mode': 'read_only_ipv6_mdns_sidecar_service_probe',
            'interface_index': args.interface_index,
            'query_sent': False,
            'error_type': type(error).__name__,
            'error_code': getattr(error, 'winerror', None),
            'tcp_connect_only_requested': args.tcp_connect_only,
            'tcp_connected': False,
            'tcp_payload_bytes_sent': 0,
            'application_request_sent': False,
            'peer_authenticated': False,
            'sidecar_admitted': False,
        }, sort_keys=True))
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
