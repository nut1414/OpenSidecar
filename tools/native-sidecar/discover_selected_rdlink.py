"""Bounded DNS-SD query to one explicitly selected Wi-Fi peer; no port scan.

Only counts and a unique fresh service port are emitted. Advertisements are
untrusted until the native probe verifies the peer's pinned key.
"""
import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import select
import socket
import time


def rdlink_ports(records):
    return {value[0] for owner, kind, value in records
            if kind == 33 and owner.lower().endswith('._rdlink._tcp.local.')
            and 0 < value[0] <= 65535}


def collect(host, seconds):
    peer = ipaddress.IPv4Address(host)
    if peer.is_unspecified or peer.is_multicast or peer.is_loopback or int(peer) == 0xffffffff:
        raise ValueError('invalid_peer')
    source = Path(__file__).resolve().parents[1] / 'macos-lab' / 'sidecar_usb_activation_capture.py'
    spec = importlib.util.spec_from_file_location('sidecar_dns_metadata', source)
    common = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(common)  # Import performs no collection.
    candidates, responses, invalid, queries = set(), 0, 0, 0
    counts = {service: 0 for service in common.SERVICES}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        # Connected UDP filters replies to this exact selected address/port.
        probe.connect((str(peer), 5353))
        deadline, next_query = time.monotonic() + seconds, 0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if now >= next_query:
                probe.send(common.make_query())
                queries += 1
                next_query = now + 1
            if not select.select([probe], [], [], min(.2, max(0, deadline-now)))[0]:
                continue
            data = probe.recv(65535)
            try:
                records = common.parse_response(data)
            except (ValueError, UnicodeError):
                invalid += 1
                continue
            responses += 1
            candidates.update(rdlink_ports(records))
            for service, values in common.service_counts(records).items():
                if values['ptr'] or values['srv']:
                    counts[service] += 1
    result = {'event': 'selected_peer_dns_summary', 'queries': queries,
              'responses': responses, 'invalid_responses': invalid,
              'candidates': len(candidates), 'service_response_counts': counts,
              'peer_authenticated': False, 'raw_values_saved': False}
    if len(candidates) == 1:
        result['port'] = next(iter(candidates))
        result['source'] = 'fresh_selected_peer_unicast_dns'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--host')
    mode.add_argument('--self-test', action='store_true')
    parser.add_argument('--seconds', type=int, choices=range(3, 11), default=6)
    args = parser.parse_args()
    if args.self_test:
        rows = [('peer._rdlink._tcp.local.', 33, (12345, 'peer.local.')),
                ('peer._rdlink._tcp.local.', 33, (12345, 'peer.local.')),
                ('peer._companion-link._tcp.local.', 33, (23456, 'peer.local.')),
                ('peer._rdlink._tcp.local.', 33, (0, 'peer.local.')),
                ('peer._rdlink._tcp.local.', 33, (65536, 'peer.local.')),
                ('_rdlink._tcp.local.', 12, 'peer._rdlink._tcp.local.')]
        assert rdlink_ports(rows) == {12345}
        assert rdlink_ports([]) == set()
        assert rdlink_ports(rows + [('other._rdlink._tcp.local.', 33, (12346, 'other.local.'))]) == {12345, 12346}
        print(json.dumps({'self_test': 'passed', 'device_accessed': False}))
        return 0
    try:
        result = collect(args.host, args.seconds)
    except (OSError, ValueError) as error:
        print(json.dumps({'event': 'selected_peer_dns_failed',
                          'error_type': type(error).__name__,
                          'error_code': getattr(error, 'winerror', None) or getattr(error, 'errno', None),
                          'raw_values_saved': False}))
        return 2
    print(json.dumps(result))
    return 0 if result['candidates'] == 1 else 1


if __name__ == '__main__':
    raise SystemExit(main())
