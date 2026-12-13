"""One fresh RDLink port candidate on the mapped Mac USB5 link; no raw identifiers."""
import ipaddress
import json
import select
import socket
import time


def collect(common, mapper_source):
    context = common['map_usb_context'](mapper_source)
    if context.get('mapping_status') != 'parsed': raise ValueError('mapping_unavailable')
    links = [name for name, number in context['interface_usb'].items() if number == 5]
    if len(links) != 1: raise ValueError('unique_usb5_required')
    link = links[0]
    addresses = [addr for addr, names in context['address_interfaces'].items()
                 if link in names and ipaddress.IPv6Address(addr).is_link_local]
    if len(addresses) != 1: raise ValueError('unique_usb5_address_required')
    index = socket.if_nametoindex(link)
    probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    candidates, peers, responses, invalid = set(), set(), 0, 0
    counts = {service: 0 for service in common['SERVICES']}
    try:
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        probe.bind((addresses[0], 0, 0, index)); probe.setblocking(False)
        deadline, next_query = time.monotonic()+6, 0
        while time.monotonic() < deadline:
            if time.monotonic() >= next_query:
                for peer in ['ff02::fb']+sorted(peers):
                    probe.sendto(common['make_query'](), (peer, 5353, 0, index))
                next_query = time.monotonic()+1
            if not select.select([probe], [], [], .1)[0]: continue
            data, source = probe.recvfrom(65535)
            peer = context['canonical'](source[0])
            if source[1] != 5353 or source[3] not in (0, index) or peer in context['address_interfaces'] or not ipaddress.IPv6Address(peer).is_link_local:
                continue
            try: records = common['parse_response'](data)
            except (ValueError, UnicodeError): invalid += 1; continue
            responses += 1
            if len(peers) < 4: peers.add(peer)
            for service, values in common['service_counts'](records).items():
                if values['ptr'] or values['srv']: counts[service] += 1
            for owner, kind, value in records:
                if kind == 33 and owner.endswith('._rdlink._tcp.local.') and 0 < value[0] <= 65535:
                    candidates.add((peer, value[0]))
    finally:
        probe.close()
    print(json.dumps({'event': 'endpoint_discovery_summary', 'responses': responses,
                      'invalid_responses': invalid, 'candidates': len(candidates),
                      'service_response_counts': counts, 'peer_authenticated': False}), flush=True)
    if len(candidates) != 1: return 2
    print(json.dumps({'event': 'rdlink_endpoint', 'port': next(iter(candidates))[1],
                      'candidates': 1, 'source': 'fresh_mac_usb5_dns',
                      'peer_authenticated': False}), flush=True)
    return 0


if __name__ == '__main__':
    try:
        common = {'__name__': 'sidecar_usb_activation_capture'}
        exec(compile(COMMON_SOURCE, '<common-capture>', 'exec'), common)
        raise SystemExit(collect(common, MAPPER_SOURCE))
    except Exception as error:
        safe = {'mapping_unavailable', 'unique_usb5_required', 'unique_usb5_address_required'}
        print(json.dumps({'event': 'endpoint_discovery_failed', 'error_type': type(error).__name__,
                          'reason': str(error) if str(error) in safe else 'details_omitted',
                          'details_omitted': True}), flush=True)
        raise SystemExit(2)
