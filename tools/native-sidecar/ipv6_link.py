"""Small diagnostic IPv6 endpoint for raw NCM Ethernet, not an OS IP stack.

One tentative link-local address, one DAD probe, one mDNS query and optional
one neighbor/echo transaction. No routes, TCP, account identity or native auth.
Callers serialize tick/feed and write returned frames exactly once. A failed
write or interrupted receiver must call fail(); silence is not reachability.
"""
from collections import Counter
import hashlib
import ipaddress
import secrets
import struct

from link_discovery import Discovery, PacketError, checksum, parse_frame

ANY = ipaddress.IPv6Address('::')
ALL_NODES = ipaddress.IPv6Address('ff02::1')
MDNS = ipaddress.IPv6Address('ff02::fb')


def solicited(address):
    return ipaddress.IPv6Address(bytes.fromhex('ff0200000000000000000001ff') + address.packed[-3:])


def multicast_mac(address):
    if not address.is_multicast:
        raise ValueError('IPv6 multicast address required')
    return b'\x33\x33' + address.packed[-4:]


def ethernet(source_mac, destination_mac, source, destination, protocol, body, hop=255):
    if not isinstance(body, bytes) or len(body) > 1240:
        raise ValueError('diagnostic IPv6 payload exceeds 1280-byte MTU')
    pseudo = source.packed + destination.packed + struct.pack('!I3xB', len(body), protocol)
    offset = 2 if protocol == 58 else 6 if protocol == 17 else None
    if offset is None or len(body) < offset + 2:
        raise ValueError('unsupported diagnostic transport')
    content = bytearray(body)
    content[offset:offset + 2] = b'\0\0'
    value = checksum(pseudo + content)
    if protocol == 17 and not value:
        value = 0xffff
    struct.pack_into('!H', content, offset, value)
    header = struct.pack('!IHBB16s16s', 0x60000000, len(content), protocol, hop,
                         source.packed, destination.packed)
    return (destination_mac + source_mac + b'\x86\xdd' + header + content).ljust(60, b'\0')


def _options(body):
    found = {}
    offset = 24
    while offset < len(body):
        kind, units = body[offset:offset + 2]
        if kind in found:
            raise PacketError('duplicate ND option')
        found[kind] = body[offset + 2:offset + units * 8]
        offset += units * 8
    return found


class Endpoint:
    def __init__(self, mac=None, address=None, peer=None, cookie=None):
        self.mac = mac if mac is not None else b'\x02' + secrets.token_bytes(5)
        self.address = ipaddress.IPv6Address(address) if address else ipaddress.IPv6Address(
            bytes.fromhex('fe80000000000000') + secrets.token_bytes(8))
        if (not isinstance(self.mac, bytes) or len(self.mac) != 6 or self.mac == b'\0' * 6 or self.mac[0] & 1 or
                self.address not in ipaddress.IPv6Network('fe80::/64') or
                self.address == ipaddress.IPv6Address('fe80::') or self.address.scope_id):
            raise ValueError('unicast MAC and unscoped fe80::/64 host address required')
        self.peer = ipaddress.IPv6Address(peer) if peer else None
        if self.peer and (not self.peer.is_link_local or self.peer.scope_id or self.peer == self.address):
            raise ValueError('distinct unscoped link-local peer required')
        self.cookie = cookie if cookie is not None else secrets.token_bytes(16)
        if not isinstance(self.cookie, bytes) or len(self.cookie) != 16:
            raise ValueError('16-byte echo cookie required')
        self.phase = 'new'
        self.deadline = None
        self.peer_mac = None
        self.neighbor_verified = False
        self.echo_verified = False
        self.discovery = Discovery()
        self.counts = Counter()
        self.response_budget = 16

    def _icmp(self, destination, mac, body, *, source=None, hop=255):
        return ethernet(self.mac, mac, self.address if source is None else source,
                        destination, 58, body, hop)

    def dad_frame(self):
        if self.phase != 'new':
            raise ValueError('DAD probe is single use')
        self.phase = 'tentative'
        destination = solicited(self.address)
        return self._icmp(destination, multicast_mac(destination),
                          b'\x87\0\0\0' + b'\0' * 4 + self.address.packed, source=ANY)

    def dad_sent(self, now):
        # Start the one-second wait only after the USB OUT actually completes.
        if self.phase == 'tentative' and self.deadline is None:
            self.deadline = now + 1.0

    def fail(self):
        if self.phase != 'duplicate_or_loop':
            self.phase = 'failed'

    def tick(self, now):
        if self.phase != 'tentative' or self.deadline is None or now < self.deadline:
            return []
        self.phase = 'ready'
        labels = ('_rdlink._tcp.local.', '_services._dns-sd._udp.local.')
        dns = struct.pack('!6H', 0, 0, len(labels), 0, 0, 0)
        for name in labels:
            dns += b''.join(bytes([len(label)]) + label.encode('ascii')
                            for label in name.rstrip('.').split('.')) + b'\0' + struct.pack('!HH', 12, 1)
        udp = struct.pack('!4H', 5353, 5353, len(dns) + 8, 0) + dns
        result = [ethernet(self.mac, multicast_mac(MDNS), self.address, MDNS, 17, udp)]
        self.counts['mdns_queries'] += 1
        if self.peer:
            destination = solicited(self.peer)
            body = b'\x87\0\0\0' + b'\0' * 4 + self.peer.packed + b'\x01\x01' + self.mac
            result.append(self._icmp(destination, multicast_mac(destination), body))
            self.counts['neighbor_probes'] += 1
        return result

    def feed(self, frame, now):
        # Passive decoding is broader than this deliberately restricted active
        # endpoint. VLANs/extensions/fragments never trigger active responses.
        self.discovery.feed(frame, now)
        if self.phase not in ('tentative', 'ready'):
            return []
        try:
            parsed = parse_frame(frame)
            if frame[12:14] != b'\x86\xdd' or len(frame) < 58 or frame[20] != 58:
                return []
            source = ipaddress.IPv6Address(frame[22:38])
            destination = ipaddress.IPv6Address(frame[38:54])
            if not source.is_unspecified and not source.is_link_local:
                return []
            if destination.is_multicast:
                if frame[:6] != multicast_mac(destination):
                    return []
            elif destination != self.address or frame[:6] != self.mac:
                return []
            size = int.from_bytes(frame[18:20], 'big')
            body = frame[54:54 + size]
            kind = body[0]
            if kind in (135, 136):
                options = _options(body)
                if any(kind in options and options[kind] != frame[6:12] for kind in (1, 2)):
                    raise PacketError('ND Ethernet option/source mismatch')
                target = ipaddress.IPv6Address(parsed.nd_target)
                if target == self.address:
                    if kind == 136 or (self.phase == 'tentative' and kind == 135 and source.is_unspecified):
                        if destination not in (self.address, solicited(self.address), ALL_NODES):
                            return []
                        # Conservatively stop even for our own looped-back DAD.
                        # No RFC7527 nonce/retry state is claimed here.
                        self.phase = 'duplicate_or_loop'
                        return []
                    if self.phase == 'ready' and kind == 135 and source.is_unspecified:
                        reply = b'\x88\0\0\0' + struct.pack('!I', 0x20000000) + self.address.packed + b'\x02\x01' + self.mac
                        return self._respond(self._icmp(ALL_NODES, multicast_mac(ALL_NODES), reply))
                    if (self.phase == 'ready' and kind == 135 and
                            destination in (self.address, solicited(self.address)) and
                            (not destination.is_multicast or 1 in options)):
                        reply = b'\x88\0\0\0' + struct.pack('!I', 0x60000000) + self.address.packed + b'\x02\x01' + self.mac
                        return self._respond(self._icmp(source, frame[6:12], reply))
                if (self.phase == 'ready' and kind == 136 and self.peer and
                        not self.neighbor_verified and target == self.peer and source == self.peer and
                        destination == self.address and body[4] & 0x40 and 2 in options and
                        self.counts['neighbor_probes'] == 1):
                    self.peer_mac = frame[6:12]
                    self.neighbor_verified = True
                    echo = b'\x80\0\0\0' + struct.pack('!HH', 0x4f53, 1) + self.cookie
                    self.counts['echo_probes'] += 1
                    return [self._icmp(self.peer, self.peer_mac, echo, hop=64)]
            elif self.phase == 'ready' and destination == self.address and not source.is_unspecified:
                if kind == 128 and body[1] == 0 and 8 <= len(body) <= 264:
                    return self._respond(self._icmp(source, frame[6:12], b'\x81\0\0\0' + body[4:], hop=64))
                if (kind == 129 and body[1] == 0 and source == self.peer and
                        frame[6:12] == self.peer_mac and self.counts['echo_probes'] == 1 and
                        body[4:] == struct.pack('!HH', 0x4f53, 1) + self.cookie):
                    self.echo_verified = True
        except (PacketError, ValueError, IndexError, TypeError):
            self.counts['active_rejected'] += 1
        return []

    def _respond(self, frame):
        if not self.response_budget:
            self.counts['response_budget_exceeded'] += 1
            return []
        self.response_budget -= 1
        self.counts['responses'] += 1
        return [frame]

    def summary(self, now, *, include_addresses=False):
        report = {'host_hash': hashlib.sha256(self.mac + self.address.packed).hexdigest()[:16],
                'address_state': self.phase, 'counters': dict(self.counts),
                'neighbor_resolution_verified': self.neighbor_verified,
                'icmp_echo_verified': self.echo_verified, 'native_session_verified': False,
                'discovery': self.discovery.summary(now, include_addresses=include_addresses)}
        if include_addresses:
            report['link_addresses'] = {'host_ipv6': str(self.address),
                                        'peer_ipv6': str(self.peer) if self.peer else None}
        return report
