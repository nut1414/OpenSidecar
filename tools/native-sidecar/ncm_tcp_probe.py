"""Single TCP handshake on a previously observed IPv6 NCM service endpoint.

DAD, pinned neighbor and echo precede one SYN; ACK then RST close after a matched
SYN/ACK. No service payload, pairing, TLS or Sidecar session is sent. No retries.
This diagnostic is not a general TCP stack or an authenticated service client.
"""
import argparse
import json
import secrets
import struct

from ipv6_link import Endpoint
from link_discovery import SERVICE_OWNER, checksum
from native_usb import UsbSession
from ncm_ipv6_probe import run

MASK = 0xffffffff
SYN, ACK, RST = 2, 16, 4


def tcp_frame(mac, peer_mac, address, peer, source, destination, seq, ack, flags, options=b'', payload=b''):
    if not isinstance(payload, bytes) or 20 + len(options) + len(payload) > 1240 or len(options) % 4 or len(options) > 40:
        raise ValueError('invalid TCP options')
    body = bytearray(struct.pack('!HHIIBBHHH', source, destination, seq, ack,
                                ((20 + len(options)) // 4) << 4, flags, 4096, 0, 0) + options + payload)
    pseudo = address.packed + peer.packed + struct.pack('!I3xB', len(body), 6)
    struct.pack_into('!H', body, 16, checksum(pseudo + body))
    header = struct.pack('!IHBB16s16s', 0x60000000, len(body), 6, 64, address.packed, peer.packed)
    return (peer_mac + mac + b'\x86\xdd' + header + body).ljust(60, b'\0')


class TcpEndpoint(Endpoint):
    def __init__(self, *, peer, port=None, service=None, source_port=None, sequence=None, **kwargs):
        super().__init__(peer=peer, **kwargs)
        if (port is None) == (service is None):
            raise ValueError('specify exactly one observed port or DNS-SD service')
        if service is not None and (not isinstance(service, str) or not SERVICE_OWNER.fullmatch(service)):
            raise ValueError('invalid DNS-SD service owner')
        self.port = port
        self.service = service
        self.source_port = source_port if source_port is not None else 49152 + secrets.randbelow(16384)
        self.iss = sequence if sequence is not None else secrets.randbits(32)
        if (self.peer is None or (port is not None and (not isinstance(port, int) or not 1 <= port <= 65535)) or
                not 49152 <= self.source_port <= 65535 or not 0 <= self.iss <= MASK):
            raise ValueError('invalid TCP endpoint')
        self.tcp_state = 'waiting_for_echo'
        self.port_selection = 'provided_observed_port' if port is not None else 'waiting_for_current_link_service'
        self.service_candidate_ports = 0
        self.connected = self.reset_sent = self.done = False
        self.peer_seq = None

    def _select_current_link_port(self, now):
        if self.port is not None:
            return True
        snapshot = self.discovery.summary(now, include_addresses=True)
        ports = set()
        peer_mac = self.peer_mac.hex(':') if self.peer_mac else None
        for candidate in snapshot['peer_candidates']:
            if candidate.get('mac') != peer_mac:
                continue
            for service in candidate['service_candidates']:
                if (service['service'] == self.service and str(self.peer) in service.get('advertised_addresses', []) and
                        isinstance(service.get('port'), int) and 1 <= service['port'] <= 65535):
                    ports.add(service['port'])
        self.service_candidate_ports = len(ports)
        if len(ports) != 1:
            self.port_selection = 'unavailable_or_ambiguous_on_current_link'
            return False
        self.port = ports.pop()
        self.port_selection = 'unique_advertisement_on_current_link'
        return True

    def _frame(self, flags, ack=0):
        return tcp_frame(self.mac, self.peer_mac, self.address, self.peer,
                         self.source_port, self.port, self.iss if flags == SYN else (self.iss + 1) & MASK,
                         ack, flags, b'\x02\x04\x04\xc4' if flags == SYN else b'')

    def frame_sent(self, frame):
        if frame[20] != 6:
            return
        flags = frame[67]
        if flags == SYN and self.tcp_state == 'syn_prepared':
            self.tcp_state = 'syn_sent'
        elif flags == ACK and self.tcp_state == 'synack_matched':
            self.connected = True
            self.tcp_state = 'ack_sent'
        elif flags == RST | ACK and self.tcp_state == 'ack_sent':
            self.reset_sent = self.done = True
            self.tcp_state = 'closed_after_handshake'

    def feed(self, frame, now):
        result = super().feed(frame, now)
        if self.phase != 'ready':
            return result
        if self.echo_verified and self.tcp_state in ('waiting_for_echo', 'waiting_for_service'):
            if not self._select_current_link_port(now):
                self.tcp_state = 'waiting_for_service'
                return result
            self.tcp_state = 'syn_prepared'
            return result + [self._frame(SYN)]
        if self.tcp_state != 'syn_sent':
            return result
        try:
            if len(frame) < 74 or frame[12:14] != b'\x86\xdd' or frame[14] >> 4 != 6 or frame[20] != 6:
                return result
            if (frame[:6] != self.mac or frame[6:12] != self.peer_mac or
                    frame[22:38] != self.peer.packed or frame[38:54] != self.address.packed):
                return result
            size = int.from_bytes(frame[18:20], 'big')
            if not 20 <= size <= 1240 or len(frame) < 54 + size:
                raise ValueError('invalid TCP length')
            body = frame[54:54 + size]
            pseudo = self.peer.packed + self.address.packed + struct.pack('!I3xB', size, 6)
            if checksum(pseudo + body):
                raise ValueError('invalid TCP checksum')
            source, destination, seq, ack, offset, flags, _, _, _ = struct.unpack_from('!HHIIBBHHH', body)
            header = (offset >> 4) * 4
            if source != self.port or destination != self.source_port:
                return result
            if offset & 15 or not 20 <= header <= size:
                raise ValueError('invalid TCP offset')
            # Validate bounded options; no options are negotiated beyond MSS.
            pos = 20
            while pos < header:
                kind = body[pos]
                if kind == 0:
                    break
                if kind == 1:
                    pos += 1; continue
                if pos + 1 >= header or not 2 <= body[pos + 1] <= header - pos:
                    raise ValueError('invalid TCP option')
                pos += body[pos + 1]
            if ack != (self.iss + 1) & MASK:
                return result
            if flags == RST | ACK:
                self.tcp_state = 'refused'; self.done = True
                return result
            if flags != SYN | ACK or header != size:
                return result  # No application payload is accepted by this probe.
            self.peer_seq = seq
            self.tcp_state = 'synack_matched'
            next_seq = (seq + 1) & MASK
            return result + [self._frame(ACK, next_seq), self._frame(RST | ACK, next_seq)]
        except (ValueError, struct.error):
            self.counts['tcp_rejected'] += 1
        return result

    def summary(self, now, *, include_addresses=False):
        report = super().summary(now, include_addresses=include_addresses)
        report['tcp'] = {'state': self.tcp_state, 'handshake_verified': self.connected,
                         'reset_write_completed': self.reset_sent, 'target_service': self.service,
                         'target_port': self.port, 'port_selection': self.port_selection,
                         'service_candidate_port_count': self.service_candidate_ports,
                         'service_authenticated': False, 'native_session_verified': False}
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', required=True)
    parser.add_argument('--peer', required=True, help='Observed link-local address')
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--port', type=int, help='Explicitly observed port (stable services only)')
    target.add_argument('--service', help='Resolve one unique service/port from mDNS on this NCM session')
    parser.add_argument('--seconds', type=int, choices=range(3, 31), default=12)
    parser.add_argument('--show-addresses', action='store_true',
                        help='Include local IPv6 and observed service addresses in the private report')
    args = parser.parse_args()
    try:
        endpoint = TcpEndpoint(peer=args.peer, port=args.port, service=args.service)
        with UsbSession() as session:
            report = run(session, endpoint, interface=4, seconds=args.seconds,
                         stop_when=lambda ep: ep.done, include_addresses=args.show_addresses)
    except Exception as error:
        report = {'error_type': type(error).__name__, 'native_session_verified': False}
    print(json.dumps(report, indent=2))
    tcp = report.get('ipv6', {}).get('tcp', {})
    return 0 if (tcp.get('handshake_verified') and tcp.get('reset_write_completed') and
                 report.get('cleanup') == 'deconfigured' and not any(
                     key in report for key in ('error_type', 'receive_error_type', 'cleanup_error_type'))) else 1


if __name__ == '__main__':
    raise SystemExit(main())
