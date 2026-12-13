import ipaddress
import struct
import unittest
import queue
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import ncm_ipv6_probe
from native_usb import RELEASE
from test_ipv6_link import MAC, HOST, PEER, COOKIE, na, fixture

from ncm_tcp_probe import TcpEndpoint, tcp_frame, SYN, ACK, RST


class TcpTests(unittest.TestCase):
    def current_service_endpoint(self, ports):
        ep = TcpEndpoint(peer='fe80::2', service='_remoted._tcp.local.', source_port=49153,
                         sequence=0xffffffff, mac=bytes.fromhex('020000000001'),
                         address='fe80::1', cookie=b'x'*16)
        ep.phase = 'ready'; ep.neighbor_verified = ep.echo_verified = True
        ep.peer_mac = bytes.fromhex('020000000002')
        candidates = [{'mac': '02:00:00:00:00:02', 'service_candidates': [
            {'service': '_remoted._tcp.local.', 'port': port,
             'advertised_addresses': ['fe80::2']} for port in ports]}]
        ep.discovery = SimpleNamespace(feed=lambda frame, now: None,
            summary=lambda now, include_addresses=False: {'peer_candidates': candidates})
        return ep

    def endpoint(self):
        ep = TcpEndpoint(peer='fe80::2', port=49164, source_port=49153, sequence=0xffffffff,
                         mac=bytes.fromhex('020000000001'), address='fe80::1', cookie=b'x'*16)
        ep.phase = 'ready'; ep.neighbor_verified = ep.echo_verified = True
        ep.peer_mac = bytes.fromhex('020000000002')
        syn = ep.feed(b'', 2)[0]
        self.assertEqual(syn[67], SYN)
        ep.frame_sent(syn)
        return ep

    def reply(self, ep, *, flags=SYN|ACK, seq=99, ack=0, source=None, options=b''):
        return tcp_frame(ep.peer_mac, ep.mac, ep.peer, ep.address, ep.port if source is None else source,
                         ep.source_port, seq, ack, flags, options)

    def test_checksum_and_handshake_actual_writes(self):
        ep = self.endpoint(); frames = ep.feed(self.reply(ep), 3)
        self.assertEqual([frame[67] for frame in frames], [ACK, RST|ACK])
        self.assertFalse(ep.connected); self.assertFalse(ep.done)
        ep.frame_sent(frames[0]); self.assertTrue(ep.connected); self.assertFalse(ep.done)
        ep.frame_sent(frames[1]); self.assertTrue(ep.reset_sent); self.assertTrue(ep.done)
        self.assertFalse(ep.summary(3)['tcp']['service_authenticated'])
        self.assertEqual(ep.feed(self.reply(ep), 4), [])
        # Independent checksum accumulator, not the production checksum function.
        for frame in frames:
            body = frame[54:54 + int.from_bytes(frame[18:20], 'big')]
            wire = ep.address.packed + ep.peer.packed + struct.pack('!I3xB', len(body), 6) + body
            total = sum(int.from_bytes(wire[i:i+2], 'big') for i in range(0, len(wire), 2))
            while total >> 16: total = (total & 65535) + (total >> 16)
            self.assertEqual(total, 65535)

    def test_invalid_checksum_port_address_and_ack(self):
        for mutate in ('checksum','port','address','ack'):
            ep = self.endpoint()
            data = bytearray(self.reply(ep, source=50000 if mutate == 'port' else None,
                                        ack=1 if mutate == 'ack' else 0))
            if mutate == 'checksum': data[-1] ^= 1
            if mutate == 'address': data[37] ^= 1
            self.assertEqual(ep.feed(bytes(data), 3), [])
            self.assertFalse(ep.connected); self.assertEqual(ep.tcp_state, 'syn_sent')

    def test_reset_requires_matching_syn_ack(self):
        ep = self.endpoint()
        self.assertEqual(ep.feed(self.reply(ep, flags=RST|ACK, ack=1), 3), [])
        self.assertFalse(ep.done)
        self.assertEqual(ep.feed(self.reply(ep, flags=RST|ACK), 3), [])
        self.assertTrue(ep.done); self.assertFalse(ep.connected)

    def test_service_port_is_resolved_from_current_link_and_peer(self):
        ep = self.current_service_endpoint([56409])
        syn = ep.feed(b'', 2)
        self.assertEqual(len(syn), 1)
        self.assertEqual(syn[0][67], SYN)
        self.assertEqual(int.from_bytes(syn[0][56:58], 'big'), 56409)
        self.assertEqual(ep.tcp_state, 'syn_prepared')
        self.assertEqual(ep.port_selection, 'unique_advertisement_on_current_link')
        self.assertEqual(ep.summary(2)['tcp']['target_service'], '_remoted._tcp.local.')

    def test_service_resolution_waits_for_unique_current_link_candidate(self):
        ep = self.current_service_endpoint([56409, 56410])
        self.assertEqual(ep.feed(b'', 2), [])
        self.assertIsNone(ep.port)
        self.assertEqual(ep.tcp_state, 'waiting_for_service')
        self.assertEqual(ep.port_selection, 'unavailable_or_ambiguous_on_current_link')
        # A later mDNS update can make the candidate unique; do not guess earlier.
        ep.discovery.summary = lambda now, include_addresses=False: {
            'peer_candidates': [{'mac': '02:00:00:00:00:02', 'service_candidates': [
                {'service': '_remoted._tcp.local.', 'port': 56411,
                 'advertised_addresses': ['fe80::3']}]}]}
        self.assertEqual(ep.feed(b'', 3), [])
        self.assertIsNone(ep.port)
        ep.discovery.summary = lambda now, include_addresses=False: {
            'peer_candidates': [{'mac': '02:00:00:00:00:02', 'service_candidates': [
                {'service': '_remoted._tcp.local.', 'port': 56411,
                 'advertised_addresses': ['fe80::2']}]}]}
        syn = ep.feed(b'', 4)
        self.assertEqual([frame[67] for frame in syn], [SYN])
        self.assertEqual(ep.port, 56411)

    def test_options_and_bounds(self):
        ep = self.endpoint()
        self.assertEqual(len(ep.feed(self.reply(ep, options=b'\x02\x04\x04\xc4'), 3)), 2)
        ep = self.endpoint()
        self.assertEqual(ep.feed(self.reply(ep, options=b'\x02\x09\0\0'), 3), [])
        self.assertEqual(ep.counts['tcp_rejected'], 1)
        for size in range(74):
            ep = self.endpoint(); self.assertEqual(ep.feed(b'\0'*size, 3), [])

    def test_no_syn_before_echo_or_success_before_ack_completion(self):
        ep = self.endpoint(); ep.tcp_state='waiting_for_echo'; ep.echo_verified=False
        self.assertEqual(ep.feed(b'', 3), [])
        ep.echo_verified=True; syn=ep.feed(b'', 4)[0]
        self.assertEqual(ep.feed(b'', 4), [])
        self.assertFalse(ep.connected)
        ep.fail(); self.assertEqual(ep.feed(self.reply(ep), 5), [])

    def test_runner_concurrent_handshake_and_uncertain_ack(self):
        for fail_ack in (False, True):
            incoming = queue.Queue(); writes = []
            endpoint = TcpEndpoint(peer=str(PEER), port=49164, source_port=49153, sequence=123,
                                   mac=MAC, address=HOST, cookie=COOKIE)
            session = MagicMock()
            link = SimpleNamespace()
            def write(frames, timeout_ms):
                frame = frames[0]; writes.append(frame)
                if frame[20] == 58 and frame[54] == 135 and ipaddress.IPv6Address(frame[62:78]) == PEER:
                    incoming.put(na())
                elif frame[20] == 58 and frame[54] == 128:
                    incoming.put(fixture(PEER, HOST, b'\x81\0\0\0' + frame[58:], hop=64))
                elif frame[20] == 6 and frame[67] == SYN:
                    incoming.put(tcp_frame(endpoint.peer_mac, MAC, PEER, HOST, 49164, 49153, 99, 124, SYN|ACK))
                elif frame[20] == 6 and frame[67] == ACK and fail_ack:
                    raise RuntimeError('uncertain TCP ACK write')
            link.write = write
            link.read = lambda timeout: [SimpleNamespace(frames=[incoming.get(timeout=timeout/1000)])]
            with patch.object(ncm_ipv6_probe, 'NcmLink', return_value=link):
                report = ncm_ipv6_probe.run(session, endpoint, seconds=3, initial_delay=0, stop_when=lambda ep: ep.done)
            self.assertEqual(report['cleanup'], 'deconfigured')
            self.assertEqual(session.control.call_args.args, (RELEASE,))
            self.assertEqual(endpoint.connected, not fail_ack)
            self.assertEqual(endpoint.reset_sent, not fail_ack)
            self.assertEqual([f[67] for f in writes if f[20] == 6], [SYN, ACK] if fail_ack else [SYN, ACK, RST|ACK])
            if fail_ack:
                self.assertIn('receive_error_type', report)
            else:
                self.assertNotIn('receive_error_type', report)

    def test_invalid_parameters(self):
        for port in (0,65536,'49164'):
            with self.assertRaises(ValueError): TcpEndpoint(peer='fe80::2', port=port)
        for peer in ('2001:db8::1', ''):
            with self.assertRaises(ValueError): TcpEndpoint(peer=peer, port=49164)
        for kwargs in ({'port':49164, 'service':'_remoted._tcp.local.'},
                       {'service':'not-a-service.local.'}, {}):
            with self.assertRaises(ValueError): TcpEndpoint(peer='fe80::2', **kwargs)


if __name__ == '__main__': unittest.main()
