"""Offline fresh-endpoint selection fixtures; no real sockets or Mac access."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

import sidecar_usb_activation_capture as common
from discover_usb_rdlink_endpoint import collect
from test_sidecar_usb_activation_capture import name, record, reply


class EndpointTests(unittest.TestCase):
    def run_discovery(self, packets):
        class Probe:
            closed = False
            def setsockopt(self, *args): pass
            def bind(self, *args): pass
            def setblocking(self, *args): pass
            def sendto(self, *args): pass
            def recvfrom(self, *args): return packets.pop(0)
            def close(self): self.closed = True
        probe = Probe()
        context = {'mapping_status': 'parsed', 'interface_usb': {'fixture': 5},
                   'address_interfaces': {'fe80::1': {'fixture'}}, 'canonical': lambda value: value}
        api = {'map_usb_context': lambda source: context, 'SERVICES': common.SERVICES,
               'make_query': common.make_query, 'parse_response': common.parse_response,
               'service_counts': common.service_counts}
        ticks = [0]
        def clock(): ticks[0] += .2; return ticks[0]
        output = io.StringIO()
        with patch('discover_usb_rdlink_endpoint.socket.socket', return_value=probe), \
             patch('discover_usb_rdlink_endpoint.socket.if_nametoindex', return_value=17), \
             patch('discover_usb_rdlink_endpoint.time.monotonic', side_effect=clock), \
             patch('discover_usb_rdlink_endpoint.select.select', side_effect=lambda *args: ([probe], [], []) if packets else ([], [], [])), \
             contextlib.redirect_stdout(output):
            code = collect(api, 'fixture')
        self.assertTrue(probe.closed)
        self.assertNotIn('fe80::', output.getvalue())
        self.assertNotIn('PRIVATE-DEVICE', output.getvalue())
        return code, [json.loads(line) for line in output.getvalue().splitlines()]

    def packet(self, ports, peer='fe80::2', scope=17, ttl=120):
        body = reply(*[record('PRIVATE-DEVICE._rdlink._tcp.local.', 33,
                             b'\0\0\0\0'+port.to_bytes(2, 'big')+name('private.local.'), ttl=ttl)
                       for port in ports])
        return body, (peer, 5353, 0, scope)

    def test_one_live_candidate_is_selected(self):
        code, records = self.run_discovery([self.packet([54321])])
        self.assertEqual(code, 0)
        self.assertEqual(records[-1]['port'], 54321)
        self.assertFalse(records[-1]['peer_authenticated'])

    def test_multiple_candidates_are_not_selected(self):
        code, records = self.run_discovery([self.packet([54321, 54322])])
        self.assertEqual(code, 2)
        self.assertEqual(records[-1]['candidates'], 2)
        self.assertFalse(any(row['event'] == 'rdlink_endpoint' for row in records))

    def test_same_port_from_two_peers_is_ambiguous(self):
        code, records = self.run_discovery([self.packet([54321]), self.packet([54321], peer='fe80::3')])
        self.assertEqual(code, 2)
        self.assertEqual(records[-1]['candidates'], 2)

    def test_wrong_interface_scope_is_rejected(self):
        code, records = self.run_discovery([self.packet([54321], scope=99)])
        self.assertEqual(code, 2)
        self.assertEqual(records[-1]['responses'], 0)

    def test_local_echo_is_not_peer(self):
        code, records = self.run_discovery([self.packet([54321], peer='fe80::1')])
        self.assertEqual(code, 2)
        self.assertEqual(records[-1]['candidates'], 0)

    def test_goodbye_does_not_create_candidate(self):
        code, records = self.run_discovery([self.packet([54321], ttl=0)])
        self.assertEqual(code, 2)
        self.assertEqual(records[-1]['candidates'], 0)

    def test_invalid_dns_not_forwarded(self):
        code, records = self.run_discovery([(b'PRIVATE-DEVICE', ('fe80::2', 5353, 0, 17))])
        self.assertEqual(code, 2)
        self.assertEqual(records[-1]['invalid_responses'], 1)


if __name__ == '__main__':
    unittest.main()
