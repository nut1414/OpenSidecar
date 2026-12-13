import io
import ipaddress
import json
import queue
import random
import struct
import threading
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from dns_probe import parse_dns
from ipv6_link import Endpoint, multicast_mac, solicited
from link_discovery import parse_frame
from native_usb import CONFIGURE, RELEASE, START4, BulkTransferError
import ncm_ipv6_probe

HOST = ipaddress.IPv6Address('fe80::1111')
PEER = ipaddress.IPv6Address('fe80::2222')
MAC = bytes.fromhex('020000001111')
PEER_MAC = bytes.fromhex('020000002222')
COOKIE = bytes(range(16))


def fixture(source, destination, body, *, source_mac=PEER_MAC, destination_mac=MAC, hop=255):
    # Independently construct peer ICMPv6 packets (no endpoint encoder).
    pseudo = source.packed + destination.packed + struct.pack('!I3xB', len(body), 58)
    content = bytearray(body)
    content[2:4] = b'\0\0'
    value = reference_checksum(pseudo + content)
    content[2:4] = value.to_bytes(2, 'big')
    return destination_mac + source_mac + b'\x86\xdd' + struct.pack(
        '!IHBB16s16s', 0x60000000, len(content), 58, hop, source.packed, destination.packed) + content


def reference_checksum(data):
    total = 0
    for i in range(0, len(data), 2):
        total += data[i] * 256 + (data[i + 1] if i + 1 < len(data) else 0)
        total = (total & 65535) + (total >> 16)
    return (65535 - total) & 65535


def ns(target=HOST, *, dad=False, mac=PEER_MAC):
    destination = solicited(target)
    body = b'\x87\0\0\0' + b'\0' * 4 + target.packed
    if not dad:
        body += b'\x01\x01' + mac
    return fixture(ipaddress.IPv6Address('::') if dad else PEER, destination, body,
                   source_mac=mac, destination_mac=multicast_mac(destination))


def na(*, source=PEER, target=PEER, solicited_flag=True, option_mac=PEER_MAC):
    flags = 0x60000000 if solicited_flag else 0x20000000
    return fixture(source, HOST, b'\x88\0\0\0' + struct.pack('!I', flags) +
                   target.packed + b'\x02\x01' + option_mac)


def ready():
    endpoint = Endpoint(MAC, HOST, PEER, COOKIE)
    endpoint.dad_frame()
    endpoint.dad_sent(0)
    endpoint.tick(1)
    return endpoint


class IPv6Tests(unittest.TestCase):
    def test_active_summary_keeps_addresses_redacted_until_opt_in(self):
        endpoint = ready()
        redacted = endpoint.summary(2)
        self.assertNotIn('link_addresses', redacted)
        self.assertNotIn('observed_addresses', json.dumps(redacted))
        visible = endpoint.summary(2, include_addresses=True)
        self.assertEqual(visible['link_addresses'],
                         {'host_ipv6': str(HOST), 'peer_ipv6': str(PEER)})

    def test_dad_wire_and_timer_only_after_actual_send(self):
        endpoint = Endpoint(MAC, HOST, PEER, COOKIE)
        frame = endpoint.dad_frame()
        self.assertEqual(frame[:14].hex(), '3333ff00111102000000111186dd')
        self.assertEqual(frame[54:58], bytes.fromhex('87005a05'))
        self.assertEqual(reference_checksum(bytes(16) + solicited(HOST).packed +
                         struct.pack('!I3xB', 24, 58) + frame[54:]), 0)
        packet = parse_frame(frame)
        self.assertEqual(packet.kind, 'neighbor_solicitation')
        self.assertIsNone(packet.source)
        self.assertEqual(packet.nd_target, str(HOST))
        self.assertEqual(endpoint.tick(20), [])
        endpoint.dad_sent(20)
        self.assertEqual(endpoint.tick(20.99), [])
        outgoing = endpoint.tick(21)
        self.assertEqual(len(outgoing), 2)
        self.assertEqual(endpoint.phase, 'ready')
        self.assertEqual(endpoint.tick(100), [])
        with self.assertRaises(ValueError):
            endpoint.dad_frame()

    def test_duplicate_and_own_loop_stop_without_source_assignment(self):
        for packet_kind in ('ns', 'na', 'loop'):
            endpoint = Endpoint(MAC, HOST)
            own = endpoint.dad_frame()
            packet = ns(dad=True) if packet_kind == 'ns' else na(target=HOST) if packet_kind == 'na' else own
            self.assertEqual(endpoint.feed(packet, 0), [])
            self.assertEqual(endpoint.phase, 'duplicate_or_loop')
            endpoint.dad_sent(0)
            self.assertEqual(endpoint.tick(2), [])

    def test_solicitations_do_not_use_tentative_address_and_ready_host_defends(self):
        endpoint = Endpoint(MAC, HOST)
        endpoint.dad_frame()
        self.assertEqual(endpoint.feed(ns(), 0), [])
        endpoint.dad_sent(0)
        endpoint.tick(1)
        reply = endpoint.feed(ns(), 2)[0]
        self.assertEqual(reply[:6], PEER_MAC)
        self.assertEqual(reply[58:62], bytes.fromhex('60000000'))
        self.assertEqual(parse_frame(reply).kind, 'neighbor_advertisement')
        reply = endpoint.feed(ns(dad=True), 2)[0]
        self.assertEqual(reply[:6], bytes.fromhex('333300000001'))
        self.assertEqual(reply[58:62], bytes.fromhex('20000000'))
        self.assertEqual(endpoint.phase, 'ready')

    def test_neighbor_then_exact_echo_round_trip(self):
        endpoint = ready()
        echo = endpoint.feed(na(), 2)[0]
        self.assertTrue(endpoint.neighbor_verified)
        self.assertFalse(endpoint.echo_verified)
        self.assertEqual(echo[:6], PEER_MAC)
        self.assertEqual(echo[21], 64)
        self.assertEqual(echo[58:], b'OS\0\x01' + COOKIE)
        self.assertEqual(reference_checksum(HOST.packed + PEER.packed + struct.pack('!I3xB', 24, 58) + echo[54:]), 0)
        reply = fixture(PEER, HOST, b'\x81\0\0\0OS\0\x01' + COOKIE, hop=64)
        endpoint.feed(reply, 3)
        self.assertTrue(endpoint.echo_verified)
        self.assertFalse(endpoint.summary(3)['native_session_verified'])

    def test_unrelated_unsolicited_mismatched_and_corrupt_replies_cannot_verify(self):
        endpoint = ready()
        for packet in (na(solicited_flag=False), na(target=HOST),
                       na(option_mac=MAC), na(source=ipaddress.IPv6Address('fe80::3333'))):
            endpoint.feed(packet, 2)
        # Claiming our own address deliberately terminates the endpoint.
        self.assertEqual(endpoint.phase, 'duplicate_or_loop')
        endpoint = ready()
        for packet in (na(solicited_flag=False), na(option_mac=MAC),
                       na(source=ipaddress.IPv6Address('fe80::3333')),
                       fixture(PEER, HOST, b'\x81\0\0\0OS\0\x01' + COOKIE)):
            self.assertEqual(endpoint.feed(packet, 2), [])
        self.assertFalse(endpoint.neighbor_verified)
        endpoint.feed(na(), 2)
        for packet in (fixture(PEER, HOST, b'\x81\0\0\0OS\0\x02' + COOKIE),
                       fixture(PEER, HOST, b'\x81\0\0\0OS\0\x01' + b'x' * 16),
                       fixture(PEER, HOST, b'\x81\0\0\0OS\0\x01' + COOKIE, source_mac=MAC)):
            endpoint.feed(packet, 3)
        self.assertFalse(endpoint.echo_verified)

    def test_mdns_checksums_and_two_questions_without_identity_values(self):
        endpoint = Endpoint(MAC, HOST)
        endpoint.dad_frame(); endpoint.dad_sent(0)
        frame = endpoint.tick(1)[0]
        self.assertEqual(frame[:6], bytes.fromhex('3333000000fb'))
        self.assertEqual(frame[21], 255)
        self.assertEqual(frame[54:58], bytes.fromhex('14e914e9'))
        self.assertEqual(reference_checksum(HOST.packed + ipaddress.IPv6Address('ff02::fb').packed +
            struct.pack('!I3xB', len(frame) - 54, 17) + frame[54:]), 0)
        self.assertEqual(parse_dns(frame[62:]), (0, False, []))
        self.assertEqual(struct.unpack_from('!H', frame, 66)[0], 2)
        text = json.dumps(endpoint.summary(2))
        self.assertNotIn(str(HOST), text)
        self.assertNotIn(MAC.hex(':'), text)

    def test_echo_response_budget_and_no_response_to_bad_packets(self):
        endpoint = ready()
        request = fixture(PEER, HOST, b'\x80\0\0\0\x01\x02\x03\x04hello', hop=64)
        reply = endpoint.feed(request, 2)[0]
        self.assertEqual(reply[54], 129)
        self.assertEqual(reply[58:], request[58:])
        for _ in range(15):
            self.assertEqual(len(endpoint.feed(request, 2)), 1)
        self.assertEqual(endpoint.feed(request, 2), [])
        self.assertEqual(endpoint.counts['responses'], 16)
        endpoint = ready()
        corrupt = bytearray(request); corrupt[-1] ^= 1
        for packet in (bytes(corrupt), request[:50], b'\0' * 70,
                       ns(mac=MAC).replace(MAC, PEER_MAC, 1)):
            endpoint.feed(packet, 2)
        self.assertFalse(endpoint.echo_verified)

    def test_malformed_mutations_are_bounded_and_cannot_crash(self):
        endpoint = ready()
        rng = random.Random(4861)
        packet = na()
        for _ in range(2000):
            data = bytearray(packet)
            for _ in range(rng.randrange(1, 5)):
                data[rng.randrange(len(data))] ^= rng.randrange(1, 256)
            endpoint.feed(bytes(data[:rng.randrange(len(data) + 1)]), 2)
        self.assertLessEqual(len(endpoint.discovery.peers), 32)
        self.assertLessEqual(endpoint.counts['responses'], 16)

    def test_invalid_endpoint_parameters_and_terminal_failure(self):
        for kwargs in ({'mac': b'\xff' * 6}, {'address': '2001:db8::1'},
                       {'address': 'fe80::1%4'}, {'peer': str(HOST)},
                       {'peer': 'ff02::1'}, {'cookie': b'x'}):
            with self.assertRaises(ValueError):
                Endpoint(**{'mac': MAC, 'address': HOST, **kwargs})
        endpoint = ready(); endpoint.fail()
        self.assertEqual(endpoint.feed(ns(), 2), [])
        self.assertEqual(endpoint.tick(2), [])


class ActiveRunnerTests(unittest.TestCase):
    def test_only_zero_byte_usb_cancel_at_observation_deadline_is_normal(self):
        deadline = 40.0
        read_started = 10.0
        timeout_ms = 30000
        end = 40.001
        expected = BulkTransferError(0xc00000b5, 0xc0010000, 0)
        self.assertTrue(ncm_ipv6_probe._is_observation_deadline_timeout(
            expected, read_started, timeout_ms, deadline, end))
        self.assertFalse(ncm_ipv6_probe._is_observation_deadline_timeout(
            expected, read_started, timeout_ms, deadline - 1, end))
        self.assertFalse(ncm_ipv6_probe._is_observation_deadline_timeout(
            BulkTransferError(0xc00000b5, 0xc0010000, 1),
            read_started, timeout_ms, deadline, end))
        self.assertFalse(ncm_ipv6_probe._is_observation_deadline_timeout(
            BulkTransferError(0xc0000185, 0xc0000004, 0),
            read_started, timeout_ms, deadline, end))

    def test_uncertain_out_is_not_retried_and_reader_drains_before_release(self):
        started = threading.Event()
        unblock = threading.Event()
        active = threading.Event()
        session = MagicMock()
        link = MagicMock()
        def read(timeout):
            active.set(); started.set()
            self.assertTrue(unblock.wait(2))
            active.clear()
            return []
        def write(frames, timeout_ms):
            self.assertTrue(started.wait(2))
            unblock.set()
            raise RuntimeError('private-uncertain-OUT')
        def control(code):
            if code == RELEASE:
                self.assertFalse(active.is_set())
        link.read.side_effect = read
        link.write.side_effect = write
        session.control.side_effect = control
        with patch.object(ncm_ipv6_probe, 'NcmLink', return_value=link):
            result = ncm_ipv6_probe.run(session, Endpoint(), seconds=3, initial_delay=0)
        link.write.assert_called_once()
        self.assertEqual(result['writes_completed'], 0)
        self.assertEqual(result['ipv6']['address_state'], 'failed')
        self.assertEqual(result['cleanup'], 'deconfigured')
        self.assertNotIn('private-uncertain-OUT', json.dumps(result))

    def test_live_thread_round_trip_and_drain_before_release(self):
        incoming = queue.Queue()
        events = []
        session = MagicMock()
        def control(code):
            events.append(code)
        session.control.side_effect = control
        link = SimpleNamespace(receiver=SimpleNamespace(pending_bytes=0))
        def write(frames, timeout_ms):
            frame = frames[0]
            if frame[20] == 58 and frame[54] == 135:
                target = ipaddress.IPv6Address(frame[62:78])
                if target == PEER:
                    incoming.put(na())
            elif frame[20] == 58 and frame[54] == 128:
                incoming.put(fixture(PEER, HOST, b'\x81\0\0\0' + frame[58:], hop=64))
        link.write = write
        link.read = lambda timeout: [SimpleNamespace(frames=[incoming.get(timeout=timeout / 1000)])]
        with patch.object(ncm_ipv6_probe, 'NcmLink', return_value=link):
            result = ncm_ipv6_probe.run(session, Endpoint(MAC, HOST, PEER, COOKIE), seconds=3, initial_delay=0)
        self.assertTrue(result['ipv6']['icmp_echo_verified'])
        self.assertEqual(result['writes_completed'], 4)
        self.assertEqual(events, [CONFIGURE, START4, RELEASE])
        self.assertNotIn('receive_error_type', result)

    def test_setup_and_receive_failures_are_redacted_and_deconfigured(self):
        session = MagicMock()
        session.control.side_effect = [RuntimeError('private-device-path'), None]
        result = ncm_ipv6_probe.run(session, Endpoint(), seconds=3)
        self.assertEqual(result['cleanup'], 'deconfigured')
        self.assertNotIn('private-device-path', json.dumps(result))
        session = MagicMock()
        link = MagicMock(); link.read.side_effect = RuntimeError('private')
        with patch.object(ncm_ipv6_probe, 'NcmLink', return_value=link):
            result = ncm_ipv6_probe.run(session, Endpoint(), seconds=3, initial_delay=1)
        link.write.assert_not_called()
        self.assertEqual(result['ipv6']['address_state'], 'failed')
        self.assertEqual(result['receive_error_type'], 'RuntimeError')
        self.assertEqual(result['cleanup'], 'deconfigured')

    def test_missing_driver_never_claims_reachability(self):
        output = io.StringIO()
        with patch.object(ncm_ipv6_probe, 'UsbSession', side_effect=RuntimeError('private')), \
                patch('sys.argv', ['probe', '--prepare']), redirect_stdout(output):
            self.assertEqual(ncm_ipv6_probe.main(), 1)
        self.assertFalse(json.loads(output.getvalue())['native_session_verified'])
        self.assertNotIn('private', output.getvalue())


if __name__ == '__main__':
    unittest.main()
