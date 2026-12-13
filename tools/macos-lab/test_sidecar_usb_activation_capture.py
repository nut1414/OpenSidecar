"""Offline DNS fixtures for the USB activation collector; no sockets or SSH."""
import ipaddress
import struct
import unittest
import contextlib
import io
import json
from types import SimpleNamespace
from unittest.mock import patch
from sidecar_usb_activation_capture import (dns_name, make_query, parse_response,
    service_counts, SERVICES, wait_for_fresh_usb, capture_phases, map_usb_context,
    sanitize_trigger_event, TriggerLogTimeline)


def name(value):
    return b''.join(bytes([len(part)])+part.encode('ascii') for part in value.rstrip('.').split('.'))+b'\0'


def record(owner, kind, value, ttl=120):
    return name(owner)+struct.pack('!HHIH', kind, 1, ttl, len(value))+value


def reply(*records):
    return struct.pack('!6H', 0x5343, 0x8400, 0, len(records), 0, 0)+b''.join(records)


class CaptureDnsTests(unittest.TestCase):
    def test_query_matches_windows_three_service_profile(self):
        query = make_query()
        self.assertEqual(struct.unpack_from('!6H', query), (0x5343, 0, 3, 0, 0, 0))
        offset = 12
        for expected in SERVICES:
            actual, offset = dns_name(query, offset)
            self.assertEqual(actual, expected)
            self.assertEqual(struct.unpack_from('!HH', query, offset), (12, 1))
            offset += 4
        self.assertEqual(offset, len(query))

    def test_positive_controls_without_rdlink(self):
        records = parse_response(reply(*[
            record(service, 12, name('fixture.'+service)) for service in SERVICES[:2]]))
        counts = service_counts(records)
        self.assertEqual(counts[SERVICES[0]], {'ptr': 1, 'srv': 0})
        self.assertEqual(counts[SERVICES[1]], {'ptr': 1, 'srv': 0})
        self.assertEqual(counts[SERVICES[2]], {'ptr': 0, 'srv': 0})

    def test_rdlink_srv_address_and_goodbye(self):
        service, instance, target = SERVICES[2], 'fixture.'+SERVICES[2], 'peer.local.'
        records = parse_response(reply(
            record(service, 12, name(instance)),
            record(instance, 33, struct.pack('!HHH', 0, 0, 51052)+name(target)),
            record(target, 28, ipaddress.IPv6Address('fe80::2').packed),
            record(service, 12, name(instance), ttl=0)))
        self.assertEqual(service_counts(records)[service], {'ptr': 1, 'srv': 1})
        self.assertIn((instance, 33, (51052, target)), records)
        self.assertIn((target, 28, 'fe80::2'), records)

    def test_compressed_ptr(self):
        owner = name(SERVICES[2])
        packet = struct.pack('!6H', 0x5343, 0x8400, 0, 1, 0, 0)+owner
        packet += struct.pack('!HHIH', 12, 1, 120, 2)+b'\xc0\x0c'
        self.assertEqual(parse_response(packet), [(SERVICES[2], 12, SERVICES[2])])

    def test_invalid_headers_and_truncation(self):
        valid = reply(record(SERVICES[2], 12, name('fixture.'+SERVICES[2])))
        for offset in range(len(valid)):
            with self.subTest(length=offset), self.assertRaises((ValueError, UnicodeError, struct.error)):
                parse_response(valid[:offset])
        for field in (0x0000, 0x8001, 0x8200, 0x8800):
            packet = bytearray(valid)
            struct.pack_into('!H', packet, 2, field)
            with self.subTest(flags=field), self.assertRaises(ValueError):
                parse_response(packet)
        packet = bytearray(valid); packet[1] ^= 1
        with self.assertRaises(ValueError):
            parse_response(packet)

    def test_bad_name_pointers_and_record_sizes(self):
        for packet in (b'\xc0\x00', b'\xc0\xff', b'\xc0', b'\x40'):
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                dns_name(packet, 0)
        for kind, body in ((12, b'\0\0'), (33, b'\0'*6)):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                parse_response(reply(record(SERVICES[2], kind, body)))


class FreshUsbTests(unittest.TestCase):
    def setUp(self):
        self.elapsed = 0
        self.output = io.StringIO()
        self.detached = {'mapping_status': 'parsed', 'interface_usb': {}, 'address_interfaces': {}}
        self.ready = {'mapping_status': 'parsed', 'interface_usb': {'fixture': 5},
                      'address_interfaces': {'fe80::2': {'fixture'}}}

    def pause(self, seconds):
        self.elapsed += seconds

    def wait(self, states, timeout=3):
        states = iter(states)
        with contextlib.redirect_stdout(self.output):
            return wait_for_fresh_usb(lambda: next(states), timeout,
                                      lambda: self.elapsed, self.pause)

    def test_detached_then_enumerating_then_ready(self):
        enumerating = dict(self.ready, address_interfaces={})
        self.assertIs(self.wait([self.detached, enumerating, self.ready]), self.ready)
        self.assertEqual(self.elapsed, 1)
        self.assertIn('CONNECT_IPAD_TO_MAC_NOW', self.output.getvalue())
        self.assertNotIn('fe80::2', self.output.getvalue())

    def test_already_connected_is_rejected_before_prompt(self):
        with self.assertRaisesRegex(ValueError, 'start_with_ipad_disconnected'):
            self.wait([self.ready])
        self.assertEqual(self.output.getvalue(), '')

    def test_mapping_failure_does_not_count_as_detachment(self):
        with self.assertRaisesRegex(ValueError, 'initial_usb_mapping_unavailable'):
            self.wait([dict(self.detached, mapping_status='unavailable')])

    def test_two_usb5_links_are_rejected(self):
        ambiguous = dict(self.ready, interface_usb={'one': 5, 'two': 5})
        with self.assertRaisesRegex(ValueError, 'multiple_usb_data5'):
            self.wait([self.detached, ambiguous])

    def test_timeout_without_enumeration(self):
        with self.assertRaisesRegex(TimeoutError, 'fresh_usb_enumeration_timeout'):
            self.wait([self.detached]*4)
        self.assertEqual(self.elapsed, 3)

    def test_late_mapper_result_cannot_pass_deadline(self):
        states = iter([self.detached, self.ready])
        def mapper():
            result = next(states)
            if result is self.ready:
                self.elapsed = 4
            return result
        with contextlib.redirect_stdout(self.output), self.assertRaises(TimeoutError):
            wait_for_fresh_usb(mapper, 3, lambda: self.elapsed, self.pause)

    def test_baseline_only_has_no_trigger_phase(self):
        self.assertEqual(capture_phases(20, 0), [('baseline', 20)])
        self.assertEqual(capture_phases(8, 45), [('baseline', 8), ('after_trigger', 45)])

    def test_mapper_context_preserved_without_polling_output(self):
        with contextlib.redirect_stdout(self.output):
            context = map_usb_context("print('fixture')\ninterface_usb = {}\ndef canonical(x): return x")
        self.assertEqual(self.output.getvalue(), '')
        self.assertEqual(context['interface_usb'], {})
        self.assertEqual(context['canonical']('fixture'), 'fixture')


class TriggerTimelineTests(unittest.TestCase):
    @staticmethod
    def entry(message, process='rapportd'):
        return {'processImagePath': '/usr/libexec/'+process, 'eventMessage': message,
                'private_other_field': 'DO-NOT-EMIT'}

    def test_only_fixed_markers_and_salted_labels_leave_parser(self):
        raw = self.entry('RDLinkCnx-987 Send _systemInfo com.apple.sidecar '
                         'DEVICE-FIXTURE fe80::2 credentials=DO-NOT-EMIT')
        result = sanitize_trigger_event(raw, lambda value: 'salted_fixture')
        self.assertEqual(result['markers'], ['_systemInfo'])
        self.assertEqual(result['direction_hint'], 'send')
        self.assertEqual(result['channel_hints'], ['RDLinkCnx'])
        self.assertEqual(result['connection_labels'], ['salted_fixture'])
        encoded = json.dumps(result)
        for value in ('DEVICE-FIXTURE', 'fe80::2', 'DO-NOT-EMIT', 'RDLinkCnx-987'):
            self.assertNotIn(value, encoded)
        self.assertFalse(result['wire_or_admission_proven'])

    def test_unrelated_process_or_substring_is_not_protocol_evidence(self):
        for entry in (self.entry('Send _systemInfo', 'other'),
                      self.entry('fake_systemInfo _systemInfoSuffix'),
                      self.entry('com.apple.sidecar.unrelated'),
                      self.entry('ordinary unrelated log'), None,
                      {'processImagePath': '/usr/libexec/rapportd', 'eventMessage': 1}):
            self.assertIsNone(sanitize_trigger_event(entry, lambda value: 'fixture'))

    def test_ambiguous_direction_and_mixed_channels_remain_hints(self):
        event = sanitize_trigger_event(self.entry('Send Received _streamStart CLinkCnx RDLinkCnx'),
                                       lambda value: 'fixture')
        self.assertEqual(event['direction_hint'], 'ambiguous')
        self.assertEqual(event['channel_hints'], ['CLinkCnx', 'RDLinkCnx'])
        self.assertFalse(event['wire_or_admission_proven'])

    def test_receiver_local_activation_marker(self):
        event = sanitize_trigger_event(self.entry('remoteDisplayStartServerSessionID: fixture',
                                                 'SidecarRelay'), lambda value: 'fixture')
        self.assertEqual(event['markers'], ['remoteDisplayStartServerSessionID'])
        self.assertEqual(event['direction_hint'], 'unspecified')

    def test_handler_registration_is_a_hint_not_a_wire_send(self):
        event = sanitize_trigger_event(self.entry('Registering handler _streamStart'), label=lambda x: 'fixture')
        self.assertEqual(event['operation_hint'], 'registration')
        self.assertEqual(event['direction_hint'], 'unspecified')

    def test_only_known_numeric_stream_types_are_returned(self):
        event = sanitize_trigger_event(self.entry('Received _streamStart {"_streamType":2, "_streamKey":"PRIVATE", "_streamID":"PRIVATE"}'), lambda x: 'fixture')
        self.assertEqual(event['stream_types_visible'], [2])
        self.assertNotIn('PRIVATE', json.dumps(event))
        hidden = sanitize_trigger_event(self.entry('_streamStart _streamType=<private> _streamType=123'), lambda x: 'fixture')
        self.assertEqual(hidden['stream_types_visible'], [])

    def test_safe_log_time_and_process_metadata_are_correlated_without_raw_ids(self):
        raw = dict(self.entry('Send _systemInfo'), timestamp='2026-12-02 18:00:00.123+0100',
                   processID=12345, activityIdentifier=98765)
        event = sanitize_trigger_event(raw, lambda x: 'salted_fixture')
        self.assertEqual(event['log_timestamp'], raw['timestamp'])
        self.assertEqual(event['process_label'], 'salted_fixture')
        self.assertEqual(event['activity_label'], 'salted_fixture')
        self.assertNotIn('12345', json.dumps(event))
        self.assertNotIn('98765', json.dumps(event))

    def test_invalid_time_is_not_forwarded(self):
        raw = dict(self.entry('Send _systemInfo'), timestamp='PRIVATE-DEVICE')
        self.assertNotIn('log_timestamp', sanitize_trigger_event(raw, lambda x: 'fixture'))

    def reader(self, data):
        timeline = TriggerLogTimeline(lambda value: 'salted_fixture')
        timeline.process = SimpleNamespace(stdout=io.BytesIO(data), poll=lambda: 0)
        timeline.read_stream()
        return timeline

    def test_invalid_and_oversized_lines_do_not_leak_or_block_following_event(self):
        valid = json.dumps(self.entry('Received _systemInfo')).encode()+b'\n'
        timeline = self.reader(b'not JSON\n'+b'x'*100000+b'\n'+valid)
        events = []
        timeline.drain(events.append, 'after_trigger')
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['markers'], ['_systemInfo'])
        self.assertEqual(timeline.oversized, 1)
        self.assertFalse(timeline.reader_failed)

    def test_bounded_queue_reports_loss(self):
        line = json.dumps(self.entry('Send _systemInfo')).encode()+b'\n'
        timeline = self.reader(line*130)
        self.assertEqual(timeline.events.qsize(), 128)
        self.assertEqual(timeline.dropped, 2)

    def test_emission_limit_reports_loss_without_claiming_absence(self):
        timeline = self.reader((json.dumps(self.entry('Send _systemInfo'))+'\n').encode())
        timeline.emitted = 500
        events = []
        timeline.drain(events.append, 'after_trigger')
        self.assertEqual(events, [])
        self.assertEqual(timeline.dropped, 1)
        self.assertTrue(timeline.summary()['absence_is_not_wire_absence'])

    def test_empty_or_invisible_log_does_not_prove_wire_absence(self):
        timeline = self.reader(b'')
        self.assertEqual(timeline.summary()['emitted_events'], 0)
        self.assertTrue(timeline.summary()['absence_is_not_wire_absence'])

    def test_log_process_failure_is_sanitized_and_nonfatal(self):
        timeline = TriggerLogTimeline(lambda value: 'fixture')
        with patch('sidecar_usb_activation_capture.subprocess.Popen',
                   side_effect=OSError('PRIVATE-ERROR-DETAILS')):
            self.assertFalse(timeline.start())
        timeline.close()
        self.assertNotIn('PRIVATE-ERROR-DETAILS', json.dumps(timeline.summary()))

    def test_started_reader_is_joined_and_pipe_closed(self):
        process = SimpleNamespace(stdout=io.BytesIO(
            (json.dumps(self.entry('Send _systemInfo'))+'\n').encode()), poll=lambda: 0)
        timeline = TriggerLogTimeline(lambda value: 'fixture')
        with patch('sidecar_usb_activation_capture.subprocess.Popen', return_value=process):
            self.assertTrue(timeline.start())
        timeline.close()
        self.assertFalse(timeline.thread.is_alive())
        self.assertTrue(process.stdout.closed)
        self.assertEqual(timeline.events.qsize(), 1)


if __name__ == '__main__':
    unittest.main()
