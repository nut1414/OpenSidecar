"""Offline lifecycle/redaction/state tests. No Mac, sockets or subprocesses."""
import hashlib
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sidecar_usb_lifecycle_capture import (browse_event, socket_rows, process_rows,
                                          differences, Lifecycle)


def label(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def context(mapping=None):
    return {'mapping_status': 'parsed', 'interface_usb': mapping or {},
            'address_interfaces': {'fe80::1': {'fixture_usb5'}},
            'canonical': lambda value: value.strip('[]').split('%')[0]}


class MetadataTests(unittest.TestCase):
    def test_browse_add_remove_sanitizes_instance(self):
        for change in ('Add', 'Rmv'):
            event = browse_event('19:00:00.001 '+change+' 2 17 local. _rdlink._tcp. PRIVATE-DEVICE',
                                 '_rdlink._tcp', label)
            self.assertEqual(event['change'], change)
            self.assertEqual(event['interface_index'], 17)
            self.assertNotIn('PRIVATE-DEVICE', json.dumps(event))

    def test_browse_rejects_headers_and_unrelated_services(self):
        for text in ('Timestamp A/R Flags if Domain Service Instance',
                     '19:00:00 Add 2 17 local. _other._tcp. fixture'):
            self.assertIsNone(browse_event(text, '_rdlink._tcp', label))

    def test_tcp_udp_metadata_has_no_addresses_or_pids(self):
        raw = ('p4123\ncSidecarRelay\nf4\nPTCP\nTST=ESTABLISHED\n'
               'n[fe80::1%fixture_usb5]:49152->[fe80::2%fixture_usb5]:50001\n'
               'f5\nPUDP\nn[fe80::1%fixture_usb5]:50002\n')
        rows = socket_rows(raw, context({'fixture_usb5': 5}), label)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['local']['usb_data_interfaces'], [5])
        self.assertEqual(rows[0]['remote']['port'], 50001)
        self.assertEqual(rows[1]['protocol'], 'UDP')
        self.assertIsNone(rows[1]['remote'])
        encoded = json.dumps(rows)
        for secret in ('fe80::', 'fixture_usb5', '4123'):
            self.assertNotIn(secret, encoded)

    def test_unrelated_socket_process_not_emitted(self):
        self.assertEqual(socket_rows('p999\ncunrelated\nf1\nPTCP\nn*:12\n', context(), label), [])

    def test_process_rows_are_allowlisted_and_salted(self):
        rows = process_rows(' 4123 /usr/libexec/SidecarRelay\n 5123 /other/private\n', label)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['process'], 'SidecarRelay')
        self.assertNotIn('4123', json.dumps(rows))

    def test_state_change_is_not_false_socket_birth_or_death(self):
        old, _ = differences(set(), [{'socket_label': 'fixture', 'state': 'ESTABLISHED'}])
        current, changes = differences(old, [{'socket_label': 'fixture', 'state': 'CLOSE_WAIT'}])
        self.assertEqual([change for change, _ in changes], ['changed'])
        _, removed = differences(current, [])
        self.assertEqual([change for change, _ in removed], ['removed'])

    def test_retained_process_does_not_get_a_second_birth(self):
        rows = [{'process_label': 'fixture', 'process': 'SidecarRelay'}]
        old, _ = differences(set(), rows)
        _, changes = differences(old, rows)
        self.assertEqual(changes, [])


class LifecycleTests(unittest.TestCase):
    def make_capture(self):
        trace = SimpleNamespace(start=lambda: True, close=lambda: None,
                                drain=lambda emit, phase: None, summary=lambda: {})
        common = {'TriggerLogTimeline': lambda label: trace,
                  'map_usb_context': lambda source: context()}
        capture = Lifecycle(common, 'fixture', 5)
        capture.events = []
        capture.emit = capture.events.append
        capture.browsers = SimpleNamespace(start=lambda: [], close=lambda: [],
                                          dropped=0, reader_failures=0)
        return capture

    def test_entire_stage_order_including_two_distinct_disconnects(self):
        capture = self.make_capture()
        stages = []
        capture.observe = lambda name, seconds: stages.append(name)
        capture.action = lambda name, prompt, condition=None: stages.append(name)
        with patch('sidecar_usb_lifecycle_capture.ACTIVE_SECONDS', 30, create=True), \
             patch('sidecar_usb_lifecycle_capture.STOP_SECONDS', 25, create=True):
            capture.run()
        self.assertEqual(stages, ['usb_detached_before', 'connect_usb',
            'usb_connected_sidecar_idle', 'start_sidecar', 'sidecar_active', 'stop_sidecar',
            'sidecar_stopped_usb_connected', 'disconnect_usb', 'usb_detached_after'])
        self.assertTrue(any(event.get('event') == 'lifecycle_complete' for event in capture.events))
        self.assertEqual(capture.events[-1]['event'], 'coverage_summary')

    def test_already_attached_fails_and_still_records_coverage(self):
        capture = self.make_capture()
        capture.common['map_usb_context'] = lambda source: context({'fixture_usb5': 3})
        with patch('sidecar_usb_lifecycle_capture.socket.if_nametoindex', return_value=17), \
             self.assertRaisesRegex(RuntimeError, 'start_with_usb_disconnected'):
            capture.run()
        self.assertEqual(capture.events[-1]['event'], 'coverage_summary')

    def test_reconnect_is_distinct_from_explicit_session_stop(self):
        capture = self.make_capture()
        stages = []
        capture.observe = lambda name, seconds: stages.append(name)
        capture.action = lambda name, prompt, condition=None: stages.append(name)
        with patch('sidecar_usb_lifecycle_capture.ACTIVE_SECONDS', 30, create=True), \
             patch('sidecar_usb_lifecycle_capture.STOP_SECONDS', 25, create=True), \
             patch('sidecar_usb_lifecycle_capture.INCLUDE_RECONNECT', True, create=True):
            capture.run()
        self.assertEqual(stages[5:10], ['interrupt_usb', 'sidecar_open_usb_missing',
                         'reconnect_usb', 'sidecar_auto_reconnect', 'confirm_auto_recovery'])
        self.assertLess(stages.index('confirm_auto_recovery'), stages.index('stop_sidecar'))
        self.assertLess(stages.index('stop_sidecar'), stages.index('disconnect_usb'))

    def test_mapping_failure_is_not_usb_detachment(self):
        capture = self.make_capture()
        capture.common['map_usb_context'] = lambda source: {'mapping_status': 'unavailable'}
        capture.update_mapping()
        self.assertFalse(capture.absent())
        self.assertEqual(capture.counts['mapping_errors'], 1)

    def test_detachment_is_logged_even_after_bsd_interface_already_vanished(self):
        capture = self.make_capture()
        states = iter([context({'fixture_usb3': 3}), context()])
        capture.common['map_usb_context'] = lambda source: next(states)
        with patch('sidecar_usb_lifecycle_capture.socket.if_nametoindex', side_effect=OSError):
            capture.update_mapping(); capture.update_mapping()
        changes = [e for e in capture.events if e.get('event') == 'usb_mapping_change']
        self.assertEqual([e['data_interfaces'] for e in changes], [[3], []])

    def invoke_action(self, capture, chunks, condition=None):
        capture.tick = lambda: None
        counter = [0]
        def clock():
            counter[0] += .2
            return counter[0]
        chunks = iter(chunks)
        with patch('sidecar_usb_lifecycle_capture.time.monotonic', side_effect=clock), \
             patch('sidecar_usb_lifecycle_capture.select.select', return_value=([1], [], [])), \
             patch('sidecar_usb_lifecycle_capture.os.read', side_effect=lambda *args: next(chunks)), \
             patch('sidecar_usb_lifecycle_capture.sys.stdin', SimpleNamespace(fileno=lambda: 0)):
            return capture.action('start_sidecar', 'fixture prompt', condition)

    def test_matching_operator_ack_advances_phase(self):
        capture = self.make_capture()
        result = self.invoke_action(capture, [b'{"ack":"start_sidecar","result":"done"}\n'])
        self.assertEqual(result, 'done')
        self.assertTrue(any(e.get('event') == 'operator_ack' for e in capture.events))

    def test_wrong_ack_does_not_advance_phase(self):
        capture = self.make_capture()
        result = self.invoke_action(capture, [b'{"ack":"connect_usb","result":"done"}\n',
                                             b'{"ack":"start_sidecar","result":"failed"}\n'])
        self.assertEqual(result, 'failed')

    def test_operator_channel_close_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'operator_channel_closed'):
            self.invoke_action(self.make_capture(), [b''])

    def test_failed_physical_action_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'physical_action_failed'):
            self.invoke_action(self.make_capture(), [b'{"ack":"start_sidecar","result":"failed"}\n'], lambda: False)

    def test_action_timeout_is_recorded(self):
        capture = self.make_capture()
        capture.tick = lambda: None
        ticks = iter(range(100))
        with patch('sidecar_usb_lifecycle_capture.time.monotonic', side_effect=lambda: next(ticks)), \
             patch('sidecar_usb_lifecycle_capture.select.select', return_value=([], [], [])), \
             self.assertRaisesRegex(TimeoutError, 'lifecycle_action_timeout'):
            capture.action('start_sidecar', 'fixture prompt')
        self.assertEqual(capture.events[-1]['event'], 'operator_action_timeout')

    def test_partial_capture_still_closes_readers_and_records_coverage(self):
        capture = self.make_capture()
        closed = []
        capture.trace.close = lambda: closed.append('log')
        capture.browsers.close = lambda: closed.append('bonjour') or []
        capture.observe = lambda *args: (_ for _ in ()).throw(RuntimeError('fixture'))
        with self.assertRaisesRegex(RuntimeError, 'fixture'):
            capture.run()
        self.assertEqual(closed, ['bonjour', 'log'])
        self.assertEqual(capture.events[-1]['event'], 'coverage_summary')


if __name__ == '__main__':
    unittest.main()
