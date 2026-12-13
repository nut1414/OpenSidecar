"""Offline safety/ABI checks for the relay payload observer; no attach/eval."""
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch


class RelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            'relay_observer', Path(__file__).with_name('sidecar_relay_payload_capture.py'))
        cls.m = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {'lldb': NS(eFunctionNameTypeFull=1, LLDB_INVALID_ADDRESS=-1)}):
            spec.loader.exec_module(cls.m)

    def setUp(self):
        self.m.ROWS.clear(); self.m.SITES.clear(); self.m.CONNECTIONS.clear()
        self.m.ERRORS = 0; self.m.HITS = 0; self.m.PARTIAL = 0

    def frame(self):
        values = {'rdi': 0x1234, 'rdx': 0x2345, 'rcx': 0x3456}
        return NS(GetThread=lambda: NS(GetProcess=lambda: NS(GetTarget=lambda: object())),
                  FindRegister=lambda name: NS(IsValid=lambda: name in values,
                                              GetValueAsUnsigned=lambda: values[name]))

    def location(self):
        return NS(GetAddress=lambda: NS(GetLoadAddress=lambda target: 0x1000))

    def test_entry_sites_channel_by_class(self):
        def scalar(frame, expression):
            rdisplay = 'RPRemoteDisplaySession' in expression
            companion = 'RPCompanionLinkClient' in expression
            req = '@selector(sendRequestID:request:options:responseHandler:)' in expression
            evt = '@selector(sendEventID:event:options:completion:)' in expression
            if 'instancesRespondToSelector' in expression:
                return 1 if (req or evt) else 0
            if 'instanceMethodForSelector' in expression:
                if req and rdisplay: return 0xA0
                if evt and rdisplay: return 0xB0
                if req and companion: return 0xC0
                if evt and companion: return 0xD0
                return 0
            if 'objc_getClass' in expression:
                return 1
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar):
            found, diag = self.m.entry_sites(object(), object())
        self.assertEqual(found, {
            0xA0: {'kind': 'request', 'channel': 'rdlink'},
            0xB0: {'kind': 'event', 'channel': 'rdlink'},
            0xC0: {'kind': 'request', 'channel': 'companion'},
            0xD0: {'kind': 'event', 'channel': 'companion'}})
        self.assertEqual(diag['classes_present'], ['RPRemoteDisplaySession', 'RPCompanionLinkClient'])
        self.assertEqual(diag['sites_by_channel'], {'rdlink': 2, 'companion': 2})

    def test_request_emits_fields_and_channel(self):
        # id 0x2345 = string "_systemInfo"; body 0x3456 = 2-key dict with
        # NSNumber keys 0/1 and value types number(5) and data(len 8).
        self.m.SITES[0x1000] = {'kind': 'request', 'channel': 'rdlink'}
        def scalar(frame, e, timeout_us=300000):
            if '0x2345' in e and 'NSString class' in e: return 1
            if '0x2345' in e and 'UTF8String' in e: return 0x1111
            if '0x3456' in e and 'NSDictionary class' in e: return 1
            if '0x3456' in e and ' count]' in e: return 2
            if '0x3456' in e and 'allKeys]' in e: return 0x4000
            if '0x3456' in e and 'objectForKey:@"_clSrv"' in e: return 0
            if '0x3456' in e and 'objectForKey:(id)0x5000' in e: return 0x6000
            if '0x3456' in e and 'objectForKey:(id)0x5001' in e: return 0x6001
            if '0x4000' in e and ' count]' in e: return 2
            if '0x4000' in e and 'objectAtIndex:0' in e: return 0x5000
            if '0x4000' in e and 'objectAtIndex:1' in e: return 0x5001
            if '0x5000' in e and 'NSNumber class' in e: return 1
            if '0x5000' in e and 'unsignedLongLongValue' in e: return 0
            if '0x5001' in e and 'NSNumber class' in e: return 1
            if '0x5001' in e and 'unsignedLongLongValue' in e: return 1
            if '0x6000' in e and 'NSNumber class' in e: return 1
            if '0x6000' in e and 'unsignedLongLongValue' in e: return 5
            if '0x6001' in e and 'NSData class' in e: return 1
            if '0x6001' in e and ' length]' in e: return 8
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar), \
             patch.object(self.m, 'read_cstring', side_effect=lambda frame, ptr, limit=1024: '_systemInfo' if ptr == 0x1111 else ''), \
             patch.object(self.m, 'emit'):
            self.m.capture_cb(self.frame(), self.location(), {})
        row = self.m.ROWS[0]
        self.assertEqual(row['channel'], 'rdlink')
        self.assertEqual(row['identifier'], '_systemInfo')
        self.assertEqual(row['fields'], ['#0=n5', '#1=d8'])
        self.assertEqual(row['dictionary_count'], 2)
        self.assertEqual(row['service'], 'other_or_absent')
        self.assertNotIn('4660', str(row))   # 0x1234 self pointer never reported

    def test_soft_failure_uses_register_code_without_error_text(self):
        # Messaging the id register faults (primitive, not an object); the raw
        # register value becomes the event code. No error text leaks.
        self.m.SITES[0x1000] = {'kind': 'event', 'channel': 'companion'}
        with patch.object(self.m, 'scalar', side_effect=ValueError('PRIVATE')), patch.object(self.m, 'emit') as emit:
            self.m.capture_cb(self.frame(), self.location(), {})
        emit.assert_called_once()
        row = self.m.ROWS[0]
        self.assertEqual(row['channel'], 'companion')
        self.assertEqual(row['identifier'], '#%d' % 0x2345)
        self.assertEqual(row['event_code'], 0x2345)
        self.assertFalse(row['dictionary_valid'])
        self.assertEqual(self.m.ERRORS, 0)
        self.assertGreater(self.m.PARTIAL, 0)
        self.assertNotIn('PRIVATE', str(row))

    def test_numeric_event_id(self):
        # id 0x2345 is an NSNumber (not string) with value 5 => event_code 5.
        self.m.SITES[0x1000] = {'kind': 'event', 'channel': 'rdlink'}
        def scalar(frame, e, timeout_us=300000):
            if '0x2345' in e and 'NSString class' in e: return 0
            if '0x2345' in e and 'NSNumber class' in e: return 1
            if '0x2345' in e and 'unsignedLongLongValue' in e: return 5
            if '0x3456' in e and 'NSDictionary class' in e: return 0   # body not a dict
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar), patch.object(self.m, 'emit'):
            self.m.capture_cb(self.frame(), self.location(), {})
        row = self.m.ROWS[0]
        self.assertEqual(row['identifier'], '#5')
        self.assertEqual(row['event_code'], 5)
        self.assertFalse(row['dictionary_valid'])

    def test_capture_is_bounded(self):
        self.m.ROWS.extend([{}] * self.m.LIMIT)
        with patch.object(self.m, 'scalar') as scalar:
            self.assertFalse(self.m.capture_cb(None, None, {}))
        scalar.assert_not_called()

    def test_attach_prefers_running_then_waits_for_launch(self):
        running = NS(IsValid=lambda: True)
        # Running: first candidate attaches with wait_for False.
        calls = []
        def attach_running(listener, name, wait_for, error):
            calls.append((name, wait_for))
            return running
        target = NS(AttachToProcessWithName=attach_running)
        with patch.object(self.m, 'lldb', NS(SBError=lambda: NS(Fail=lambda: False))):
            process, name, waited = self.m.attach(target, object())
        self.assertIs(process, running)
        self.assertEqual(name, 'SidecarRelay')
        self.assertFalse(waited)
        self.assertEqual(calls[0], ('SidecarRelay', False))

    def test_attach_waits_when_none_running(self):
        waited_proc = NS(IsValid=lambda: True)
        seen = []
        def attach(listener, name, wait_for, error):
            seen.append((name, wait_for))
            if wait_for:
                return waited_proc
            return NS(IsValid=lambda: False)  # nothing running
        # attach() calls SBError() once for the running loop, once for wait_for.
        errors = iter([NS(Fail=lambda: True), NS(Fail=lambda: False)])
        target = NS(AttachToProcessWithName=attach)
        with patch.object(self.m, 'lldb', NS(SBError=lambda: next(errors))), \
             patch.object(self.m, 'emit') as emit:
            process, name, waited = self.m.attach(target, object())
        self.assertIs(process, waited_proc)
        self.assertTrue(waited)
        self.assertIn(('SidecarRelay', True), seen)
        emit.assert_called()  # relay_wait_for_process announced

    def observe_fixture(self, sites=None):
        states = dict(eStateStopped=1, eStateRunning=2, eStateStepping=3,
                      eStateExited=4, eStateDetached=5, eStateInvalid=6)
        state = {'value': states['eStateStopped']}
        operations, points = [], []
        okay = NS(Fail=lambda: False, Success=lambda: True)

        def transition(label, value):
            operations.append(label); state['value'] = value; return okay
        process = NS(IsValid=lambda: True, GetState=lambda: state['value'],
                     GetSelectedThread=lambda: NS(GetSelectedFrame=lambda: object()),
                     Continue=lambda: transition('continue', states['eStateRunning']),
                     Stop=lambda: transition('stop', states['eStateStopped']),
                     Detach=lambda: transition('detach', states['eStateDetached']))

        def breakpoint(address):
            point = NS(GetNumLocations=lambda: 1, GetID=lambda: address,
                       SetEnabled=lambda enabled: operations.append(('enabled', address, enabled)),
                       SetScriptCallbackFunction=lambda name: None)
            points.append(point); return point
        target = NS(GetTriple=lambda: 'x86_64-apple-macosx',
                    BreakpointCreateByAddress=breakpoint,
                    BreakpointDelete=lambda address: operations.append(('delete', address)))
        debugger = NS(GetNumTargets=lambda: 0, CreateTarget=lambda _: target,
                      SetAsync=lambda value: None, GetListener=lambda: object())
        fake_lldb = NS(SBError=lambda: okay, **states)
        output = io.StringIO()
        with patch.object(self.m, 'lldb', fake_lldb), \
             patch.object(self.m, 'attach', return_value=(process, 'SidecarRelay', False)), \
             patch.object(self.m, 'prepare_foundation', return_value=(True, {'foundation_types_verified': True})), \
             patch.object(self.m, 'entry_sites', return_value=(sites if sites is not None else {100: {'kind': 'request', 'channel': 'rdlink'}, 200: {'kind': 'event', 'channel': 'companion'}}, {})), \
             patch.object(self.m.time, 'monotonic', side_effect=[0, 0, 1000000]), \
             patch('sys.stdout', output):
            self.m.observe(debugger)
        self.assertNotIn('PRIVATE', output.getvalue())
        rows = [json.loads(line[len(self.m.PREFIX):]) for line in output.getvalue().splitlines()]
        return rows, operations

    def test_observe_arms_and_detaches(self):
        rows, operations = self.observe_fixture()
        events = [row['event'] for row in rows]
        self.assertEqual(events, ['relay_symbol_coverage', 'relay_capture_ready', 'relay_capture_complete'])
        self.assertEqual(rows[0]['request_sites'], 1)
        self.assertEqual(rows[0]['event_sites'], 1)
        self.assertTrue(rows[-1]['detached'])
        self.assertEqual(operations[-1], 'detach')

    def test_observe_without_sites_does_not_arm(self):
        rows, operations = self.observe_fixture(sites={})
        events = [row['event'] for row in rows]
        self.assertNotIn('relay_capture_ready', events)
        self.assertEqual(rows[-2]['reason'], 'no_send_sites')
        self.assertEqual(operations, ['detach'])


if __name__ == '__main__':
    unittest.main()
