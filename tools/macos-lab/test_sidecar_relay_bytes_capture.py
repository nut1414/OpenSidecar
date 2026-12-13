"""Offline checks for the gentle bytes observer; no attach/eval on a target."""
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch


class BytesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            'bytes_observer', Path(__file__).with_name('sidecar_relay_bytes_capture.py'))
        cls.m = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {'lldb': NS(eFunctionNameTypeFull=1, LLDB_INVALID_ADDRESS=-1)}):
            spec.loader.exec_module(cls.m)

    def setUp(self):
        self.m.ROWS.clear(); self.m.SITES.clear(); self.m.CONNECTIONS.clear()
        self.m.ERRORS = 0; self.m.HITS = 0; self.m.PARTIAL = 0
        self.m.TARGETS = 0; self.m.DONE = False

    def frame(self):
        values = {'rdi': 0x1234, 'rdx': 0x2345, 'rcx': 0x3456}
        return NS(GetThread=lambda: NS(GetProcess=lambda: NS(GetTarget=lambda: object())),
                  FindRegister=lambda name: NS(IsValid=lambda: name in values,
                                              GetValueAsUnsigned=lambda: values[name]))

    def location(self):
        return NS(GetAddress=lambda: NS(GetLoadAddress=lambda target: 0x1000))

    def test_entry_sites_event_only_channel_by_class(self):
        def imp_for(e):
            base = 0x100 if 'RPRemoteDisplaySession' in e else 0x200
            if '_sendEventID' in e: return base + 3
            if 'destinationID' in e: return base + 2
            return base + 1
        def scalar(frame, e):
            if 'instancesRespondToSelector' in e: return 1
            if 'instanceMethodForSelector' in e: return imp_for(e)
            if 'objc_getClass' in e: return 1
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar):
            found, diag = self.m.entry_sites(object(), object())
        self.assertEqual(len(found), 6)
        self.assertTrue(all('channel' in v for v in found.values()))
        self.assertEqual(diag['sites_by_channel'], {'rdlink': 3, 'companion': 3})

    def test_target_event_dumps_nsdata_hex(self):
        self.m.SITES[0x1000] = {'channel': 'rdlink'}
        def scalar(frame, e, timeout_us=300000):
            if '0x2345' in e and 'isEqualToString' in e: return 1
            if '0x3456' in e and 'NSDictionary class' in e: return 1
            if '0x3456' in e and ' count]' in e: return 1
            if '0x3456' in e and 'allKeys]' in e: return 0x4000
            if '0x3456' in e and 'objectForKey:(id)0x5000' in e: return 0x6000
            if '0x4000' in e and ' count]' in e: return 1
            if '0x4000' in e and 'objectAtIndex:0' in e: return 0x5000
            if '0x5000' in e and 'NSNumber class' in e: return 1
            if '0x5000' in e and 'unsignedLongLongValue' in e: return 0
            if '0x6000' in e and 'NSData class' in e: return 1
            if '0x6000' in e and ' length]' in e: return 3
            if '0x6000' in e and 'bytes]' in e: return 0x7000
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar), \
             patch.object(self.m, 'read_bytes', side_effect=lambda frame, ptr, n: b'\x01\x02\x03' if ptr == 0x7000 else b''), \
             patch.object(self.m, 'emit'):
            self.m.capture_cb(self.frame(), self.location(), {})
        row = self.m.ROWS[0]
        self.assertEqual(row['identifier'], 'com.apple.sidecar')
        self.assertEqual(row['channel'], 'rdlink')
        self.assertEqual(row['fields'], ['#0=d3:010203'])
        self.assertEqual(self.m.TARGETS, 1)

    def test_non_target_event_skipped(self):
        self.m.SITES[0x1000] = {'channel': 'rdlink'}
        with patch.object(self.m, 'scalar', return_value=0), patch.object(self.m, 'emit') as emit:
            self.m.capture_cb(self.frame(), self.location(), {})
        emit.assert_not_called()
        self.assertEqual(self.m.ROWS, [])
        self.assertEqual(self.m.TARGETS, 0)

    def test_detaches_after_max_targets(self):
        self.m.SITES[0x1000] = {'channel': 'rdlink'}
        def scalar(frame, e, timeout_us=300000):
            if 'isEqualToString' in e: return 1       # always the target id
            if 'NSDictionary class' in e: return 0    # keep each hit cheap
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar), patch.object(self.m, 'emit'):
            for _ in range(self.m.MAX_TARGETS + 2):
                self.m.capture_cb(self.frame(), self.location(), {})
        self.assertTrue(self.m.DONE)
        self.assertEqual(self.m.TARGETS, self.m.MAX_TARGETS)   # capped; later hits no-op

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
             patch.object(self.m, 'entry_sites', return_value=(sites if sites is not None else {100: {'channel': 'rdlink'}}, {})), \
             patch.object(self.m.time, 'monotonic', side_effect=[0, 0, 1000000]), \
             patch('sys.stdout', output):
            self.m.observe(debugger)
        self.assertNotIn('PRIVATE', output.getvalue())
        rows = [json.loads(line[len(self.m.PREFIX):]) for line in output.getvalue().splitlines()]
        return rows, operations

    def test_observe_arms_and_detaches(self):
        rows, operations = self.observe_fixture()
        events = [row['event'] for row in rows]
        self.assertEqual(events, ['bytes_symbol_coverage', 'bytes_capture_ready', 'bytes_capture_complete'])
        self.assertTrue(rows[-1]['detached'])
        self.assertEqual(operations[-1], 'detach')

    def test_observe_without_sites_does_not_arm(self):
        rows, operations = self.observe_fixture(sites={})
        self.assertNotIn('bytes_capture_ready', [row['event'] for row in rows])
        self.assertEqual(rows[-2]['reason'], 'no_event_sites')


if __name__ == '__main__':
    unittest.main()
