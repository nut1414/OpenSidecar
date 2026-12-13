"""Offline safety/ABI checks; does not attach or evaluate target expressions."""
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import mock_open, patch


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('route_observer', Path(__file__).with_name('sidecar_trigger_route_capture.py'))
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

    def test_non_token_identifier_is_omitted_not_read(self):
        self.m.SITES[0x1000] = {'kind': 'request', 'channel': 'rdlink'}
        # ident_ok=0, is-string check=1, valid dict, count, known mask, service
        with patch.object(self.m, 'scalar', side_effect=[0, 1, 1, 1, 0, 0]), \
             patch.object(self.m, 'read_cstring') as read, patch.object(self.m, 'emit') as emit:
            self.m.capture_cb(self.frame(), self.location(), {})
        read.assert_not_called()           # the raw identifier is never read
        row = self.m.ROWS[0]
        self.assertEqual(row['identifier'], 'omitted')
        self.assertTrue(row['identifier_is_string'])
        self.assertEqual(row['channel'], 'rdlink')
        self.assertEqual(self.m.HITS, 1)
        emit.assert_called_once()

    def test_request_exports_presence_and_ordinals_only(self):
        self.m.SITES[0x1000] = {'kind': 'request', 'channel': 'rdlink'}
        # ident_ok, ident ptr, valid dict, count, known key mask, service enum
        with patch.object(self.m, 'scalar', side_effect=[1, 0x9999, 1, 2, 3, 1]), \
             patch.object(self.m, 'read_cstring', return_value='_systemInfo'), \
             patch.object(self.m, 'emit'):
            self.m.capture_cb(self.frame(), self.location(), {})
        row = self.m.ROWS[0]
        self.assertEqual(row['connection'], 1)
        self.assertEqual(row['channel'], 'rdlink')
        self.assertEqual(row['identifier'], '_systemInfo')
        self.assertEqual(row['known_keys_present'], ['name', '_clSrv'])
        self.assertEqual(row['service'], 'rdlink')
        self.assertNotIn('4660', str(row))   # 0x1234 (self) never reported
        self.assertNotIn('39321', str(row))  # 0x9999 (id ptr) never reported

    def test_event_exports_lengths_without_packet_bytes(self):
        self.m.SITES[0x1000] = {'kind': 'event', 'channel': 'companion'}
        with patch.object(self.m, 'scalar', side_effect=[1, 0x9999, 1, 2, 31, 120]), \
             patch.object(self.m, 'read_cstring', return_value='com.apple.sidecar'), \
             patch.object(self.m, 'emit'):
            self.m.capture_cb(self.frame(), self.location(), {})
        row = self.m.ROWS[0]
        self.assertEqual(row['channel'], 'companion')
        self.assertEqual(row['identifier'], 'com.apple.sidecar')
        self.assertEqual(row['data_0_length'], 31)
        self.assertEqual(row['data_1_length'], 120)
        self.assertNotIn('known_keys_present', row)

    def test_field_failures_are_soft_and_never_export_error_text(self):
        # Every introspection raises (e.g. a non-object register). The row is
        # still produced with defaults; no fatal error, no error text leaks.
        self.m.SITES[0x1000] = {'kind': 'event', 'channel': 'companion'}
        with patch.object(self.m, 'scalar', side_effect=ValueError('PRIVATE')), patch.object(self.m, 'emit') as emit:
            self.assertFalse(self.m.capture_cb(self.frame(), self.location(), {}))
        emit.assert_called_once()
        row = self.m.ROWS[0]
        self.assertEqual(row['channel'], 'companion')
        self.assertEqual(row['identifier'], 'uninspectable')
        self.assertFalse(row['dictionary_valid'])
        self.assertEqual(self.m.ERRORS, 0)       # no fatal error
        self.assertGreater(self.m.PARTIAL, 0)    # soft misses counted
        self.assertNotIn('PRIVATE', str(row))

    def test_capture_is_bounded(self):
        self.m.ROWS.extend([{}] * self.m.LIMIT)
        with patch.object(self.m, 'scalar') as scalar:
            self.assertFalse(self.m.capture_cb(None, None, {}))
        scalar.assert_not_called()

    def test_entry_sites_attributes_channel_by_class(self):
        # Symbols are stripped; both API classes are present and implement the
        # plain send selectors. Each site carries its channel.
        target = object()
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
                return 1  # class present
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar):
            found, diag = self.m.entry_sites(target, object())
        # RPConnection is present but its encrypted selectors do not match this
        # fake, so only the API classes contribute (fixed channels).
        self.assertEqual(found, {
            0xA0: {'kind': 'request', 'channel': 'rdlink'},
            0xB0: {'kind': 'event', 'channel': 'rdlink'},
            0xC0: {'kind': 'request', 'channel': 'companion'},
            0xD0: {'kind': 'event', 'channel': 'companion'}})
        self.assertEqual(diag['classes_present'],
                         ['RPConnection', 'RPRemoteDisplaySession', 'RPCompanionLinkClient'])
        self.assertEqual(diag['sites_by_channel'], {'rdlink': 2, 'companion': 2})
        self.assertEqual(len(diag['selectors_responded']), 4)

    def test_connection_site_channel_from_label(self):
        # A None-channel (RPConnection) site derives its channel from the live
        # label mask (1 => RDLink) rather than a fixed value.
        self.m.SITES[0x1000] = {'kind': 'request', 'channel': None}
        # label mask=1 (rdlink), ident_ok, ident ptr, valid dict, count, known, service
        with patch.object(self.m, 'scalar', side_effect=[1, 1, 0x9999, 1, 1, 0, 0]), \
             patch.object(self.m, 'read_cstring', return_value='_systemInfo'), \
             patch.object(self.m, 'emit'):
            self.m.capture_cb(self.frame(), self.location(), {})
        self.assertEqual(self.m.ROWS[0]['channel'], 'rdlink')
        self.assertEqual(self.m.ROWS[0]['identifier'], '_systemInfo')

    def prepare_foundation(self, command_ok=True, error_text='', size=16, probe_fails=False):
        result = NS(Succeeded=lambda: command_ok, GetError=lambda: error_text)
        error = NS(Fail=lambda: probe_fails, GetCString=lambda: 'PRIVATE probe error')
        probe = NS(GetError=lambda: error, GetValueAsUnsigned=lambda: size)
        frame = NS(EvaluateExpression=lambda expression, options: probe)
        interpreter = NS(HandleCommand=lambda command, returned: self.assertEqual(returned, result))
        debugger = NS(GetCommandInterpreter=lambda: interpreter)
        fake_lldb = NS(SBCommandReturnObject=lambda: result,
                       SBExpressionOptions=lambda: NS(SetLanguage=lambda _: None,
                           SetTimeoutInMicroSeconds=lambda _: None, SetUnwindOnError=lambda _: None),
                       eLanguageTypeObjC_plus_plus=1)
        with patch.object(self.m, 'lldb', fake_lldb):
            return self.m.prepare_foundation(debugger, frame)

    def test_import_command_needs_no_return_value(self):
        # A command can succeed with no SBValue; only the separate scalar is
        # examined. The result mock intentionally has no GetValue/GetOutput.
        ok, diagnostics = self.prepare_foundation()
        self.assertTrue(ok)
        self.assertTrue(diagnostics['foundation_types_verified'])

    def test_existing_foundation_types_survive_no_value_diagnostic(self):
        ok, diagnostics = self.prepare_foundation(command_ok=False, error_text='no value PRIVATE')
        self.assertTrue(ok)
        self.assertFalse(diagnostics['import_command_succeeded'])
        self.assertNotIn('PRIVATE', str(diagnostics))

    def test_module_failure_is_not_ignored(self):
        ok, diagnostics = self.prepare_foundation(command_ok=False,
            error_text="module 'Foundation' not found PRIVATE", probe_fails=True)
        self.assertFalse(ok)
        self.assertEqual(diagnostics['diagnostic_category'], 'module_unavailable')
        self.assertNotIn('PRIVATE', str(diagnostics))

    def test_successful_command_still_requires_scalar_proof(self):
        for size, failed in ((0, False), (16, True)):
            ok, _ = self.prepare_foundation(size=size, probe_fails=failed)
            self.assertFalse(ok)

    def test_import_diagnostics_are_allowlisted_categories(self):
        for text, expected in (
            ('PRIVATE SDK unavailable', 'sdk_unavailable'),
            ('PRIVATE expression timed out', 'timeout'),
            ('PRIVATE invalid frame', 'expression_context'),
            ('PRIVATE arbitrary failure', 'other')):
            self.assertEqual(self.m.import_error_category(text), expected)

    def observe_fixture(self, sites=None, fail_stage=None):
        states = dict(eStateStopped=1, eStateRunning=2, eStateStepping=3,
                      eStateExited=4, eStateDetached=5, eStateInvalid=6)
        state = {'value': states['eStateStopped']}
        operations, points = [], []
        okay = NS(Fail=lambda: False, Success=lambda: True)
        def transition(label, value):
            operations.append(label)
            state['value'] = value
            return okay
        def continue_process():
            if fail_stage == 'continue': raise RuntimeError('PRIVATE context')
            return transition('continue', states['eStateRunning'])
        process = NS(IsValid=lambda: True, GetState=lambda: state['value'],
                     GetSelectedThread=lambda: NS(GetSelectedFrame=lambda: object()),
                     Continue=continue_process,
                     Stop=lambda: transition('stop', states['eStateStopped']),
                     Detach=lambda: transition('detach', states['eStateDetached']))
        def breakpoint(address):
            point = NS(GetNumLocations=lambda: 1, GetID=lambda: address,
                       SetEnabled=lambda enabled: operations.append(('enabled', address, enabled)),
                       SetScriptCallbackFunction=lambda name: None)
            points.append(point)
            return point
        target = NS(AttachToProcessWithName=lambda *args: process,
                    GetTriple=lambda: 'x86_64-apple-macosx',
                    BreakpointCreateByAddress=breakpoint,
                    BreakpointDelete=lambda address: operations.append(('delete', address)))
        debugger = NS(GetNumTargets=lambda: 0, CreateTarget=lambda _: target,
                      SetAsync=lambda value: None, GetListener=lambda: object())
        lookup = (lambda target, frame: (_ for _ in ()).throw(AttributeError('PRIVATE API'))) \
            if fail_stage == 'symbols' else (lambda target, frame: (sites if sites is not None else {100: {'kind': 'request', 'channel': 'rdlink'}, 200: {'kind': 'event', 'channel': 'companion'}}, {}))
        fake_lldb = NS(SBError=lambda: okay, **states)
        output = io.StringIO()
        # Keep the actual emit function: replacing it with a Mock previously
        # concealed keyword collisions in the serialized coverage record.
        with patch.object(self.m, 'lldb', fake_lldb), \
             patch.object(self.m, 'prepare_foundation', return_value=(True, {'foundation_types_verified': True})), \
             patch.object(self.m, 'entry_sites', side_effect=lookup), \
             patch.object(self.m, 'discover_selectors', return_value={}), \
             patch.object(self.m, 'discover_connection_getters', return_value=[]), \
             patch.object(self.m.time, 'monotonic', side_effect=[0, 0, 1000000]), \
             patch('sys.stdout', output):
            self.m.observe(debugger)
        self.assertNotIn('PRIVATE', output.getvalue())
        rows = [json.loads(line[len(self.m.PREFIX):]) for line in output.getvalue().splitlines()]
        return rows, operations

    def test_complete_observer_reaches_ready_and_detaches(self):
        rows, operations = self.observe_fixture()
        events = [row['event'] for row in rows]
        self.assertEqual(events, ['route_symbol_coverage', 'route_connection_properties',
                                  'route_capture_ready', 'route_capture_complete'])
        self.assertEqual(rows[0]['request_sites'], 1)
        self.assertEqual(rows[0]['event_sites'], 1)
        self.assertTrue(rows[-1]['detached'])
        self.assertIn('stop', operations)
        for address in (100, 200):
            self.assertIn(('enabled', address, False), operations)
            self.assertIn(('delete', address), operations)
        self.assertEqual(operations[-1], 'detach')

    def test_missing_event_coverage_does_not_arm(self):
        rows, operations = self.observe_fixture(sites={100: {'kind': 'request', 'channel': 'rdlink'}})
        events = [row['event'] for row in rows]
        self.assertNotIn('route_capture_ready', events)
        self.assertIn('route_selector_discovery', events)
        self.assertEqual(rows[-2]['reason'], 'method_coverage_incomplete')
        self.assertEqual(operations, ['detach'])

    def test_discover_selectors_reports_allowlisted_names_per_present_class(self):
        def scalar(frame, expression, timeout_us=300000):
            if 'class_copyMethodList' in expression:
                return 0x7001 if 'RPConnection' in expression else 0
            if 'objc_getClass' in expression:
                return 1 if ('RPConnection' in expression or 'RPCompanionLinkClient' in expression) else 0
            return 0
        strings = {0x7001: 'sendRequestWithID:toTarget:\nsendMessage:\n'}
        with patch.object(self.m, 'scalar', side_effect=scalar), \
             patch.object(self.m, 'read_cstring', side_effect=lambda frame, pointer, limit=1024: strings.get(pointer, '')):
            result = self.m.discover_selectors(object())
        # Only the present class with a non-empty enumeration appears; names sorted.
        self.assertEqual(result, {'RPConnection': ['sendMessage:', 'sendRequestWithID:toTarget:']})

    def test_discover_connection_getters_lists_channel_like_selectors(self):
        def scalar(frame, expression, timeout_us=300000):
            if 'class_copyMethodList' in expression:
                return 0x7700
            if 'objc_getClass' in expression:
                return 1
            return 0
        with patch.object(self.m, 'scalar', side_effect=scalar), \
             patch.object(self.m, 'read_cstring', return_value='label\nserviceType\nlinkType\n'):
            self.assertEqual(self.m.discover_connection_getters(object()),
                             ['label', 'linkType', 'serviceType'])

    def test_channel_from_mask_covers_display_bit(self):
        self.assertEqual(self.m.channel_from_mask(1), 'rdlink')
        self.assertEqual(self.m.channel_from_mask(4), 'rdlink')   # RemoteDisplay/Display
        self.assertEqual(self.m.channel_from_mask(2), 'companion')
        for ambiguous in (0, 3, 6):
            self.assertEqual(self.m.channel_from_mask(ambiguous), 'unknown')

    def test_observer_exception_reports_stage_and_type_without_text(self):
        rows, operations = self.observe_fixture(fail_stage='symbols')
        self.assertEqual(rows[-2]['stage'], 'symbol_lookup')
        self.assertEqual(rows[-2]['error_type'], 'AttributeError')
        self.assertTrue(rows[-1]['detached'])

    def test_continue_exception_removes_breakpoints_and_detaches(self):
        rows, operations = self.observe_fixture(fail_stage='continue')
        self.assertEqual(rows[-2]['stage'], 'continue')
        self.assertEqual(rows[-2]['error_type'], 'RuntimeError')
        self.assertNotIn('route_capture_ready', [row['event'] for row in rows])
        self.assertTrue(rows[-1]['detached'])
        self.assertIn(('delete', 100), operations)
        self.assertIn(('delete', 200), operations)
        self.assertEqual(operations[-1], 'detach')


class RouteRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = Path(__file__).resolve().parents[2] / 'scripts' / 'capture-mac-sidecar-trigger-route.ps1'
        cls.source = script.read_text(encoding='utf-8').split("$launcher = @'\n", 1)[1].split("\n'@", 1)[0]

    def run_launcher(self, entries, raw='PRIVATE stderr\n', exit_code=0):
        lines = raw + ''.join('OS2_ROUTE ' + json.dumps(entry) + '\n' for entry in entries)
        process = NS(stdout=io.StringIO(lines), wait=lambda: exit_code)
        output = io.StringIO()
        with patch('tempfile.mkdtemp', return_value='/tmp/route-fixture'), \
             patch('builtins.open', mock_open()), patch('subprocess.Popen', return_value=process), \
             patch('sys.stdout', output), self.assertRaises(SystemExit) as result:
            exec(compile(self.source, '<route-launcher-test>', 'exec'), {'OBSERVER_SOURCE': '# public code'})
        self.assertNotIn('PRIVATE', output.getvalue())
        return result.exception.code, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_complete_metadata_capture(self):
        code, rows = self.run_launcher([
            {'event': 'route_capture_ready'},
            {'event': 'route_capture_complete', 'detached': True, 'evaluation_errors': 0}])
        self.assertEqual(code, 0)
        self.assertEqual(rows[-1]['ignored_output_lines'], 1)
        self.assertFalse(rows[-1]['raw_output_saved'])

    def test_attach_refused_is_failure_even_if_lldb_exits_zero(self):
        code, _ = self.run_launcher([
            {'event': 'route_capture_failed', 'reason': 'attach_failed'},
            {'event': 'route_capture_complete', 'detached': True, 'evaluation_errors': 0}])
        self.assertEqual(code, 2)

    def test_incomplete_or_failed_detach_never_passes(self):
        for entries in ([{'event': 'route_capture_ready'}],
                        [{'event': 'route_capture_ready'},
                         {'event': 'route_capture_complete', 'detached': False}]):
            code, _ = self.run_launcher(entries)
            self.assertEqual(code, 2)

    def test_expression_failure_is_not_silent_success(self):
        code, _ = self.run_launcher([
            {'event': 'route_capture_ready'},
            {'event': 'route_capture_complete', 'detached': True, 'evaluation_errors': 1}])
        self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
