import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

import usbmux_probe


class AppleSummaryTests(unittest.TestCase):
    def invoke(self, devices, reply=None):
        output = io.StringIO()
        with patch('sys.argv', ['probe', '--summary']), \
                patch.object(usbmux_probe.socket, 'create_connection', return_value=MagicMock()), \
                patch.object(usbmux_probe, 'mux_request', return_value={'DeviceList': devices}), \
                patch.object(usbmux_probe, 'lockdown_query_type', return_value=reply) as query, redirect_stdout(output):
            code = usbmux_probe.main()
        return code, json.loads(output.getvalue()), query

    def test_summary_has_fixed_redacted_fields_and_no_pairing_claim(self):
        devices = [{'DeviceID': 1, 'Properties': {'ConnectionType': 'USB', 'ProductID': 0x12ab,
                   'SerialNumber': 'private-serial', 'UnexpectedPrivateField': 'private-value'}}]
        code, result, query = self.invoke(devices, {'Request': 'QueryType', 'Type': 'com.apple.mobile.lockdown'})
        self.assertEqual(code, 0)
        query.assert_called_once_with(1)
        self.assertEqual(set(result), {'apple_service_available', 'measured_usb_count',
                                      'lockdown_type_verified', 'native_session_verified'})
        self.assertTrue(result['lockdown_type_verified'])
        self.assertFalse(result['native_session_verified'])
        self.assertNotIn('private', json.dumps(result))

    def diagnose(self, devices, reply=None, query_error=None):
        output = io.StringIO()
        with patch('sys.argv', ['probe', '--diagnose-summary']), \
                patch.object(usbmux_probe.socket, 'create_connection', return_value=MagicMock()), \
                patch.object(usbmux_probe, 'mux_request', return_value={'DeviceList': devices}), \
                patch.object(usbmux_probe, 'lockdown_query_type',
                             side_effect=query_error if query_error else None,
                             return_value=reply) as query, redirect_stdout(output):
            code = usbmux_probe.main()
        return code, json.loads(output.getvalue()), query

    def test_diagnostic_explains_empty_or_filtered_list_without_private_properties(self):
        for devices, counts in (
            ([], (0, 0, 0, 0)),
            ([{'DeviceID': 7, 'Properties': {'ConnectionType': 'Network',
              'ProductID': 0x12ab, 'SerialNumber': 'private-serial'}}], (1, 0, 0, 1)),
            ([{'DeviceID': 8, 'Properties': {'ConnectionType': 'USB',
              'ProductID': 0xbeef, 'VendorID': 0x05ac}}], (1, 1, 1, 0)),
        ):
            code, result, query = self.diagnose(devices)
            self.assertEqual(code, 1)
            self.assertEqual((result['device_list_count'], result['usb_connection_count'],
                              result['apple_vendor_count'], result['target_product_count']), counts)
            self.assertEqual(result['lockdown_result'], 'no_unique_target_usb_device')
            query.assert_not_called()
            self.assertNotIn('private-serial', json.dumps(result))

    def test_diagnostic_reports_lockdown_result_without_device_identity(self):
        devices = [{'DeviceID': 9, 'Properties': {'ConnectionType': 'USB',
                   'ProductID': 0x12ab, 'VendorID': 0x05ac, 'UDID': 'private-udid'}}]
        code, result, query = self.diagnose(devices,
            {'Request': 'QueryType', 'Type': 'com.apple.mobile.lockdown'})
        self.assertEqual(code, 0)
        self.assertTrue(result['lockdown_attempted'])
        self.assertEqual(result['lockdown_result'], 'query_type_verified')
        query.assert_called_once_with(9)
        self.assertNotIn('private-udid', json.dumps(result))
        code, result, _ = self.diagnose(devices, query_error=OSError('private detail'))
        self.assertEqual(code, 1)
        self.assertEqual(result['lockdown_result'], 'query_error_OSError')
        self.assertNotIn('private detail', json.dumps(result))

    def test_diagnostic_distinguishes_empty_list_from_malformed_replies(self):
        for reply, expected in (
                ({}, 'invalid_device_list'),
                ({'DeviceList': None, 'private': 'must-not-appear'}, 'invalid_device_list'),
                ({'DeviceList': 'private-malformed-value'}, 'invalid_device_list'),
                ({'DeviceList': [{}] * 65}, 'invalid_device_list')):
            output = io.StringIO()
            with patch('sys.argv', ['probe', '--diagnose-summary']), \
                    patch.object(usbmux_probe.socket, 'create_connection', return_value=MagicMock()), \
                    patch.object(usbmux_probe, 'mux_request', return_value=reply), \
                    redirect_stdout(output):
                self.assertEqual(usbmux_probe.main(), 1)
            result = json.loads(output.getvalue())
            self.assertTrue(result['apple_service_available'])
            self.assertEqual(result['lockdown_result'], expected)
            self.assertNotIn('private', json.dumps(result))

        # A syntactically valid empty publication remains distinct from an
        # absent/malformed DeviceList field.
        code, result, query = self.diagnose([])
        self.assertEqual(code, 1)
        self.assertEqual(result['device_list_count'], 0)
        self.assertEqual(result['lockdown_result'], 'no_unique_target_usb_device')
        query.assert_not_called()

    def test_diagnostic_redacts_local_access_denied_detail(self):
        output = io.StringIO()
        with patch('sys.argv', ['probe', '--diagnose-summary']), \
                patch.object(usbmux_probe.socket, 'create_connection',
                             side_effect=PermissionError('private endpoint detail')), \
                redirect_stdout(output):
            self.assertEqual(usbmux_probe.main(), 1)
        result = json.loads(output.getvalue())
        self.assertFalse(result['apple_service_available'])
        self.assertEqual(result['lockdown_result'], 'list_error_PermissionError')
        self.assertNotIn('private endpoint detail', json.dumps(result))

    def test_ambiguous_or_unmatched_devices_do_not_open_stream(self):
        item = {'DeviceID': 1, 'Properties': {'ConnectionType': 'USB', 'ProductID': 0x12ab}}
        for devices in ([], [item, item], [{'DeviceID': 1, 'Properties': {'ConnectionType': 'Network', 'ProductID': 0x12ab}}],
                        [{'DeviceID': True, 'Properties': item['Properties']}], [item] * 65, 'invalid'):
            code, result, query = self.invoke(devices)
            self.assertEqual(code, 1)
            query.assert_not_called()
            self.assertFalse(result.get('lockdown_type_verified', False))

    def test_unexpected_query_reply_or_error_does_not_verify(self):
        devices = [{'DeviceID': 1, 'Properties': {'ConnectionType': 'USB', 'ProductID': 0x12ab}}]
        for reply in ({'Type': 'com.apple.mobile.lockdown'}, {'Request': 'QueryType', 'Type': 'wrong'},
                      {'Request': 'QueryType', 'Type': 'com.apple.mobile.lockdown', 'Error': 'private'}, None):
            code, result, _ = self.invoke(devices, reply)
            self.assertEqual(code, 1)
            self.assertFalse(result['lockdown_type_verified'])
        output = io.StringIO()
        with patch('sys.argv', ['probe', '--summary']), \
                patch.object(usbmux_probe.socket, 'create_connection', side_effect=OSError('private')), redirect_stdout(output):
            self.assertEqual(usbmux_probe.main(), 1)
        self.assertEqual(json.loads(output.getvalue()), {'apple_probe_error_type': 'OSError', 'native_session_verified': False})


if __name__ == '__main__':
    unittest.main()
