"""Offline history redaction tests; no log access, process launch or SSH."""
import json
import unittest
from sidecar_trigger_history import summarize
from sidecar_usb_activation_capture import sanitize_trigger_event


class HistoryTests(unittest.TestCase):
    def entry(self, message, process='rapportd'):
        return {'processImagePath': '/usr/libexec/'+process, 'eventMessage': message,
                'timestamp': '2026-12-02 19:00:00.123+0100'}

    def test_field_names_are_retained_without_values(self):
        event = summarize(self.entry('Send _systemInfo {"_clSrv":"_rdlink._tcp", "_idsID":"PRIVATE-ID", "_sigRP":"PRIVATE-KEY", "name":"PRIVATE-NAME"}'),
                          lambda x: 'salted', sanitize_trigger_event)
        self.assertEqual(event['fields_visible'], ['_clSrv', '_idsID', '_sigRP', 'name'])
        self.assertEqual(event['service_literals_mentioned'], ['_rdlink._tcp'])
        for secret in ('PRIVATE-ID', 'PRIVATE-KEY', 'PRIVATE-NAME'):
            self.assertNotIn(secret, json.dumps(event))

    def test_server_activation_marker_survives_without_request_id(self):
        event = summarize(self.entry('_serverTCPEnsureStarted RDLink'), lambda x: 'salted', sanitize_trigger_event)
        self.assertEqual(event['methods_mentioned'], ['_serverTCPEnsureStarted'])
        self.assertFalse(event['wire_or_admission_proven'])

    def test_private_redaction_means_missing_fields_are_unknown(self):
        event = summarize(self.entry('Send _systemInfo <private>'), lambda x: 'salted', sanitize_trigger_event)
        self.assertTrue(event['private_redaction_present'])
        self.assertEqual(event['fields_visible'], [])

    def test_unrelated_or_malformed_event_is_not_forwarded(self):
        for entry in (None, {}, self.entry('unrelated'), self.entry('RDLink PRIVATE', 'unrelated')):
            self.assertIsNone(summarize(entry, lambda x: 'salted', sanitize_trigger_event))

    def test_system_process_context_is_sanitized(self):
        event = summarize(self.entry('USB lockdown PRIVATE-DEVICE', 'usbmuxd'), lambda x: 'salted', sanitize_trigger_event)
        self.assertEqual(event['context_hints'], ['USB', 'lockdown'])
        self.assertNotIn('PRIVATE-DEVICE', json.dumps(event))


if __name__ == '__main__':
    unittest.main()
