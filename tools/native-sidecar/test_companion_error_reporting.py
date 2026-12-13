"""Offline decoded-envelope tests; no native error number or acceptance claimed."""
import unittest
from unittest.mock import patch
from companion_setup_probe import setup_metadata
from companion_m1_probe import response_metadata
from companion_auth import AuthError, pairing_response

class ErrorReportingTests(unittest.TestCase):
    def report(self, module, parser, frame_type, message):
        with patch(module + '.decode', return_value=message):
            return parser(bytes([frame_type, 0, 0, 1, 0]))

    def test_signed_error_codes_are_preserved_and_never_admit(self):
        for module, parser, kind in [('companion_setup_probe', setup_metadata, 4),
                                     ('companion_m1_probe', response_metadata, 6)]:
            for code in [-2147483648, -1, 1, 2147483647]:
                with self.subTest(module=module, code=code):
                    message = {'_ec': code}
                    report = self.report(module, parser, kind, message)
                    self.assertEqual(report['envelope_error_code'], code)
                    self.assertTrue(report['envelope_error_present'])
                    self.assertFalse(report['native_session_verified'])
                    with self.assertRaises(AuthError):
                        pairing_response(message, 2)

    def test_non_integer_and_out_of_range_codes_are_not_logged(self):
        for module, parser, kind in [('companion_setup_probe', setup_metadata, 4),
                                     ('companion_m1_probe', response_metadata, 6)]:
            for code in [True, '-1', -(1 << 63)-1, 1 << 64]:
                report = self.report(module, parser, kind, {'_ec': code})
                self.assertNotIn('envelope_error_code', report)
                self.assertFalse(report['native_session_verified'])

    def test_actual_opack_extended_integer_is_preserved_without_sign_guess(self):
        # Exact encoded value, not a claim about Apple's native policy error code.
        value = (1 << 64) - 1
        body = b'\xe1\x43_ec\x33' + value.to_bytes(8, 'little')
        for parser, kind in [(setup_metadata, 4), (response_metadata, 6)]:
            frame = bytes([kind]) + len(body).to_bytes(3, 'big') + body
            report = parser(frame)
            self.assertEqual(report['envelope_error_code'], value)
            self.assertTrue(report['envelope_error_present'])
            self.assertFalse(report['native_session_verified'])
            self.assertFalse(report.get('setup_challenge_observed', False))
            self.assertFalse(report.get('m2_challenge_observed', False))

    def test_arbitrary_error_message_is_not_copied_to_report(self):
        message = {'_em': 'synthetic-private-text'}
        for module, parser, kind in [('companion_setup_probe', setup_metadata, 4),
                                     ('companion_m1_probe', response_metadata, 6)]:
            report = self.report(module, parser, kind, message)
            self.assertTrue(report['envelope_error_present'])
            self.assertNotIn('synthetic-private-text', str(report))
            self.assertFalse(report['native_session_verified'])

if __name__ == '__main__':
    unittest.main()
