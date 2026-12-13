#!/usr/bin/env python3
"""Privacy and empty-window regression checks for the Sidecar log sanitizer."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).with_name("sanitize-sidecar-attempt.pl")
PERL = os.environ.get("PERL") or shutil.which("perl")


@unittest.skipUnless(PERL, "Perl is required to run the sanitizer")
class SanitizerSummaryTests(unittest.TestCase):
    def sanitize(self, source: str) -> str:
        result = subprocess.run(
            [PERL, str(SCRIPT), "test-window"],
            input=source,
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(result.stderr, "")
        return result.stdout

    def test_empty_input_is_distinct(self) -> None:
        output = self.sanitize("")
        self.assertIn("input_records=0", output)
        self.assertIn("valid_json_records=0", output)
        self.assertIn("event_records=0", output)
        self.assertIn("whitelisted_events=0", output)

    def test_valid_unmatched_record_is_counted_without_content(self) -> None:
        private_message = "unmatched secret-token=fixture-credential-42"
        record = {
            "timestamp": "2026-10-25 12:34:56.000Z",
            "process": "rapportd",
            "eventMessage": private_message,
        }
        output = self.sanitize(json.dumps(record) + "\n")
        self.assertIn("input_records=1", output)
        self.assertIn("valid_json_records=1", output)
        self.assertIn("object_records=1", output)
        self.assertIn("event_records=1", output)
        self.assertIn("malformed_records=0", output)
        self.assertIn("whitelisted_events=0", output)
        self.assertNotIn(private_message, output)
        self.assertNotIn("fixture-credential-42", output)

    def test_macos_process_image_path_is_used_without_emitting_path(self) -> None:
        record = {
            "timestamp": "2026-10-25 12:34:56.000Z",
            "processImagePath": "/System/Library/PrivateFrameworks/Sidecar.framework/SidecarDisplayAgent",
            "eventMessage": "AVCVideoStream didStart",
        }
        output = self.sanitize(json.dumps(record) + "\n")
        self.assertIn("event_records=1", output)
        self.assertIn("[SidecarDisplayAgent] AVC_STREAM_START", output)
        self.assertNotIn("processImagePath", output)
        self.assertNotIn("/System/Library", output)

    def test_whitelisted_record_count_is_total_events(self) -> None:
        rows = [
            {"process": "SidecarRelay", "eventMessage": "SidecarErrorDomain (-42)"},
            {"process": "SidecarRelay", "eventMessage": "SidecarErrorDomain (-42)"},
        ]
        output = self.sanitize("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("input_records=2", output)
        self.assertIn("valid_json_records=2", output)
        self.assertIn("whitelisted_events=2", output)
        self.assertIn("SIDECAR_ERROR_TEXT_MATCH", output)

    def test_malformed_record_only_increments_count(self) -> None:
        output = self.sanitize('{"eventMessage":"private-password-99"\n')
        self.assertIn("input_records=1", output)
        self.assertIn("valid_json_records=0", output)
        self.assertIn("malformed_records=1", output)
        self.assertNotIn("private-password-99", output)

    def test_identifier_and_key_are_never_emitted(self) -> None:
        private_id = "12345678-1234-5678-9abc-def012345678"
        private_key = "private-key-fixture-77"
        row = {
            "process": "rapportd",
            "eventMessage": f"NWClientID clientUDPNWPath {private_id} key={private_key}",
        }
        output = self.sanitize(json.dumps(row) + "\n")
        self.assertIn("whitelisted_events=1", output)
        self.assertIn("event_kind_counts=NWCLIENTID_EVENT:1", output)
        self.assertNotIn(private_id, output)
        self.assertNotIn(private_key, output)


if __name__ == "__main__":
    unittest.main()
