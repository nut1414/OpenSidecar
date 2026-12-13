"""Portable checks; these do not validate macOS entitlements or Keychain access."""
import os
import plistlib
import tempfile
import unittest

from build_pairing_reader import entitlements_for
from pairing_session_fields import parse_type, read_fields, validate_group
from pairing_record_summary import summarize_file, summarize_leaf, summarize_record


class PairingStoreToolsTests(unittest.TestCase):
    def test_exact_entitlement_roundtrip(self):
        data = plistlib.loads(plistlib.dumps(entitlements_for("com.apple.pairing")))
        self.assertEqual(data, {"keychain-access-groups": ["com.apple.pairing"]})

    def test_reject_wildcard_and_injection(self):
        for value in ("*", "com.apple.*", "", "a\nb", '<key>x</key>', "a b", "a" * 201):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_group(value)

    def test_type_uint32_bounds(self):
        self.assertEqual(parse_type("0x70724964"), 0x70724964)
        self.assertEqual(parse_type("4294967295"), 0xffffffff)
        for value in ("-1", "0x100000000", "guess"):
            with self.assertRaises(ValueError):
                parse_type(value)

    def test_reads_only_group_pointer_and_type(self):
        memory = {0x12f0: (8, 0x8000), 0x1300: (4, 0x70724964)}
        reads = []
        def read(address, size):
            expected_size, value = memory[address]
            self.assertEqual(size, expected_size)
            reads.append(address)
            return value
        self.assertEqual(read_fields(read, 0x1000), (0x8000, 0x70724964))
        self.assertEqual(reads, [0x12f0, 0x1300])

    def test_invalid_session_never_reads_memory(self):
        def forbidden(*args):
            self.fail("memory should not be read")
        for address in (0, -8, 0x1001):
            with self.assertRaises(ValueError):
                read_fields(forbidden, address)

    def test_nil_group_not_a_default(self):
        with self.assertRaises(ValueError):
            read_fields(lambda address, size: 0, 0x1000)


class PairingRecordSummaryTests(unittest.TestCase):
    def test_private_field_is_length_only(self):
        entry = summarize_leaf("edSKData", b"\x01" * 32)
        self.assertEqual(entry["len"], 32)
        self.assertTrue(entry["private_omitted"])
        self.assertNotIn("sha12", entry)

    def test_public_field_is_fingerprinted(self):
        entry = summarize_leaf("edPKData", b"\x02" * 32)
        self.assertEqual(entry["len"], 32)
        self.assertIn("sha12", entry)
        self.assertNotIn("private_omitted", entry)

    def test_distinct_fixtures_give_distinct_output(self):
        a = summarize_record({"acct": "A" * 36})
        b = summarize_record({"acct": "B" * 64})
        self.assertNotEqual(a, b)

    def test_blob_plist_inner_schema_sanitized(self):
        blob = plistlib.dumps({"edPKData": b"\x03" * 32, "edSKData": b"\x04" * 32})
        summary = summarize_record({"acct": "x"}, blob=blob)
        self.assertEqual(summary["record_data"]["blob_format"], "plist_dict")
        inner = {f["field"]: f for f in summary["record_data"]["inner_fields"]}
        self.assertIn("sha12", inner["edPKData"])
        self.assertTrue(inner["edSKData"].get("private_omitted"))
        self.assertNotIn("sha12", inner["edSKData"])

    def test_opaque_blob_is_flagged(self):
        summary = summarize_record({"acct": "x"}, blob=b"\x00\x01\x02 not a plist")
        self.assertEqual(summary["record_data"]["blob_format"], "opaque_not_plist")

    def test_missing_path_raises_not_stale_output(self):
        missing = os.path.join(tempfile.gettempdir(), "no_such_envelope_abc123.plist")
        with self.assertRaises(FileNotFoundError):
            summarize_file(missing)

    def test_summarize_file_reads_its_input(self):
        envelope = {"format": "opensidecar-selected-keychain-record-v1",
                    "record": {"acct": "u" * 36, "v_Data": plistlib.dumps({"pk": b"\x05" * 32})}}
        handle, path = tempfile.mkstemp(suffix=".plist")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(plistlib.dumps(envelope))
            summary = summarize_file(path)
            self.assertTrue(any(f["field"] == "acct" for f in summary["attributes"]))
            self.assertEqual(summary["record_data"]["blob_format"], "plist_dict")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
