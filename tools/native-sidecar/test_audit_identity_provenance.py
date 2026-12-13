"""Synthetic provenance-audit tests. No network or real identity data used."""
import base64
import copy
import hashlib
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from audit_identity_provenance import audit, audit_live_identifiers
from opack_inspect import encode


def _public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _b64(value):
    return base64.b64encode(value).decode("ascii")


HOST_SEED = b"H" * 32
HOST_PUB = _public(HOST_SEED)
PEER_SEED = b"P" * 32
PEER_PUB = _public(PEER_SEED)
HOST_IDS = "11111111-2222-3333-4444-555555555555"
PEER_ACCT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
ACCOUNT_ID = "ACCT-1234567890123"
ALT_DSID = "0000000000000000000000000000000000000000000001"


def _capture():
    self_record = {
        "svce": "RPIdentity-Self", "acct": "SelfIdentity",
        "v_Data": encode({"edPK": HOST_PUB, "dIRK": b"I" * 16, "edSK": HOST_SEED}),
        "gena": encode({"accountID": ACCOUNT_ID, "idsDeviceID": HOST_IDS,
                        "accountAltDSID": ALT_DSID}),
    }
    peer_record = {
        "svce": "RPIdentity-SameAccountDevice", "acct": PEER_ACCT,
        "v_Data": encode({"edPK": PEER_PUB, "dIRK": b"J" * 16}),
        "gena": encode({"accountAltDSID": ALT_DSID, "model": "iPad13,4",
                        "accountID": ACCOUNT_ID, "mediaRouteID": PEER_ACCT}),
    }
    # One extra unrelated same-account device to exercise uniqueness.
    other = copy.deepcopy(peer_record)
    other["acct"] = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    other["v_Data"] = encode({"edPK": b"Q" * 32, "dIRK": b"K" * 16})
    other["gena"] = encode({"accountAltDSID": ALT_DSID, "model": "iPhone15,2",
                            "accountID": ACCOUNT_ID, "mediaRouteID": "x"})
    return [self_record, peer_record, other]


def _selected():
    return {
        "version": 1, "phase": "selected_mac_identity",
        "selection_source": "SidecarDisplayManager.connectedDevices",
        "host_identifier": HOST_IDS, "peer_identifier": PEER_ACCT,
        "host_private_seed": _b64(HOST_SEED), "host_public_key": _b64(HOST_PUB),
        "peer_public_key": _b64(PEER_PUB), "host_device_irk": _b64(b"I" * 16),
    }


def _imported():
    return {
        "version": 1, "phase": "operator_import", "protocol": "companion",
        "trust_source": "operator_supplied_peer_key", "usb_binding": "0" * 64,
        "host_identifier": HOST_IDS, "peer_identifier": PEER_ACCT,
        "host_private_key": _b64(HOST_SEED), "host_public_key": _b64(HOST_PUB),
        "peer_public_key": _b64(PEER_PUB),
    }


class ProvenanceAuditTests(unittest.TestCase):
    def test_consistent_clone_passes_all_checks(self):
        report = audit(_capture(), _selected(), _imported())
        self.assertTrue(report["all_capture_provenance_checks_pass"],
                        msg=json.dumps(report["checks"]))
        self.assertEqual(report["verdict"], "capture_provenance_verified")
        self.assertEqual(report["tags"]["host_identifier_source"], "self.gena.idsDeviceID")
        self.assertEqual(report["peer_acct_match_count"], 1)

    def test_wrong_host_key_fails(self):
        imported = _imported()
        imported["host_public_key"] = _b64(b"Z" * 32)
        report = audit(_capture(), _selected(), imported)
        self.assertFalse(report["all_capture_provenance_checks_pass"])
        self.assertFalse(report["checks"]["host_public_key_matches_capture"])

    def test_peer_key_not_from_matched_record_fails(self):
        imported = _imported()
        imported["peer_public_key"] = _b64(b"Z" * 32)
        report = audit(_capture(), _selected(), imported)
        self.assertFalse(report["checks"]["peer_public_key_matches_capture"])
        self.assertFalse(report["all_capture_provenance_checks_pass"])

    def test_cross_account_peer_fails(self):
        capture = _capture()
        # Break the same-account invariant on the matched record.
        capture[1]["gena"] = encode({"accountAltDSID": "other", "model": "iPad13,4",
                                     "accountID": "ACCT-other", "mediaRouteID": PEER_ACCT})
        report = audit(capture, _selected(), _imported())
        self.assertFalse(report["checks"]["host_and_peer_same_apple_account"])

    def test_host_identifier_not_ids_device_id_fails(self):
        imported = _imported()
        imported["host_identifier"] = "99999999-9999-9999-9999-999999999999"
        selected = _selected()
        selected["host_identifier"] = imported["host_identifier"]
        report = audit(_capture(), selected, imported)
        self.assertFalse(report["checks"]["host_identifier_is_self_ids_device_id"])
        self.assertEqual(report["tags"]["host_identifier_source"], "unmatched")

    def test_import_must_reflect_selection(self):
        selected = _selected()
        selected["peer_identifier"] = "mismatched-selection-id"
        report = audit(_capture(), selected, _imported())
        self.assertFalse(report["checks"]["import_reflects_selection_bundle"])

    def test_output_contains_no_raw_values(self):
        report = audit(_capture(), _selected(), _imported())
        blob = json.dumps(report)
        for secret in (HOST_IDS, PEER_ACCT, ACCOUNT_ID, ALT_DSID,
                       _b64(HOST_SEED), _b64(PEER_PUB)):
            self.assertNotIn(secret, blob)


class LiveIdentifierAuditTests(unittest.TestCase):
    @staticmethod
    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()[:24]

    def compare(self, wire, capture=None, imported=None):
        return audit_live_identifiers(
            _capture() if capture is None else capture,
            _imported() if imported is None else imported,
            self.digest(wire), self.digest(HOST_IDS))

    def test_exact_match_does_not_claim_mutual_authentication(self):
        report = self.compare(PEER_ACCT)
        self.assertTrue(report["host_hash_matches_imported_identifier"])
        self.assertTrue(report["wire_hash_matches_imported_peer_identifier"])
        self.assertIn({"source": "acct", "scope": "selected_peer", "transform": "exact"},
                      report["wire_matches"])
        self.assertFalse(report["mutual_authentication_proven"])
        self.assertFalse(report["sidecar_admitted"])

    def test_unknown_wire_identifier_is_reported_without_guessing(self):
        report = self.compare("unknown-live-pairing-identifier")
        self.assertFalse(report["wire_identifier_observed_in_capture_candidates"])
        self.assertEqual(report["wire_matches"], [])
        self.assertTrue(report["host_hash_matches_imported_identifier"])

    def test_case_variant_is_tagged_without_rewriting_import(self):
        imported = _imported()
        before = copy.deepcopy(imported)
        report = self.compare(PEER_ACCT.upper(), imported=imported)
        self.assertFalse(report["wire_hash_matches_imported_peer_identifier"])
        self.assertIn({"source": "acct", "scope": "selected_peer", "transform": "upper"},
                      report["wire_matches"])
        self.assertEqual(imported, before)

    def test_other_peer_match_is_not_a_selected_peer_match(self):
        report = self.compare("ffffffff-ffff-ffff-ffff-ffffffffffff")
        self.assertEqual({m["scope"] for m in report["wire_matches"]}, {"other_peer"})

    def test_matching_account_with_wrong_key_is_not_selected(self):
        imported = _imported()
        imported["peer_public_key"] = _b64(b"Z" * 32)
        report = self.compare(PEER_ACCT, imported=imported)
        self.assertEqual({m["scope"] for m in report["wire_matches"]}, {"other_peer"})

    def test_account_metadata_is_never_used_as_identifier(self):
        report = self.compare(ACCOUNT_ID)
        self.assertEqual(report["wire_matches"], [])

    def test_invalid_digest_is_rejected(self):
        for invalid in ("", "ab" * 11, "ab" * 13, "z" * 24, None):
            for wire, host in ((invalid, self.digest(HOST_IDS)),
                               (self.digest(PEER_ACCT), invalid)):
                with self.subTest(invalid=invalid, wire=wire), self.assertRaises(ValueError):
                    audit_live_identifiers(_capture(), _imported(), wire, host)

    def test_report_contains_neither_values_nor_digests(self):
        report = json.dumps(self.compare(PEER_ACCT))
        for secret in (HOST_IDS, PEER_ACCT, ACCOUNT_ID, ALT_DSID,
                       self.digest(PEER_ACCT), self.digest(HOST_IDS),
                       _b64(HOST_SEED), _b64(PEER_PUB)):
            self.assertNotIn(secret, report)


if __name__ == "__main__":
    unittest.main()
