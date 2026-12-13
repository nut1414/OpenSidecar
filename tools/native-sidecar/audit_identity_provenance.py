"""Audit the field-level provenance of an operator_import clone credential.

Joins the operator_import record back to the authorized Mac keychain capture and
the SidecarDisplayManager.connectedDevices selection bundle, and checks the
internal invariants that the Rapport trust model implies for a same-account
clone (see research/mac-identity-handoff-20261117.md and
research/windows-pairsetup-to-ipad-bonjour-identity-join-20261030.md).

It proves capture-provenance and internal consistency only. Pair-Verify TLV
identifiers, pairingInfo _pubID and RPOptionSenderID are separate namespaces;
no equality among them is inferred. The historical unproven-output marker is
retained for compatibility, not as a complete list of unresolved joins.

Output is strictly sanitized: booleans, counts and field-name tags only. No
identifier, key, signature, account or model value is ever printed.
"""
import argparse
import base64
import hashlib
import json
import re
from pathlib import Path

from opack_inspect import decode as opack_decode
from package_cloned_identity import dpapi_unprotect
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SELF_SERVICE = "RPIdentity-Self"
PEER_SERVICE = "RPIdentity-SameAccountDevice"


def audit_live_identifiers(capture_records, imported, wire_hash, host_hash):
    """Compare probe SHA-256/12-byte digests without returning values or hashes.

    M2's pairing identifier is distinct from an application-level sender ID.
    Case conversions are diagnostic candidates only; never rewrite credentials.
    Only allowlisted identifier fields are examined, never account/key material.
    """
    for value in (wire_hash, host_hash):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{24}", value):
            raise ValueError("Expected a twelve-byte SHA-256 hex prefix")
    expected = {"wire": wire_hash.lower(), "host": host_hash.lower()}
    matches = {"wire": [], "host": []}
    candidates = 0

    def compare(value, source, scope):
        nonlocal candidates
        if not isinstance(value, str) or not value:
            return
        candidates += 1
        variants = dict.fromkeys((value, value.upper(), value.lower()))
        for candidate in variants:
            transform = ("exact" if candidate == value else
                         "upper" if candidate == value.upper() else "lower")
            digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:24]
            for role, wanted in expected.items():
                if digest == wanted:
                    matches[role].append({"source": source, "scope": scope,
                                          "transform": transform})

    for record in capture_records:
        if not isinstance(record, dict):
            continue
        service = record.get("svce")
        if service not in (SELF_SERVICE, PEER_SERVICE):
            continue
        data = _opack(record.get("v_Data"))
        data = data if isinstance(data, dict) else {}
        if service == SELF_SERVICE:
            scope = "self"
        elif (record.get("acct") == imported.get("peer_identifier") and
              data.get("edPK") == _b64(imported["peer_public_key"])):
            scope = "selected_peer"
        else:
            scope = "other_peer"
        compare(record.get("acct"), "acct", scope)
        for attribute in ("gena", "v_Data"):
            fields = _opack(record.get(attribute))
            if not isinstance(fields, dict):
                continue
            for field in ("identifier", "idsDeviceID", "mediaRouteID", "mediaRemoteID"):
                compare(fields.get(field), attribute + "." + field, scope)

    def exact(value, digest):
        return isinstance(value, str) and hashlib.sha256(
            value.encode("utf-8")).hexdigest()[:24] == digest

    return {
        "candidate_field_count": candidates,
        "wire_matches": matches["wire"],
        "host_matches": matches["host"],
        "host_hash_matches_imported_identifier": exact(
            imported.get("host_identifier"), expected["host"]),
        "wire_hash_matches_imported_peer_identifier": exact(
            imported.get("peer_identifier"), expected["wire"]),
        "wire_identifier_observed_in_capture_candidates": bool(matches["wire"]),
        "mutual_authentication_proven": False,
        "sidecar_admitted": False,
    }


def _b64(value):
    return base64.b64decode(value, validate=True)


def _derive_public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _opack(value):
    return opack_decode(value) if isinstance(value, (bytes, bytearray)) else None


def audit(capture_records, selected, imported):
    """Pure provenance audit over already-decrypted structures.

    capture_records: list of keychain record dicts (plist form).
    selected: dict of the selected_mac_identity bundle.
    imported: dict of the operator_import record.
    Returns a sanitized report dict of booleans/counts/tags.
    """
    report = {"checks": {}, "tags": {}}
    checks = report["checks"]

    # --- Locate the Self record and read its identity + metadata. ---
    self_records = [r for r in capture_records
                    if isinstance(r, dict) and r.get("svce") == SELF_SERVICE]
    peer_records = [r for r in capture_records
                    if isinstance(r, dict) and r.get("svce") == PEER_SERVICE]
    report["self_record_count"] = len(self_records)
    report["peer_record_count"] = len(peer_records)
    checks["exactly_one_self_record"] = len(self_records) == 1
    checks["peer_records_present"] = len(peer_records) > 0
    if len(self_records) != 1:
        report["verdict"] = "capture_missing_self_record"
        return report

    self_data = _opack(self_records[0].get("v_Data"))
    self_meta = _opack(self_records[0].get("gena"))
    self_data = self_data if isinstance(self_data, dict) else {}
    self_meta = self_meta if isinstance(self_meta, dict) else {}

    self_seed = self_data.get("edSK")
    self_public = self_data.get("edPK")
    self_ids = self_meta.get("idsDeviceID")
    self_account = self_meta.get("accountID")
    self_alt_dsid = self_meta.get("accountAltDSID")

    # Which Self field supplied the host identifier (provenance tag, not value).
    report["tags"]["host_identifier_source"] = (
        "self.gena.idsDeviceID"
        if isinstance(self_ids, str) and self_ids == imported.get("host_identifier")
        else "unmatched")

    # C1: host key pair is internally consistent (seed derives public key).
    checks["host_keypair_self_consistent"] = (
        isinstance(self_seed, bytes) and len(self_seed) == 32 and
        isinstance(self_public, bytes) and len(self_public) == 32 and
        _derive_public(self_seed) == self_public)

    # C2: host identifier in the import is exactly the Self record idsDeviceID.
    checks["host_identifier_is_self_ids_device_id"] = (
        isinstance(self_ids, str) and self_ids == imported.get("host_identifier"))

    # C3: imported host keys are byte-identical to the captured Self key pair.
    try:
        checks["host_private_key_matches_capture"] = (
            _b64(imported["host_private_key"]) == self_seed)
        checks["host_public_key_matches_capture"] = (
            _b64(imported["host_public_key"]) == self_public)
    except Exception:
        checks["host_private_key_matches_capture"] = False
        checks["host_public_key_matches_capture"] = False

    # --- Join the imported peer back to a SameAccountDevice record by acct. ---
    peer_id = imported.get("peer_identifier")
    try:
        peer_pub = _b64(imported["peer_public_key"])
    except Exception:
        peer_pub = None

    acct_matches = [r for r in peer_records if r.get("acct") == peer_id]
    report["peer_acct_match_count"] = len(acct_matches)
    checks["peer_identifier_matches_exactly_one_record"] = len(acct_matches) == 1

    peer_is_ipad = False
    peer_same_account = False
    peer_key_matches = False
    if len(acct_matches) == 1:
        peer_data = _opack(acct_matches[0].get("v_Data"))
        peer_meta = _opack(acct_matches[0].get("gena"))
        peer_data = peer_data if isinstance(peer_data, dict) else {}
        peer_meta = peer_meta if isinstance(peer_meta, dict) else {}
        # C4: the imported peer public key equals the captured trusted key.
        peer_key_matches = (isinstance(peer_data.get("edPK"), bytes) and
                            peer_pub is not None and peer_data.get("edPK") == peer_pub)
        # C5: the matched record is an iPad (model metadata).
        model = peer_meta.get("model")
        peer_is_ipad = isinstance(model, str) and model.lower().startswith("ipad")
        report["tags"]["peer_model_present"] = isinstance(model, str)
        # C6: host and peer belong to the same Apple account (SameAccountDevice basis).
        peer_same_account = (
            isinstance(self_account, str) and self_account == peer_meta.get("accountID") and
            isinstance(self_alt_dsid, str) and self_alt_dsid == peer_meta.get("accountAltDSID"))
    checks["peer_public_key_matches_capture"] = peer_key_matches
    checks["peer_record_is_ipad_model"] = peer_is_ipad
    checks["host_and_peer_same_apple_account"] = peer_same_account

    # --- The import must faithfully reflect the connected-device selection. ---
    sel_ok = (isinstance(selected, dict) and
              selected.get("selection_source") == "SidecarDisplayManager.connectedDevices")
    checks["selection_source_is_connected_devices"] = sel_ok
    import_reflects_selection = sel_ok and all(
        selected.get(field) == imported.get(field)
        for field in ("host_identifier", "peer_identifier",
                      "host_public_key", "peer_public_key")) and \
        selected.get("host_private_seed") == imported.get("host_private_key")
    checks["import_reflects_selection_bundle"] = import_reflects_selection

    # --- Verdict ---
    provenance_checks = [
        "host_keypair_self_consistent", "host_identifier_is_self_ids_device_id",
        "host_private_key_matches_capture", "host_public_key_matches_capture",
        "peer_identifier_matches_exactly_one_record", "peer_public_key_matches_capture",
        "peer_record_is_ipad_model", "host_and_peer_same_apple_account",
        "selection_source_is_connected_devices", "import_reflects_selection_bundle",
    ]
    report["all_capture_provenance_checks_pass"] = all(checks[name] for name in provenance_checks)
    report["unproven_without_live_transcript"] = (
        "sidecarcore_device_identifier_equals_rapport_wire_sender_id")
    report["verdict"] = ("capture_provenance_verified"
                         if report["all_capture_provenance_checks_pass"]
                         else "capture_provenance_incomplete")
    return report


def _load_protected(path, fmt):
    raw = dpapi_unprotect(Path(path).read_bytes())
    if fmt == "plist":
        import plistlib
        return plistlib.loads(raw)
    return json.loads(raw.decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", required=True, type=Path,
                        help="DPAPI login-user keychain capture (plist array)")
    parser.add_argument("--selected", required=True, type=Path,
                        help="DPAPI selected_mac_identity bundle (json)")
    parser.add_argument("--import-record", required=True, type=Path, dest="import_record",
                        help="DPAPI operator_import credential (json)")
    parser.add_argument("--wire-peer-id-sha256-12",
                        help="Optional probe M2 identifier digest (24 hex characters)")
    parser.add_argument("--host-id-sha256-12",
                        help="Optional probe host identifier digest (24 hex characters)")
    args = parser.parse_args()
    if bool(args.wire_peer_id_sha256_12) != bool(args.host_id_sha256_12):
        parser.error("Both live identifier digests are required together")
    try:
        capture = _load_protected(args.capture, "plist")
        selected = _load_protected(args.selected, "json")
        imported = _load_protected(args.import_record, "json")
        if not isinstance(capture, list):
            raise ValueError("capture is not a record array")
        report = audit(capture, selected, imported)
        if args.wire_peer_id_sha256_12:
            report["live_identifier_comparison"] = audit_live_identifiers(
                capture, imported, args.wire_peer_id_sha256_12, args.host_id_sha256_12)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report.get("all_capture_provenance_checks_pass") else 2
    except Exception:
        # Never emit exception text that could contain captured values.
        print(json.dumps({"verdict": "audit_failed"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
