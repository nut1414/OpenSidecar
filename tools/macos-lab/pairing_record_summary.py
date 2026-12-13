"""Portable, sanitized structural summary of a keychain record.

Mirrors the in-process summary emitted by pairing_store_reader.m so the logic is
reviewable and regression-tested off-device. Emits only field names, value
types, lengths, counts, and one-way SHA-256 fingerprints of NON-private data
fields. Private-looking fields (name contains sk/secret/seed/priv) are reported
by length only, never fingerprinted. Raw values are never returned.

Unlike the earlier field dumper, summarize_file() always reads the path it is
given and raises on a missing/invalid input, so stale output cannot masquerade
as a fresh reading.
"""
import hashlib
import plistlib

PRIVATE_NEEDLES = ("sk", "secret", "seed", "priv")


def _looks_private(name):
    lowered = name.lower()
    return any(needle in lowered for needle in PRIVATE_NEEDLES)


def _sha12(data):
    return hashlib.sha256(bytes(data)).hexdigest()[:12]


def summarize_leaf(name, value):
    entry = {"field": name, "type": type(value).__name__}
    if isinstance(value, (bytes, bytearray)):
        entry["len"] = len(value)
        if _looks_private(name):
            entry["private_omitted"] = True
        else:
            entry["sha12"] = _sha12(value)
    elif isinstance(value, str):
        entry["len"] = len(value)
    elif isinstance(value, (list, dict)):
        entry["count"] = len(value)
    return entry


def summarize_record(attributes, blob=None):
    """Summarize attribute dict and an optional record data blob (bytes)."""
    if not isinstance(attributes, dict):
        raise ValueError("attributes must be a dict")
    summary = {
        "attributes": [summarize_leaf(str(key), attributes[key])
                       for key in sorted(attributes, key=str)
                       if key not in ("v_Data", "blob", "record_data")],
    }
    if blob is not None:
        if not isinstance(blob, (bytes, bytearray)):
            raise ValueError("blob must be bytes")
        data = {"len": len(blob), "sha12": _sha12(blob)}
        try:
            parsed = plistlib.loads(bytes(blob))
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            data["blob_format"] = "plist_dict"
            data["inner_fields"] = [summarize_leaf(str(key), parsed[key])
                                    for key in sorted(parsed, key=str)]
        else:
            data["blob_format"] = "opaque_not_plist"
        summary["record_data"] = data
    return summary


def summarize_file(path):
    """Read a selected-record envelope plist at path and summarize it.

    Always reads the given path; raises FileNotFoundError/ValueError on a
    missing or malformed input rather than returning stale/placeholder output.
    """
    with open(path, "rb") as stream:
        envelope = plistlib.load(stream)
    if not isinstance(envelope, dict) or "record" not in envelope:
        raise ValueError("not a selected-record envelope")
    record = envelope["record"]
    if not isinstance(record, dict):
        raise ValueError("record is not a dict")
    blob = record.get("v_Data")
    attributes = {k: v for k, v in record.items() if k != "v_Data"}
    return summarize_record(attributes, blob if isinstance(blob, (bytes, bytearray)) else None)
