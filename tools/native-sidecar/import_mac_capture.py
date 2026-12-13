"""Import a Mac identity capture into the local DPAPI credential format.

Input is the JSON written by tools/macos-lab/capture-mac-identity.sh on the
operator's own Mac. Output is four files in a fresh directory:

  identity-rapport-self-clone.dpapi  Companion/RDLink pending identity
  host-irk-clone.dpapi               optional local IRK for rpAD/rpBA
  host-profile.json                  optional Companion-link TXT profile
  target.json                        copy of the measured USB target

Nothing is sent to a device. No identifier or key value is printed.
"""
import argparse
import base64
import json
import re
import sys
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from package_cloned_identity import dpapi_protect

REQUIRED_PROFILE_KEYS = {
    "version", "rpMac", "deviceFlags", "statusFlags", "coreDeviceClass",
    "communal", "coreDeviceEnabled", "coreDevicePaired",
    "serverBonjourInfraPairing", "mediaControlEnabled", "touchEnabled",
}
OPTIONAL_PROFILE_KEYS = {
    "rpHN", "rpHA", "rpHI", "rpFl", "homeKitLongTermPublicKey",
    "bluetoothRotatingIdentifier", "homeKitHostUniqueId", "idsDeviceId",
}
HOMEKIT_KEYS = {"homeKitLongTermPublicKey", "bluetoothRotatingIdentifier", "homeKitHostUniqueId"}


def load_json(path: Path, limit: int = 1 << 20):
    raw = path.read_bytes()
    if not 0 < len(raw) <= limit:
        raise ValueError("input_size")
    return json.loads(raw.decode("utf-8"))


def decode_b64(value, length=None):
    if not isinstance(value, str):
        raise ValueError("expected base64 string")
    raw = base64.b64decode(value, validate=True)
    if length is not None and len(raw) != length:
        raise ValueError("unexpected key length")
    return raw


def validate_capture(document):
    if not isinstance(document, dict):
        raise ValueError("capture_must_be_object")
    identifier = document.get("host_identifier")
    if not isinstance(identifier, str) or str(UUID(identifier)) != identifier.lower():
        raise ValueError("host_identifier_must_be_uuid")
    seed = decode_b64(document.get("host_private_seed"), 32)
    public = decode_b64(document.get("host_public_key"), 32)
    derived = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if derived != public:
        raise ValueError("host_key_pair_mismatch")
    irk = None
    if document.get("local_alt_irk") not in (None, ""):
        irk = decode_b64(document.get("local_alt_irk"), 16)
    return identifier.lower(), seed, public, irk


def validate_target(document):
    if not isinstance(document, dict) or document.get("version") != 1:
        raise ValueError("target_must_be_version_1")
    binding = document.get("usb_binding")
    if not isinstance(binding, str) or not re.fullmatch(r"[0-9a-f]{64}", binding):
        raise ValueError("target_usb_binding_must_be_lowercase_sha256")
    return binding


def validate_profile(document):
    if not isinstance(document, dict):
        raise ValueError("profile_must_be_object")
    unknown = set(document) - REQUIRED_PROFILE_KEYS - OPTIONAL_PROFILE_KEYS
    missing = REQUIRED_PROFILE_KEYS - set(document)
    if unknown or missing:
        raise ValueError("profile_key_set_invalid")
    if document.get("version") != 1 or not isinstance(document.get("rpMac"), int):
        raise ValueError("profile_core_fields_invalid")
    present_homekit = HOMEKIT_KEYS & set(document)
    if present_homekit and present_homekit != HOMEKIT_KEYS - {"bluetoothRotatingIdentifier"}:
        if "homeKitLongTermPublicKey" not in document or "homeKitHostUniqueId" not in document:
            raise ValueError("profile_homekit_incomplete")
    if "homeKitLongTermPublicKey" in document and ("rpHA" in document or "rpHI" in document):
        raise ValueError("profile_homekit_conflicts_with_rp_ha_hi")
    for key in ("rpHN", "rpHA", "rpHI"):
        if key in document and (not isinstance(document[key], str) or
                                not re.fullmatch(r"[0-9A-Fa-f]{12}", document[key])):
            raise ValueError("profile_rotating_id_invalid")
    for key in ("deviceFlags", "statusFlags", "rpFl"):
        if key in document and (not isinstance(document[key], str) or
                                not re.fullmatch(r"(0x)?[0-9A-Fa-f]{1,16}", document[key])):
            raise ValueError("profile_hex_field_invalid")
    for key in ("coreDeviceClass", "communal", "coreDeviceEnabled", "coreDevicePaired",
                "serverBonjourInfraPairing", "mediaControlEnabled", "touchEnabled"):
        if not isinstance(document.get(key), bool):
            raise ValueError("profile_boolean_field_invalid")
    return document


def write_new(path: Path, data: bytes):
    with path.open("xb") as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path,
                        help="Usually .phase-a-private; pairing-export/ and windows-import/ are created.")
    parser.add_argument("--host-profile", type=Path)
    args = parser.parse_args()

    try:
        identifier, seed, public, irk = validate_capture(load_json(args.capture))
        binding = validate_target(load_json(args.target, 4096))
        profile = None
        if args.host_profile:
            profile = validate_profile(load_json(args.host_profile, 8192))

        root = args.output_root
        credential_directory = root / "pairing-export"
        import_directory = root / "windows-import"
        planned = {
            credential_directory / "identity-rapport-self-clone.dpapi",
            import_directory / "target.json",
        }
        if irk is not None:
            planned.add(import_directory / "host-irk-clone.dpapi")
        if profile is not None:
            planned.add(import_directory / "host-profile.json")
        existing = [path for path in planned if path.exists()]
        if existing:
            raise ValueError("output_files_already_exist")
        credential_directory.mkdir(parents=True, exist_ok=True)
        import_directory.mkdir(parents=True, exist_ok=True)
        output = credential_directory

        identity_record = {
            "version": 1,
            "phase": "pending",
            "pairing_auth_type": 8,
            "usb_binding": binding,
            "protocol": "companion",
            "host_identifier": identifier,
            "host_private_key": base64.b64encode(seed).decode("ascii"),
            "host_public_key": base64.b64encode(public).decode("ascii"),
        }
        if irk is not None:
            identity_record["local_alt_irk"] = base64.b64encode(irk).decode("ascii")
        write_new(output / "identity-rapport-self-clone.dpapi",
                  dpapi_protect(json.dumps(identity_record, separators=(",", ":")).encode("utf-8")))

        if irk is not None:
            irk_record = {
                "version": 1,
                "phase": "operator_import_irk",
                "protocol": "companion",
                "trust_source": "operator_supplied_peer_key",
                "usb_binding": binding,
                "local_alt_irk": base64.b64encode(irk).decode("ascii"),
            }
            write_new(import_directory / "host-irk-clone.dpapi",
                      dpapi_protect(json.dumps(irk_record, separators=(",", ":")).encode("utf-8")))

        target_document = load_json(args.target, 4096)
        write_new(import_directory / "target.json",
                  json.dumps({"version": 1, "instance_hash": target_document["instance_hash"],
                              "usb_binding": binding}, separators=(",", ":")).encode("utf-8"))
        if profile is not None:
            write_new(import_directory / "host-profile.json",
                      (json.dumps(profile, indent=2, sort_keys=True) + "\n").encode("utf-8"))

        print(json.dumps({
            "status": "import_prepared",
            "identity_written": True,
            "irk_written": irk is not None,
            "host_profile_written": profile is not None,
            "keys_printed": False,
            "sidecar_admitted": False,
        }))
        return 0
    except Exception as error:
        print(json.dumps({"status": "import_failed", "error_type": type(error).__name__,
                          "keys_printed": False, "sidecar_admitted": False}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
