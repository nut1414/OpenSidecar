#!/usr/bin/env python3
"""Validate an OpenSidecar Mac identity capture before you transfer it.

Runs on macOS or Windows with the standard library only. It performs the same
checks the Windows importer performs, so a broken capture fails on the Mac
instead of after the transfer:

  * the identity JSON is an object with host_identifier, host_public_key and
    host_private_seed,
  * host_identifier is a canonical UUID,
  * both keys are strict base64 and exactly 32 bytes,
  * the Ed25519 public key really belongs to the private seed,
  * optional local_alt_irk is exactly 16 bytes,
  * the optional host profile has exactly the key set the Windows parser
    accepts (types included).

No key value, identifier or hostname is printed. Exit codes: 0 valid,
1 invalid, 2 unreadable input.

Usage:
  python3 verify_identity_capture.py --identity mac-identity-<stamp>.json
  python3 verify_identity_capture.py --identity ... --profile host-profile-<stamp>.json
"""
import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

# Ed25519 over GF(2**255-19). Only the public-key derivation is implemented:
# compare the seed's derived key with the exported public key.
_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _add(p, q):
    x1, y1 = p
    x2, y2 = q
    t = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P) % _P
    return x3, y3


def _mul(scalar, point):
    result = (0, 1)
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _base_point():
    y = 4 * pow(5, _P - 2, _P) % _P
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if x & 1:
        x = _P - x
    return x, y


_BASE = _base_point()


def ed25519_public_key(seed: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    x, y = _mul(scalar, _BASE)
    encoded = bytearray(y.to_bytes(32, "little"))
    encoded[31] |= (x & 1) << 7
    return bytes(encoded)


REQUIRED_PROFILE_KEYS = {
    "version", "rpMac", "deviceFlags", "statusFlags", "coreDeviceClass",
    "communal", "coreDeviceEnabled", "coreDevicePaired",
    "serverBonjourInfraPairing", "mediaControlEnabled", "touchEnabled",
}
OPTIONAL_PROFILE_KEYS = {
    "rpHN", "rpHA", "rpHI", "rpFl", "homeKitLongTermPublicKey",
    "bluetoothRotatingIdentifier", "homeKitHostUniqueId", "idsDeviceId",
}
HOMEKIT_KEYS = {"homeKitLongTermPublicKey", "bluetoothRotatingIdentifier",
                "homeKitHostUniqueId"}


class Invalid(Exception):
    pass


def read_json(path: Path, limit: int) -> dict:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise Invalid(f"cannot read {path.name}: {error.strerror}")
    if not 0 < len(raw) <= limit:
        raise Invalid(f"{path.name}: file size {len(raw)} is out of range")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Invalid(f"{path.name}: not valid JSON ({error})")
    if not isinstance(document, dict):
        raise Invalid(f"{path.name}: top-level JSON value must be an object")
    return document


def decode_b64(name: str, value, expected: int) -> bytes:
    if not isinstance(value, str) or not value:
        raise Invalid(f"{name} is missing or not a base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise Invalid(f"{name} is not strict base64")
    if len(raw) != expected:
        raise Invalid(f"{name} is {len(raw)} bytes, expected {expected}")
    return raw


def check_identity(document: dict) -> dict:
    identifier = document.get("host_identifier")
    if not isinstance(identifier, str) or not identifier.strip():
        raise Invalid("host_identifier is missing")
    try:
        parsed = uuid.UUID(identifier)
    except (ValueError, AttributeError, TypeError):
        raise Invalid("host_identifier is not a UUID")
    if str(parsed) != identifier.lower():
        raise Invalid("host_identifier is not a canonical UUID string")

    seed = decode_b64("host_private_seed", document.get("host_private_seed"), 32)
    public = decode_b64("host_public_key", document.get("host_public_key"), 32)
    if ed25519_public_key(seed) != public:
        raise Invalid("host_public_key does not belong to host_private_seed")

    irk = None
    if document.get("local_alt_irk") not in (None, ""):
        irk = decode_b64("local_alt_irk", document.get("local_alt_irk"), 16)
    return {"irk": irk is not None, "seed": seed, "public": public}


def check_profile(document: dict) -> dict:
    keys = set(document)
    unknown = keys - REQUIRED_PROFILE_KEYS - OPTIONAL_PROFILE_KEYS
    missing = REQUIRED_PROFILE_KEYS - keys
    if missing:
        raise Invalid("host profile is missing: " + ", ".join(sorted(missing)))
    if unknown:
        raise Invalid("host profile has unsupported keys: " + ", ".join(sorted(unknown)))
    if document.get("version") != 1 or not isinstance(document.get("rpMac"), int):
        raise Invalid("host profile version/rpMac is invalid")
    if isinstance(document.get("rpMac"), bool):
        raise Invalid("rpMac must be an integer")

    homekit = HOMEKIT_KEYS & keys
    if homekit and not {"homeKitLongTermPublicKey", "homeKitHostUniqueId"} <= keys:
        raise Invalid("host profile HomeKit fields are incomplete")
    if "homeKitLongTermPublicKey" in keys and ({"rpHA", "rpHI"} & keys):
        raise Invalid("host profile mixes homeKitLongTermPublicKey with rpHA/rpHI")

    for key in ("rpHN", "rpHA", "rpHI"):
        if key in document:
            if not isinstance(document[key], str) or not re.fullmatch(r"[0-9A-Fa-f]{12}", document[key]):
                raise Invalid(f"host profile {key} must be 12 hex characters")
    for key in ("deviceFlags", "statusFlags", "rpFl"):
        if key in document:
            if not isinstance(document[key], str) or not re.fullmatch(r"(0x)?[0-9A-Fa-f]{1,16}", document[key]):
                raise Invalid(f"host profile {key} must be a hex string")
    for key in ("coreDeviceClass", "communal", "coreDeviceEnabled", "coreDevicePaired",
                "serverBonjourInfraPairing", "mediaControlEnabled", "touchEnabled"):
        if not isinstance(document.get(key), bool):
            raise Invalid(f"host profile {key} must be true or false")
    return {"rpMac": document.get("rpMac"), "rpFl_present": "rpFl" in keys,
            "keys": len(keys)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--identity", required=True, type=Path,
                        help="mac-identity-<stamp>.json from the capture")
    parser.add_argument("--profile", type=Path,
                        help="host-profile-<stamp>.json from the same capture")
    parser.add_argument("--json", action="store_true", help="machine-readable result")
    args = parser.parse_args()

    try:
        identity = check_identity(read_json(args.identity, 1 << 20))
        profile = check_profile(read_json(args.profile, 8192)) if args.profile else None
    except Invalid as error:
        if args.json:
            print(json.dumps({"valid": False, "error": str(error)}, separators=(",", ":")))
        else:
            print(f"FAIL  {error}")
            print("      Nothing was transferred. Fix the capture and run it again.")
        return 1

    if args.json:
        print(json.dumps({
            "valid": True,
            "identity_file": args.identity.name,
            "public_key_verified": True,
            "irk_present": identity["irk"],
            "profile_present": profile is not None,
            "profile_keys": profile["keys"] if profile else 0,
        }, separators=(",", ":")))
        return 0

    print("PASS  identity JSON is well formed")
    print("PASS  Ed25519 public key matches the private seed")
    print(f"PASS  local IRK: {'present' if identity['irk'] else 'not captured (optional)'}")
    if profile:
        print(f"PASS  host profile has {profile['keys']} keys the Windows parser accepts")
        print(f"      rpMac={profile['rpMac']} rpFl={'present' if profile['rpFl_present'] else 'absent'}")
    else:
        print("      no host profile checked (the Companion host advertisement will be skipped)")
    print()
    print("The capture is ready to transfer. The file contains a private key:")
    print("move it over a channel you control and delete the Mac copy afterwards.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
