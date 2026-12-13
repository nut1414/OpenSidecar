"""Protect identity material using Windows DPAPI, without inventing enrollment.

Expects host Ed25519 seed/public key and externally sourced peer material. Uses
DPAPI (CryptProtectData) with description 'OpenSidecar Companion credential',
package_credential writes an unverified staging record rejected by the loader.
package_operator_credential requires externally established peer pinning and
targets only the explicit import APIs. Neither represents a Pair Setup result
or proves receiver-side trust or Sidecar session admission.
"""
import argparse
import base64
import ctypes
import ctypes.wintypes
import json
import re
import sys
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _dpapi(data: bytes, decrypt: bool = False,
           description: str = "OpenSidecar Companion credential") -> bytes:
    in_bytes = (ctypes.c_byte * len(data))(*data)
    in_blob = DATA_BLOB(len(data), in_bytes)
    out_blob = DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    operation = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    operation.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p,
                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    operation.restype = ctypes.wintypes.BOOL
    if not operation(
        ctypes.byref(in_blob),
        None if decrypt else ctypes.c_wchar_p(description),
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise ctypes.WinError()

    try:
        size = out_blob.cbData
        buf = (ctypes.c_byte * size).from_address(ctypes.addressof(out_blob.pbData.contents))
        return bytes(buf)
    finally:
        kernel32 = ctypes.windll.kernel32
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.LocalFree(out_blob.pbData)


def dpapi_protect(data: bytes, description: str = "OpenSidecar Companion credential") -> bytes:
    return _dpapi(data, description=description)


def dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi(data, decrypt=True)


def build_peer_proof_tlv(peer_identifier: str, peer_public_key: bytes, signature: bytes = None) -> bytes:
    """Build TLV-8: Tag 1 (peer ID), Tag 3 (peer public key), Tag 10 (signature)."""
    if signature is None:
        raise ValueError("A supplied signature is required; synthetic proofs are not supported")
    tlv = bytearray()
    
    # Tag 1: Identifier
    id_bytes = peer_identifier.encode("utf-8")
    if not 1 <= len(id_bytes) <= 255:
        raise ValueError("Peer identifier must contain 1 to 255 UTF-8 bytes")
    tlv.extend([1, len(id_bytes)])
    tlv.extend(id_bytes)
    
    # Tag 3: Public Key (32 bytes)
    if len(peer_public_key) != 32:
        raise ValueError("Peer public key must be 32 bytes")
    tlv.extend([3, len(peer_public_key)])
    tlv.extend(peer_public_key)
    
    # Tag 10: Signature (64 bytes)
    if len(signature) != 64:
        raise ValueError("Signature must be 64 bytes")
    tlv.extend([10, len(signature)])
    tlv.extend(signature)
    
    return bytes(tlv)


def package_credential(
    usb_binding: str,
    host_identifier: str,
    host_private_seed: bytes,
    host_public_key: bytes,
    peer_identifier: str,
    peer_public_key: bytes,
    output_path: Path,
    peer_signature: bytes = None,
    pairing_auth_type: int = 8,
):
    if not re.fullmatch(r"[0-9a-f]{64}", usb_binding, re.I):
        raise ValueError("usb_binding must be a 64-character hex string")
    if str(UUID(host_identifier)) != host_identifier.lower():
        raise ValueError("host_identifier must be a valid UUID string")
    if len(host_private_seed) != 32:
        raise ValueError("host_private_seed must be 32 bytes")
    if len(host_public_key) != 32:
        raise ValueError("host_public_key must be 32 bytes")
    derived = Ed25519PrivateKey.from_private_bytes(host_private_seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if derived != host_public_key:
        raise ValueError("Host public key does not match private seed")

    peer_proof = build_peer_proof_tlv(peer_identifier, peer_public_key, peer_signature)

    record = {
        "version": 1,
        "usb_binding": usb_binding.lower(),
        "phase": "identity_import",
        "protocol": "companion",
        "pairing_auth_type": pairing_auth_type,
        "host_identifier": host_identifier.lower(),
        "host_private_key": base64.b64encode(host_private_seed).decode("ascii"),
        "host_public_key": base64.b64encode(host_public_key).decode("ascii"),
        "m6_aead_verified": False,
        "peer_signature_verified": False,
        "peer_proof_tlv": base64.b64encode(peer_proof).decode("ascii"),
    }
    record["peer_identity_trusted"] = False

    json_bytes = json.dumps(record, separators=(",", ":")).encode("utf-8")
    protected = dpapi_protect(json_bytes)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("xb") as output:
        output.write(protected)
    return len(protected)


def package_operator_credential(usb_binding: str, host_identifier: str,
        host_private_seed: bytes, host_public_key: bytes, peer_identifier: str,
        peer_public_key: bytes, output_path: Path):
    """Package externally trusted peer pinning for the explicit import loaders.

    Caller must establish identifier/key provenance outside this function.
    This never asserts remote trust, Pair Setup, identity category or admission.
    Unlike the older staging format, no synthetic M6 signature is required.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", usb_binding):
        raise ValueError("Lowercase SHA-256 USB binding required")
    for identifier in (host_identifier, peer_identifier):
        if not isinstance(identifier, str) or "\0" in identifier or not 1 <= len(identifier.encode("utf-8")) <= 256:
            raise ValueError("Identifier must contain 1 to 256 UTF-8 bytes without NUL")
    if any(not isinstance(value, bytes) or len(value) != 32
           for value in (host_private_seed, host_public_key, peer_public_key)):
        raise ValueError("32-byte seed and signing keys required")
    derived = Ed25519PrivateKey.from_private_bytes(host_private_seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if derived != host_public_key:
        raise ValueError("Host public key does not match private seed")
    record = {
        "version": 1, "phase": "operator_import", "protocol": "companion",
        "trust_source": "operator_supplied_peer_key", "usb_binding": usb_binding,
        "host_identifier": host_identifier, "peer_identifier": peer_identifier,
        "host_private_key": base64.b64encode(host_private_seed).decode("ascii"),
        "host_public_key": base64.b64encode(host_public_key).decode("ascii"),
        "peer_public_key": base64.b64encode(peer_public_key).decode("ascii"),
    }
    protected = dpapi_protect(json.dumps(record, separators=(",", ":")).encode("utf-8"))
    with output_path.open("xb") as output:
        output.write(protected)
    return len(protected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-roundtrip", action="store_true", help="Run synthetic self-test")
    args = parser.parse_args()

    if args.test_roundtrip:
        plaintext = b"OpenSidecar synthetic DPAPI roundtrip"
        protected = dpapi_protect(plaintext)
        if dpapi_unprotect(protected) != plaintext:
            raise RuntimeError("DPAPI roundtrip mismatch")
        print("PASS: synthetic DPAPI encrypt/decrypt roundtrip (no enrollment tested)")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
