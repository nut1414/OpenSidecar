"""Protect an authorized existing Mac capture; print only allowlisted structure.

Does not inject code, change the Mac, or treat captured data as trusted enrollment.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from opack_inspect import decode
from package_cloned_identity import dpapi_protect
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def summarize(raw):
    records = []
    for value in re.findall(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])", raw):
        if len(value) % 2:
            continue
        binary = bytes.fromhex(value.decode("ascii"))
        row = {"bytes": len(binary)}
        try:
            decoded = decode(binary)
            row["opack"] = True
            row["root_type"] = type(decoded).__name__
            if isinstance(decoded, dict):
                row["field_count"] = len(decoded)
                row["known_fields"] = {
                    key: {"type": type(decoded[key]).__name__,
                          "length": len(decoded[key]) if isinstance(decoded[key], (bytes, str)) else None}
                    for key in ("edSK", "edPK", "identifier", "idsDeviceID", "deviceIRK", "altIRK", "irk", "dIRK")
                    if key in decoded}
                seed, public = decoded.get("edSK"), decoded.get("edPK")
                if isinstance(seed, bytes) and len(seed) == 32 and isinstance(public, bytes) and len(public) == 32:
                    derived = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    row["signing_key_pair_matches"] = derived == public
        except (ValueError, IndexError, TypeError):
            row["opack"] = False
        records.append(row)
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+@[a-zA-Z0-9.-]+", args.host):
        parser.error("Invalid SSH destination")
    if args.output.exists():
        parser.error("Output already exists")
    command = [r"C:\Windows\System32\OpenSSH\ssh.exe", "-i", str(args.key),
               "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o",
               "ConnectTimeout=15", args.host,
               "python3 -c 'import pathlib,sys; p=pathlib.Path(\"/tmp/rapport_extracted.txt\"); "
               "assert p.stat().st_size <= 1048576; sys.stdout.buffer.write(p.read_bytes())'"]
    try:
        result = subprocess.run(command, capture_output=True, timeout=40)
        if result.returncode:
            print(json.dumps({"status": "ssh_failed", "exit": result.returncode}))
            return 1
        if not result.stdout or len(result.stdout) > 1048576:
            raise ValueError("Capture size outside bounds")
        protected = dpapi_protect(result.stdout)
        with args.output.open("xb") as output:
            output.write(protected)
        print(json.dumps({"status": "protected_capture_saved", "records": summarize(result.stdout)}))
        return 0
    except Exception:
        # Never emit exception text that could contain remote data or identifiers.
        print(json.dumps({"status": "capture_failed"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
