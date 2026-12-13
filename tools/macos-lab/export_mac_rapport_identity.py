#!/usr/bin/env python3
"""Export the local Mac Rapport identity (RPIdentity-Self) for OpenSidecar.

Runs on macOS. Extracts:
- host_identifier (UUID)
- host_private_seed (32 bytes Ed25519)
- host_public_key (32 bytes Ed25519)
- local_alt_irk (16 bytes, if available)

Saves the exported JSON to the specified output file.
"""
import argparse
import base64
import json
import os
import plistlib
import subprocess
import sys
from pathlib import Path


def try_pyobjc_rapport():
    """Try loading Rapport.framework via ctypes / objc bridge."""
    try:
        import ctypes
        import objc
        from Foundation import NSBundle

        bundle = NSBundle.bundleWithPath_("/System/Library/PrivateFrameworks/Rapport.framework")
        if not bundle or not bundle.load():
            return None

        RPIdentityDaemon = objc.lookUpClass("RPIdentityDaemon")
        if RPIdentityDaemon:
            daemon = RPIdentityDaemon.sharedIdentityDaemon()
            if daemon and hasattr(daemon, "identityOfSelfAndReturnError_"):
                ident, err = daemon.identityOfSelfAndReturnError_(None)
                if ident:
                    identifier = str(ident.identifier()) if ident.identifier() else ""
                    ed_pk = bytes(ident.edPKData()) if hasattr(ident, "edPKData") and ident.edPKData() else b""
                    ed_sk = bytes(ident.edSKData()) if hasattr(ident, "edSKData") and ident.edSKData() else b""
                    irk = bytes(ident.deviceIRKData()) if hasattr(ident, "deviceIRKData") and ident.deviceIRKData() else b""
                    if identifier and ed_pk and ed_sk:
                        return {
                            "identifier": identifier,
                            "public_key": ed_pk,
                            "private_seed": ed_sk[:32],
                            "alt_irk": irk,
                            "source": "Rapport.framework (RPIdentityDaemon)",
                        }
    except Exception as e:
        sys.stderr.write(f"PyObjC/Rapport method notice: {e}\n")
    return None


def try_security_framework():
    """Try querying macOS Security framework for RPIdentity-Self."""
    try:
        import ctypes
        from ctypes import c_void_p, c_int32, byref

        sec = ctypes.cdll.LoadLibrary("/System/Library/Frameworks/Security.framework/Security")
        core = ctypes.cdll.LoadLibrary("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")

        # CFString helper
        core.CFStringCreateWithCString.restype = c_void_p
        core.CFStringCreateWithCString.argtypes = [c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        kCFStringEncodingUTF8 = 0x08000100

        def cfstr(s):
            return core.CFStringCreateWithCString(None, s.encode("utf-8"), kCFStringEncodingUTF8)

        # Dictionary helper
        core.CFDictionaryCreateMutable.restype = c_void_p
        core.CFDictionarySetValue.argtypes = [c_void_p, c_void_p, c_void_p]

        kSecClass = c_void_p.in_dll(sec, "kSecClass")
        kSecClassGenericPassword = c_void_p.in_dll(sec, "kSecClassGenericPassword")
        kSecAttrService = c_void_p.in_dll(sec, "kSecAttrService")
        kSecReturnData = c_void_p.in_dll(sec, "kSecReturnData")
        kSecReturnAttributes = c_void_p.in_dll(sec, "kSecReturnAttributes")
        kSecMatchLimit = c_void_p.in_dll(sec, "kSecMatchLimit")
        kSecMatchLimitAll = c_void_p.in_dll(sec, "kSecMatchLimitAll")
        kCFBooleanTrue = c_void_p.in_dll(core, "kCFBooleanTrue")

        query = core.CFDictionaryCreateMutable(None, 0, None, None)
        core.CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword)
        core.CFDictionarySetValue(query, kSecAttrService, cfstr("RPIdentity-Self"))
        core.CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue)
        core.CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue)
        core.CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitAll)

        result_ref = c_void_p()
        status = sec.SecItemCopyMatching(query, byref(result_ref))
        # Deliberately do not print or CFShow the result: it contains key
        # material. This path is only a presence probe; use the PyObjC or
        # `security` CLI path to obtain a structured export.
        if status == 0 and result_ref.value:
            sys.stderr.write("Security.framework found an item; use the PyObjC path for a structured export.\n")
    except Exception as e:
        sys.stderr.write(f"Security.framework notice: {e}\n")
    return None


def try_security_cli():
    """Try dumping or finding generic password using security CLI."""
    try:
        cmd = ["security", "find-generic-password", "-s", "RPIdentity-Self", "-g"]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if p.returncode == 0:
            lines = p.stdout.splitlines()
            account = ""
            for line in lines:
                if '"acct"<blob>=' in line:
                    account = line.split('"acct"<blob>=')[1].strip('" ')
            # password or data is on stderr with -g: password: "..." or hex
            sec_lines = p.stderr.splitlines()
            raw_hex = ""
            for line in sec_lines:
                if line.startswith("password: "):
                    raw_hex = line.split("password: ")[1].strip()
            if account and raw_hex:
                return {
                    "identifier": account,
                    "raw_data_hex": raw_hex,
                    "source": "security CLI find-generic-password",
                }
    except Exception as e:
        sys.stderr.write(f"security CLI notice: {e}\n")
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("cloned-mac-identity.json"))
    parser.add_argument("--force", action="store_true",
                        help="Replace an existing output file (the new file is still mode 0600).")
    args = parser.parse_args()

    if sys.platform != "darwin":
        sys.stderr.write("Error: This script must be run on macOS.\n")
        return 1
    if args.output.exists() and not args.force:
        sys.stderr.write(f"Refusing to overwrite {args.output}; pass --force to replace it.\n")
        return 1

    sys.stderr.write("Querying local macOS Rapport identity...\n")

    result = try_pyobjc_rapport()
    if not result:
        result = try_security_cli()
    if not result:
        result = try_security_framework()

    if not result:
        sys.stderr.write("Could not automatically extract RPIdentity-Self. Checking keychain items...\n")
        # List available services
        cmd = ["security", "dump-keychain"]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        rapport_hits = [line for line in p.stdout.splitlines() if "rapport" in line.lower() or "rpidentity" in line.lower()]
        sys.stderr.write(f"Found {len(rapport_hits)} Rapport-related keychain entries.\n")
        return 2

    # Prepare safe export format
    export_doc = {
        "source": result.get("source", "macOS Keychain"),
        "host_identifier": result.get("identifier"),
    }
    if "public_key" in result:
        export_doc["host_public_key"] = base64.b64encode(result["public_key"]).decode("ascii")
    if "private_seed" in result:
        export_doc["host_private_seed"] = base64.b64encode(result["private_seed"]).decode("ascii")
    if "alt_irk" in result and result["alt_irk"]:
        export_doc["local_alt_irk"] = base64.b64encode(result["alt_irk"]).decode("ascii")
    if "raw_data_hex" in result:
        export_doc["raw_data_hex"] = result["raw_data_hex"]

    # Secret material: create with owner-only permissions. The caller copies it
    # over a trusted channel and deletes it afterwards; never commit it.
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(export_doc, indent=2))
    sys.stderr.write(f"SUCCESS: Exported Mac identity to {args.output.resolve()}\n")
    sys.stderr.write("This file contains a private key. Keep it mode 0600 and never commit it.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
