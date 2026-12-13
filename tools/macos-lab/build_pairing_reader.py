"""Build and sign the standalone reader on macOS; never runs it."""
import argparse
import json
from pathlib import Path
import plistlib
import subprocess
import sys

from pairing_session_fields import validate_group


def entitlements_for(group):
    return {"keychain-access-groups": [validate_group(group)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--sign-identity", required=True,
                        help="Existing signing identity, or '-' for ad-hoc; neither grants protected access")
    args = parser.parse_args()
    try:
        entitlements = entitlements_for(args.group)
        if sys.platform != "darwin":
            print(json.dumps({"status": "requires_macos", "built": False}))
            return 2
        if not args.output_dir.is_absolute():
            raise ValueError("absolute output directory required")
        # New directory only: never overwrite an earlier binary or export.
        args.output_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
        entitlement_file = args.output_dir / "pairing-reader.entitlements.plist"
        with entitlement_file.open("xb") as stream:
            plistlib.dump(entitlements, stream)
        binary = args.output_dir / "pairing-store-reader"
        source = Path(__file__).with_name("pairing_store_reader.m")
        subprocess.run(["xcrun", "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror",
                        "-framework", "Foundation", "-framework", "Security",
                        "-framework", "LocalAuthentication", str(source), "-o", str(binary)], check=True)
        subprocess.run(["codesign", "--sign", args.sign_identity, "--entitlements",
                        str(entitlement_file), str(binary)], check=True)
        subprocess.run(["codesign", "--verify", "--strict", str(binary)], check=True)
        print(json.dumps({"status": "built_and_signature_checked", "executed": False,
                          "protected_keychain_access_verified": False}))
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError):
        print(json.dumps({"status": "build_failed", "executed": False}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
