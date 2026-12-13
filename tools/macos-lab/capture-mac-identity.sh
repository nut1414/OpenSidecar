#!/bin/bash
# capture-mac-identity.sh - one-step capture on your own Mac.
#
# Produces a transfer folder with:
#   1. the Mac Rapport self identity (Ed25519 seed + public key, optional IRK)
#   2. the Mac's _companion-link._tcp TXT policy values (rpMac, rpFl) as a
#      host profile
#
# Every output is validated locally before it is offered for transfer, so a
# capture that would fail on Windows fails here instead.
#
# The identity file contains a PRIVATE KEY. It is written mode 0600 into a mode
# 0700 directory. Move it over a channel you control, import it with
# scripts/import-mac-identity.ps1, then delete the Mac copy.
#
# Requirements: macOS, python3 (Command Line Tools). PyObjC is optional; the
# exporter falls back to the `security` CLI. Grant Terminal Full Disk Access if
# macOS blocks the keychain query.
#
# Usage:
#   ./capture-mac-identity.sh [output-directory] [--encrypt|--no-archive]
#
# Set OPENSIDECAR_CAPTURE_DIR to change the default output directory.

set -euo pipefail

ARCHIVE=1
ENCRYPT="ask"
OUTDIR=""

for argument in "$@"; do
    case "$argument" in
        --no-archive) ARCHIVE=0 ;;
        --encrypt) ENCRYPT="yes" ;;
        --no-encrypt) ENCRYPT="no" ;;
        -h|--help)
            cat <<'USAGE'
Usage: ./capture-mac-identity.sh [output-directory] [--encrypt|--no-archive]

Captures the local Mac Rapport identity and the _companion-link._tcp policy
values, validates both, and writes a transfer folder plus an optional archive.

  output-directory   default ~/Desktop/OpenSidecar-Captures (mode 0700)
  --encrypt          always password-protect the archive
  --no-encrypt       create a plain archive
  --no-archive       keep only the transfer folder

The identity file contains a private key. Move it over a channel you control,
import it on Windows, then delete the Mac copy.
USAGE
            exit 0 ;;
        -*)
            echo "Unknown option: $argument" >&2
            exit 2 ;;
        *)
            if [ -n "$OUTDIR" ]; then
                echo "Only one output directory may be given." >&2
                exit 2
            fi
            OUTDIR="$argument" ;;
    esac
done

if [ "$(uname -s)" != "Darwin" ]; then
    echo 'This capture must run on macOS.' >&2
    exit 2
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUTDIR=${OUTDIR:-${OPENSIDECAR_CAPTURE_DIR:-$HOME/Desktop/OpenSidecar-Captures}}
mkdir -p "$OUTDIR"
chmod 700 "$OUTDIR"

TS=$(date +%Y%m%d-%H%M%S)
IDENTITY="$OUTDIR/mac-identity-$TS.json"
TXT="$OUTDIR/companion-link-$TS.txt"
PROFILE="$OUTDIR/host-profile-$TS.json"
TRANSFER="$OUTDIR/Transfer-$TS"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
warn() { printf '!! %s\n' "$*" >&2; }

step 'OpenSidecar Mac identity capture'
say "macOS:  $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
say "Model:  $(sysctl -n hw.model 2>/dev/null || echo unknown)"
say "Output: $OUTDIR"
say ''
say 'The identity file contains a private key. Keep this folder private.'
say 'Use it only for a Mac and iPad that you own.'
say ''

step 'Checking prerequisites'
if ! command -v python3 >/dev/null 2>&1; then
    warn 'python3 was not found. Install the Command Line Tools first:'
    warn '  xcode-select --install'
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' 2>/dev/null; then
    warn 'python3 is present but not usable. Reinstall the Command Line Tools.'
    exit 1
fi
if python3 -c 'import objc, Foundation' >/dev/null 2>&1; then
    say 'PyObjC:  available (preferred exporter path)'
else
    say 'PyObjC:  not installed (falling back to the security CLI)'
    say '         If the export fails, run: python3 -m pip install --user pyobjc-framework-Cocoa'
fi
say '         If macOS blocks the keychain query, add Terminal to'
say '         System Settings > Privacy & Security > Full Disk Access.'

step 'Exporting the local Rapport identity'
if python3 "$HERE/export_mac_rapport_identity.py" --output "$IDENTITY" --force; then
    chmod 600 "$IDENTITY"
    say "Wrote: $IDENTITY"
else
    warn 'The Rapport self identity could not be exported.'
    warn 'Sign in to iCloud, unlock the login keychain, grant Terminal Full Disk Access,'
    warn 'then run this script again. Nothing was shared with anything outside this Mac.'
    exit 1
fi

step 'Validating the identity capture'
if ! python3 "$HERE/verify_identity_capture.py" --identity "$IDENTITY"; then
    warn 'The capture did not pass validation, so it is not usable on Windows.'
    warn 'Delete the file and run the capture again after fixing the exporter notice above.'
    exit 1
fi

step 'Reading the Companion Link advertisement'
SELF=$(scutil --get LocalHostName 2>/dev/null | tr 'A-Z' 'a-z' || true)
BROWSE="$WORK/browse.txt"
dns-sd -B _companion-link._tcp local. >"$BROWSE" 2>&1 &
BROWSE_PID=$!
sleep 6
kill "$BROWSE_PID" 2>/dev/null || true
wait "$BROWSE_PID" 2>/dev/null || true

: >"$TXT"
awk '$2 == "Add" { name = ""; for (i = 7; i <= NF; i++) name = name (i > 7 ? " " : "") $i; print name }' \
    "$BROWSE" | sort -u | while IFS= read -r NAME; do
    [ -n "$NAME" ] || continue
    LOOKUP="$WORK/lookup.txt"
    dns-sd -L "$NAME" _companion-link._tcp local. >"$LOOKUP" 2>&1 &
    LOOKUP_PID=$!
    sleep 3
    kill "$LOOKUP_PID" 2>/dev/null || true
    wait "$LOOKUP_PID" 2>/dev/null || true
    if grep -q 'rpMac=' "$LOOKUP"; then
        printf '%s\n' "### $NAME" >>"$TXT"
        grep -E 'rpMac=|can be reached at' "$LOOKUP" >>"$TXT" || true
    fi
done

HAVE_PROFILE=0
if [ -s "$TXT" ]; then
    if python3 - "$TXT" "$PROFILE" "$SELF" <<'PY'
import json
import re
import sys

txt_path, out_path, self_name = sys.argv[1], sys.argv[2], sys.argv[3].lower()
blocks = open(txt_path, encoding="utf-8", errors="replace").read().split("### ")[1:]
selected = None
for block in blocks:
    name = block.splitlines()[0].strip().lower()
    mac = re.search(r"rpMac=(\d+)", block)
    fl = re.search(r"rpFl=(0x[0-9A-Fa-f]+)", block)
    if mac and fl:
        record = {"rpMac": int(mac.group(1)), "rpFl": fl.group(1), "self": False}
        if self_name and (name.startswith(self_name) or self_name in name):
            record["self"] = True
            selected = record
            break
        if selected is None:
            selected = record
if selected is None:
    sys.exit("no rpMac/rpFl pair found in the companion-link capture")

profile = {
    "version": 1,
    "rpMac": selected["rpMac"],
    "deviceFlags": "0",
    "statusFlags": "0",
    "coreDeviceClass": True,
    "communal": True,
    "coreDeviceEnabled": True,
    "coreDevicePaired": True,
    "serverBonjourInfraPairing": True,
    "mediaControlEnabled": True,
    "touchEnabled": True,
    "rpFl": selected["rpFl"],
}
with open(out_path, "w", encoding="utf-8") as stream:
    json.dump(profile, stream, indent=2)
    stream.write("\n")
print("Host profile: %s (rpMac=%s rpFl=%s%s)" % (
    out_path, profile["rpMac"], profile["rpFl"],
    "" if selected["self"] else ", best-effort non-self match"))
PY
    then
        chmod 600 "$PROFILE"
        if python3 "$HERE/verify_identity_capture.py" --identity "$IDENTITY" --profile "$PROFILE" >/dev/null; then
            HAVE_PROFILE=1
        else
            warn 'The host profile did not pass validation and will not be transferred.'
            rm -f "$PROFILE"
        fi
    fi
else
    warn 'No Companion Link TXT record was observed.'
    warn 'The session still works without the host advertisement; it will be skipped.'
fi

step 'Building the transfer folder'
mkdir -p "$TRANSFER"
chmod 700 "$TRANSFER"
cp "$IDENTITY" "$TRANSFER/"
if [ "$HAVE_PROFILE" -eq 1 ]; then
    cp "$PROFILE" "$TRANSFER/"
fi

cat >"$TRANSFER/README.txt" <<'TXT'
OpenSidecar Mac identity transfer
=================================

Contents
  mac-identity-<stamp>.json     the Mac Rapport identity. CONTAINS A PRIVATE KEY.
  host-profile-<stamp>.json     optional Companion Link policy values (rpMac, rpFl)
  SHA256SUMS.txt                integrity check for the two files above

Move this folder, or the archive made from it, to the Windows host over a
channel you control: a local USB drive, a direct SCP to your own machine, or a
password-protected archive. Do not use chat, email, a public paste, or a shared
cloud folder.

On Windows, with the iPad connected and the normal Apple USB driver active:

  .\scripts\refresh-native-credential-target.ps1
  .\scripts\import-mac-identity.ps1 -TransferBundle <this-folder-or-archive>

Then delete this folder from the Mac, and delete the archive after the import.
The Windows copy is protected with the current Windows user's DPAPI and cannot
be decrypted by another account or machine.
TXT

if command -v shasum >/dev/null 2>&1; then
    ( cd "$TRANSFER" && shasum -a 256 mac-identity-*.json host-profile-*.json >SHA256SUMS.txt 2>/dev/null || true )
fi
say "Folder: $TRANSFER"
say "Files:  $(ls -1 "$TRANSFER" | tr '\n' ' ')"

ARCHIVE_PATH=""
if [ "$ARCHIVE" -eq 1 ] && ! command -v zip >/dev/null 2>&1; then
    warn 'zip was not found; keeping only the transfer folder.'
    ARCHIVE=0
fi
if [ "$ARCHIVE" -eq 1 ]; then
    step 'Creating a transfer archive'
    ARCHIVE_PATH="$OUTDIR/OpenSidecar-Transfer-$TS.zip"
    if [ "$ENCRYPT" = "ask" ]; then
        if [ -t 0 ]; then
            printf 'Password-protect the archive? [Y/n] '
            read -r reply || reply=""
            case "$reply" in
                n|N|no|NO) ENCRYPT="no" ;;
                *) ENCRYPT="yes" ;;
            esac
        else
            ENCRYPT="no"
        fi
    fi
    if [ "$ENCRYPT" = "yes" ]; then
        say 'Choose a password when zip asks for it. Send the password separately.'
        ( cd "$OUTDIR" && zip -er -q "$ARCHIVE_PATH" "Transfer-$TS" )
    else
        ( cd "$OUTDIR" && zip -r -q "$ARCHIVE_PATH" "Transfer-$TS" )
        warn 'The archive is not encrypted. Prefer a local USB drive for the transfer.'
    fi
    say "Archive: $ARCHIVE_PATH"
fi

step 'Next steps'
say '1. Move the archive (or the transfer folder) to the Windows host.'
if [ -n "$ARCHIVE_PATH" ]; then
    say "     $ARCHIVE_PATH"
fi
say '2. On Windows, with the iPad on the normal Apple USB driver:'
say '     .\scripts\refresh-native-credential-target.ps1'
say '     .\scripts\import-mac-identity.ps1 -TransferBundle <archive>'
say '3. Start the session:'
say '     .\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300'
say '4. Delete the Mac copy after the import succeeds:'
say "     rm -rf \"$TRANSFER\""
if [ -n "$ARCHIVE_PATH" ]; then
    say "     rm -f \"$ARCHIVE_PATH\""
fi
say ''
say "The raw Companion Link capture stays local: $TXT"
