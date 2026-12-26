# macOS lab helpers

These tools run on **your own Mac**. Keep all output directories private.
The display profile contains media settings and session identifiers. The
separate identity capture contains a private key.

## Create a display profile locally

From the repository root on macOS, with Python 3 and Xcode command line
tools installed, run the following command.

```sh
python3 tools/macos-lab/make_display_init_profile.py --local
```

This creates `run-logs/display-init-profile.json` with owner access only.
Pass a new output path after `--local` to keep multiple profiles. The local
generator refuses to overwrite an existing file.

The helper requests a fresh iPad Companion media offer from the private
macOS AVConference framework. It needs no recording, SSH or connected iPad.
It checks the offer type, compressed settings and binary plist before writing
the four fields accepted by the Windows loader. The helper may stop working
on a different macOS release. See the [Surface guide](../../docs/surface-pro-12.md#prepare-the-display-profile)
for Windows validation. A profile alone cannot pair the iPad or prove playback.

## Start here: the identity capture

```sh
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
./tools/macos-lab/capture-mac-identity.sh
```

Or double-click `Capture-OpenSidecar-Identity.command` in Finder. The script
exports the local Rapport identity, validates it, reads the Companion Link TXT
values, validates the profile, and writes a transfer folder plus an optional
password-protected archive. Nothing is transferred by the script.

The full walkthrough, including the Windows import, is in
`docs/macos-identity-capture.md`.

## Identity and profile capture

### `capture-mac-identity.sh`

One-step entry point. Options: `[output-directory]`, `--encrypt`,
`--no-encrypt`, `--no-archive`. Default output:
`~/Desktop/OpenSidecar-Captures/` (mode 0700).

### `Capture-OpenSidecar-Identity.command`

Finder wrapper for the script above. It keeps the Terminal window open so the
result stays readable, and it works around a missing executable bit.

### `export_mac_rapport_identity.py`

The lower-level identity exporter used by the wrapper. It queries
`RPIdentityDaemon` when PyObjC is available, then falls back to the `security`
CLI. It prints no key values and creates the output file with mode 0600.

### `verify_identity_capture.py`

Offline validation of a capture, with no dependencies:

```sh
python3 verify_identity_capture.py --identity mac-identity-<stamp>.json \
    --profile host-profile-<stamp>.json
```

It checks the UUID shape, both key lengths, that the Ed25519 public key belongs
to the private seed, the optional IRK length, and that the host profile has
exactly the key set the Windows importer accepts. It prints no key value,
identifier or hostname, and exits non-zero on any problem.

### `make_display_init_profile.py`

Without `--local` the generator reads a captured `Dinit` log. It reuses the
captured media blob and endpoint identity but generates a fresh CallID. The
output goes to `run-logs/display-init-profile.json` by default and is never
committed; copy it to `profiles/display-init-profile.json` if you want the
probe's default path, or point `OPENSIDECAR_DISPLAY_INIT_PROFILE` at it.

```sh
python3 make_display_init_profile.py [bytes-log] [out.json] [sidecarVersion]
```

It accepts the sanitized `run-logs/sidecar-relay-bytes-*.log` written by
`scripts/capture-sidecar-relay-bytes.ps1` and a direct `OS2_BYTES {...}` lldb
observer log saved on the Mac.

### `avc_offer_crosscheck.py`

Offline comparison of the clone's AVC binary-plist offer with a captured Mac
offer. It also decodes the `AvConferenceMode1` protobuf and zlib blob.

## Sidecar capture and sanitizing

The PowerShell runners under `scripts/` stream these Python collectors over SSH.
You can also run them directly on the Mac.

| Tool | Purpose |
|---|---|
| `sidecar_usb_activation_capture.py` | Bounded DNS-SD, socket, USB, and process metadata around one Sidecar activation |
| `sidecar_usb_lifecycle_capture.py` | Same, with stop/start/reconnect phases |
| `sidecar_trigger_route_capture.py` | Trigger routing metadata |
| `sidecar_relay_bytes_capture.py` | Bounded relay event byte capture |
| `sidecar_relay_payload_capture.py` | Bounded relay payload metadata |
| `sidecar_trigger_history.py` | Historical trigger summary |
| `sidecar_attach_services.py` | Attach/observe helper |
| `sanitize-sidecar-attempt.pl` | Remove identifiers from a raw capture |
| `sidecar-control-events.pl` | Summarize control events |
| `sidecar-nwclientid-summary.pl` | Summarize `nwClientID` values |

The collectors intentionally omit hostnames, identifiers, and payload bodies.
Keep the raw captures under an ignored directory and share only sanitized
summaries.

## USB / NCM inspection

| Tool | Purpose |
|---|---|
| `summarize-ipad-usb-state.py` | Sanitized iPad USB state summary |
| `summarize-ipad-usb-descriptors.c` | Descriptor summary helper |
| `summarize-ipad-usb-config-join.c` | Configuration/interface join helper |
| `summarize-ipad-ncm-interface-counters.py` | NCM interface counters |
| `summarize-mac-ncm-discovery-windows.py` | Discovery window summary |
| `discover_usb_rdlink_endpoint.py` | `_rdlink._tcp` endpoint discovery |
| `ipad-set-mode.py` | Mode inspection helper (explicit, bounded) |
| `ipad-version-inventory.pl` | Version inventory |
| `probe-ipad-sidecar-listeners.sh` | Listener metadata |
| `trace-nwpath-client-id.sh` | `nwClientID` trace helper |

## Pairing records

`pairing_store_reader.m` is a small read-only Keychain reader. Build and sign it
with `build_pairing_reader.py`, then use `pairing_record_summary.py` or
`pairing_session_fields.py` to inspect structure without printing values.
`convert_pairing_record.py` (in `tools/native-sidecar/`) converts a selected
record into a host key bundle. Follow `tools/native-sidecar/pairing-record-conversion.md`.

## Offline tests

```sh
python3 -m unittest discover -s tools/macos-lab -p "test_*.py" -v
```

The tests use synthetic fixtures. Do not point them at a real capture directory.

## Safety

- Use only on a Mac you own.
- Do not run `sudo` over SSH for these helpers.
- Never commit a capture, a key, a pairing record, or a raw device identifier.
- Delete identity captures after the Windows import.
