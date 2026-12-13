# Troubleshooting

## Build

**`Visual Studio 2026 was not found`** - install the C++ desktop workload and
the Windows SDK/WDK. The scripts call `vswhere`; a Build Tools-only install
without the C++ workload is not enough.

**`spectre-mitigated libraries are missing`** - add the Spectre x64 runtime in
the Visual Studio installer.

**`Pinned libsodium source is missing`** - `external/libsodium` is incomplete.
Restore the pinned libsodium 1.0.22 source.

**`libcrypto-3-x64.dll not found`** - optional. Pass `-OpenSslCryptoDll` or put
the DLL under `external\openssl\`. Discovery and the imported clone path work
without it.

## Identity capture / import

**The Mac script cannot find `RPIdentity-Self`** - grant Terminal Full Disk
Access, unlock the login keychain, and run as the normal user. Install `pyobjc`
for the framework path. Do not print the keychain item.

**`host_key_pair_mismatch` on import** - the capture is corrupted or truncated
during transfer. Re-run the capture and copy the file again as binary.

**`target_usb_binding_must_be_lowercase_sha256`** - re-run
`refresh-native-credential-target.ps1` with the iPad connected to the Apple
`usbccgp` stack.

**`output_files_already_exist`** - the import refuses to overwrite. Remove the
old `.phase-a-private` directory only if you intend to replace the credential.

**Works on one Windows account, fails on another** - DPAPI is user- and
machine-bound by design. Re-import under the new account.

## USB / readiness

**`Expected exactly one present Apple iPad USB device`** - disconnect other
Apple USB devices, check Device Manager for a stuck child, or run
`scripts/recover-pairverify-usb-device.ps1`.

**The iPad does not expose configuration 5 after `SET_MODE`** - confirm the
cable is data-capable, the iPad is unlocked, and the Apple composite driver is
healthy before the mode switch. Replug and retry once.

**The runner leaves the iPad on the diagnostic driver** - from Administrator
PowerShell run `.\scripts\usb-diagnostic-bind.ps1 -Restore`, then replug.

**NCM bulk-IN stalls** - confirm the control-interface interrupt-IN
notifications are being drained. Both the kernel and WinUSB paths implement
this; a partial custom path may not.

## Authentication

**`rdlink_pairverify` never verifies** - confirm the imported Mac identity is
the same identity the iPad already trusts. A fresh identity or a different Mac
will not be accepted. Check that the target binding matches the current iPad.

**Companion host advertisement has 6 TXT keys but no admission** - the HomeKit
`rpHA`/`rpHI` fields are optional but may matter for the specific iPadOS build.
Capture a profile with an IRK/HomeKit identity from the same Mac.

**`E_ACCESSDENIED` on credential load** - the DPAPI blob belongs to another user
or the USB binding changed. Re-import.

## Sidecar admission

**Relay type-3 open is sent but no packet returns** - a successful open can be
silent; only a failure sends a type-4 close. Check `matching_relay_packets`,
`display_accept_correlated`, and whether the iPad shows a Continuity prompt.

**Display type-1 is sent but no type-2 accept** - inspect the identity category,
host advertisement, and whether the iPad trusts the Mac. The transport being
up is not enough.

**`Dinit` succeeds but the AVC answer is rejected** - check the binary-plist
offer schema, `AvConferenceMode1` blob, and the profile's `sidecarVersion`.
Regenerate `profiles/display-init-profile.json` from your own capture if the
profile does not match your iPadOS build.

## Video

**Admission works but the iPad shows a static picture** - inspect the media
pipeline: access units produced, packets sent, RTCP, pacing, and USB write
bursts. Do not redo authentication based only on a static picture.

**Visible skips after several minutes** - check the USB write time, pacing
batch size, RTCP interval, encoder settings, and packet loss. The reference
notes use 20-packet RTP batches and 1-second RTCP as a starting point.

**No video at all** - confirm the encoder produced SPS/PPS/IDR, the SRTP keys
are derived from the Display session UUID, and the RTP route uses the negotiated
`nwClientID` rather than the session UUID.

## Input

**Keyboard/touch works, trackpad does not** - select the matching input profile
(`input-kind.txt=trackpad` or the UI Input settings) and check the report-5
counters. Proximity is not contact.

**Pencil falls back to mouse** - check the pen creation/Ink result counters. A
successful mouse fallback can hide a failed Ink injection.

**HIDRelay stream dies after ~20 seconds** - the host must send the empty
HIDRelay keepalive every 5 seconds. Confirm the keepalive path is running.

## Logs and privacy

Before sharing a log, remove or hash:

- device identifiers, UDIDs, serial numbers,
- IP/MAC addresses and hostnames,
- keys, pairing records, DPAPI blobs,
- raw protocol payloads.

Prefer the aggregate counters and booleans emitted by the runner.
