# Changelog

All notable changes to the public snapshot. Dates are YYYY-MM-DD.

## 2026-12-26

- Keep the Surface reachable on NCM4 during pairing and end the wait when the peer closes the connection. Report USB errors, timeouts and cleanup separately.
- Generate a private display profile on macOS from a fresh iPad Companion offer without recording a session.
- Check for missing pairing and display files before Connect starts USB. Load the profile in all display relay modes.
- Add an attended Windows pairing request for the measured Surface iPad. Use its active Wi-Fi route when virtual Ethernet adapters have no gateway.
- Detect pending driver restarts and wait for the same iPad after a USB mode change. **Resume** checks the current mode without requesting another switch.
- Add a Surface USB control test with a separate recovery file check and driver query result.
- Load the USB signer check in a fresh restore session and verify trust before changing the device.
- Added a native Windows ARM64 kit and a synthetic H.264 check for Surface Pro 12 inch.
- Normalize Media Foundation frame delimiters and report empty pictures separately from excess slices.
- Allow the portable FFmpeg setup to run in Windows PowerShell 5.1.

## 2026-12-13

### Added

- `docs/reproduce.md`: the complete reproduction path, from the prebuilt kit to
  a live session, including the one-time identity clone on macOS, the Windows
  import, the display-init profile, the diagnostic driver bind and the restore
  steps.
- `docs/OpenSidecar-Research.pdf`: the illustrated report, rebuilt at 13 pages to
  document the same Windows + macOS path, with `docs/research-report/` as its
  HTML source and `build_research_pdf.py` as the reproducible renderer.
- `easy_agent_setup.md`: a checkpoint-by-checkpoint runbook for an agent or a
  helper, with intake questions, environment audit, pass criteria, failure
  branches, stop conditions and a report template.
- `docs/getting-started.md`: the complete path from a clean clone to a working
  session, gate by gate, including the USB diagnostic driver bind and restore.
- `src/OpenSidecarEncoder/ReferenceHostIdentity.h`: the host model/build/OS
  values advertised in systemInfo and RemoteXPC are now named constants that can
  be overridden with `OPENSIDECAR_HOST_MODEL`, `OPENSIDECAR_HOST_BUILD` and
  `OPENSIDECAR_HOST_OS`.
- `docs/research.md`: the research note behind the project, organised around six
  evidence gates, with the mechanism and the proving log field for each gate.
- `docs/figures/`: the pipeline diagram, the milestone sequence and a new
  evidence-gate diagram that maps each gate to its counters.
- One-step Mac identity capture: `capture-mac-identity.sh` now validates the
  export before transfer and writes a `Transfer-<stamp>/` folder plus an
  optional password-protected archive, and
  `Capture-OpenSidecar-Identity.command` runs it from Finder.
- `tools/macos-lab/verify_identity_capture.py`: dependency-free validation of a
  capture (UUID shape, key lengths, Ed25519 seed/public-key match, IRK length,
  host-profile key set). The capture script calls it automatically, and
  `tools/macos-lab/test_verify_identity_capture.py` covers it offline.
- `scripts/import-mac-identity.ps1 -TransferBundle`: accepts the Mac transfer
  folder, `.zip` or `.tar.gz`, verifies `SHA256SUMS.txt`, and cleans up the
  temporary extraction. A missing USB target now prints the exact command
  instead of failing on a path error.
- `ui/assets/` plus `ui/BrandAssets.h`: embedded brand resources, window and
  taskbar icon, and the colour/dark sidecar status marks.
- `ui/ConnectionPolicy.h`: USB arrival timing and manual-disconnect suppression
  for the control panel's automatic connection.
- `scripts/sidecar-connection.ps1`: shared session-owner helpers (single-owner
  lock, attachment checks, retry backoff) used by the UI and the runners.
- `scripts/test-sidecar-connection.ps1`: offline simulation of USB loss, retry
  and shutdown.
- `src/OpenSidecarNativeProbe/UsbSessionResume.h`: in-probe resume request
  plumbing for an unplug/replug during a live session.

### Removed

- `profiles/display-init-profile.json`: it described one host's Mac (media blob,
  endpoint model/build, CallID). The profile is now generated per host from that
  host's own capture and is git-ignored.
- `AGENTS.md` and `CLAUDE.md`: contributor instruction files that do not belong
  in a published source tree. The control panel now locates the repository by
  `OpenSidecar.sln`.

### Changed

- Repository branding: clone and issue links point at `opensidecar`.
- The identity walkthrough in `docs/macos-identity-capture.md` was rewritten for
  the one-command flow, with transfer options, troubleshooting and a security
  checklist.
- `make_display_init_profile.py` accepts both the sanitized capture log and a
  direct `OS2_BYTES` lldb observer log.
- User-facing prompts and status lines that were still in Italian are now English.
- Helper scripts resolve Python through `scripts/python-runtime.ps1` instead of
  a machine-specific runtime path.
- Input: two-contact decoding for HID report 5 (descriptor field order, contact
  count, scan time), Windows touch injection for slots other than 0, report-6
  gesture lanes (rotation, scale, scroll) mapped to Ctrl+wheel and wheel deltas,
  and the two-finger trackpad fallback with a 400 ms suppression window.
- Pointer feel: `HidRelayPointerConvergence` keeps the raw absolute position
  authoritative while moving a fraction of the remaining distance per sample,
  with `OPENSIDECAR_POINTER_GAIN`, `OPENSIDECAR_POINTER_DEADBAND` and
  `OPENSIDECAR_HIDRELAY_GESTURES` switches.
- Reconnect: one display session identity and one SidecarRelay channel per
  user-initiated connection (`OPENSIDECAR_SESSION_UUID`,
  `OPENSIDECAR_RELAY_CHANNEL`), so a replug resumes the session instead of
  presenting a new display request.
- USB: the diagnostic channel can be reopened on a reattached device instance
  after the old handle is released.
- Runners: the elevated first-frame runner and the USB diagnostic runner now
  share the connection loop, wait for reattachment and retry with backoff.
- `ui/README.md` and `src/OpenSidecarEncoder/README.md` refreshed against the
  current implementation.
- `docs/architecture.md`, `docs/status.md`, `docs/usb-runbook.md`: input,
  presentation (`vdisp`), long-session liveness and reconnect documented.

## 2026-12-12

### Added

- Verified HIDRelay input over USB: the stream key uses the `"main"` HKDF name,
  raw numbered reports are decoded by length, and an empty HIDRelay event keeps
  the stream alive every 5 s.
- Windows Ink pen injection with a bounded retry for rejected optional fields,
  plus trackpad drag hold/hover handling.

## 2026-12-10

### Added

- The `vdisp` (virtual display ready) transfer that dismisses the iPad's
  connecting sheet and keeps the desktop presenting.
- RDLink control pump during media, with a 3 s `_systemInfo` keepalive.
- Virtual display capture by device ID, NVENC, adaptive frame pacing and RTP
  batching.

## 2026-12-06

### Added

- RDLink discovery and Pair-Verify M1-M4 over USB configuration 5 / NCM4.
- Rapport event envelope `{_c, _i, _t, _x}` with a per-connection XID.

## Initial public snapshot

- Windows source, pinned libsodium 1.0.22, build and verification scripts,
  curated Mac identity capture helpers, offline protocol tests, MIT license and
  third-party notices. Deliberately excluded: private credentials and DPAPI
  state, raw captures, lab SSH wrappers, test-signed driver packages, and any
  Apple material.
