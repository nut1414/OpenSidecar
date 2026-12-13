# Publication notes (maintainers)

This repository is a curated public snapshot, not a mirror of the private
working tree. The goal is to publish the code needed to build and reproduce the
project without personal, device-specific, or legally risky material.

## Included

- Original Windows source: protocol, transport, crypto, encoder, display driver,
  USB diagnostic driver, UI (including the brand assets), scripts, and offline
  tests.
- The pinned libsodium 1.0.22 source (ISC) so a fresh clone builds offline.
- Curated Mac helpers for identity capture, Sidecar capture, sanitizing, and
  offline protocol inspection.
- Public documentation, an MIT license for the original code, and third-party
  notices.
- `docs/research.md`, the research note behind the project, and
  `docs/figures/` with the pipeline, milestone and evidence-gate diagrams.
- `docs/OpenSidecar-Research.pdf`, the 13-page illustrated report, and
  `docs/research-report/` with the HTML source and the Chrome/Edge renderer that
  rebuilds it.
- `docs/reproduce.md`, the complete Windows + macOS reproduction path, and
  `easy_agent_setup.md`, the same path as a guided runbook for an agent.
- `CHANGELOG.md`, so a published snapshot records what changed and when.

## Deliberately not included

| Material | Reason |
|---|---|
| `.phase-a-private/` (DPAPI identities, host profile, target) | Private keys and device binding |
| `artifacts/`, `run-logs/`, raw captures | Device identifiers, payloads, lab state |
| Private research trees and large artifacts | Raw captures, Mach-O analysis, VM images, experiment state |
| macOS VM launch scripts (for example an OpenCore/QEMU helper containing Apple's SMC OSK string) | Apple proprietary material and license risk |
| Lab-specific SSH wrappers with fixed hosts, users, or keys | Personal network and credential data |
| `bind-winusb-ncm.ps1` and similar unsafe binding helpers | Explicitly prohibited / can brick the USB stack |
| Mach-O/LDDB/LLDB injection and disassembly helpers | Not needed to reproduce; higher legal and security risk |
| `docs/reference/` research handoffs and lab write-ups | Contain lab hosts, capture state and private tooling; `docs/research.md` is the curated public note instead |
| Test certificates, signed drivers, `.cat`/`.cer`/`.pfx`, binaries | Machine-specific and better rebuilt locally |
| `profiles/display-init-profile.json` | Captured from one host's Mac (media blob, endpoint model/build, CallID); regenerate it from your own capture |
| Apple binaries, frameworks, SDK files, or extracted code | No redistribution rights |

## Sanitization applied

- Hardcoded Mac SSH target/key replaced with
  `OPENSIDECAR_MAC_SSH_TARGET` / `OPENSIDECAR_MAC_SSH_KEY` and explicit
  parameters.
- Hardcoded lab IP addresses and personal user paths removed from scripts and
  docs.
- Hardcoded test-certificate thumbprints replaced with values read from the
  locally built package.
- The default capture directory is `~/Desktop/OpenSidecar-Captures` (mode 0700)
  instead of a personal path.
- Logs and captures are git-ignored by default.

## If you want to publish more

Before adding a previously excluded file:

1. Check that it contains no key, credential, UDID, serial, IP, MAC, hostname,
   or personal path.
2. Check that it contains no Apple binary, disassembly, or extracted code.
3. Check the license of any third-party source and add a notice.
4. Prefer a synthetic test fixture over a real capture.
5. Run the scan commands in `CONTRIBUTING.md`.

## License choice

The root `LICENSE` is MIT for the original code. You can relicense your own code
if you prefer another OSI license, but keep the third-party notices accurate.
