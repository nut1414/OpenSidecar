# OpenSidecar

Native **Windows -> iPad Sidecar** over USB. No app, browser, or helper on the
iPad: Windows presents a virtual secondary display, authenticates with the iPad
over Apple's USB Sidecar transports, sends hardware-encoded H.264 video, and
receives the iPad keyboard, trackpad/Pencil, and touch input.

This is an independent interoperability and research project. It is not
affiliated with Apple Inc. Read [DISCLAIMER.md](DISCLAIMER.md) and
[SECURITY.md](SECURITY.md) before running anything on real hardware.

Maintained by [opensidecar](https://github.com/opensidecar). Issues and
pull requests are welcome there.

![Windows sends control and video to the iPad; input reports travel back to Windows.](docs/figures/architecture.png)

The engineering findings, the six evidence gates and the open questions are in
[docs/research.md](docs/research.md). The current verified state is in
[docs/status.md](docs/status.md). The complete reproduction path — Windows build,
macOS identity clone, live session — is in
[docs/reproduce.md](docs/reproduce.md), and the illustrated report is
[docs/OpenSidecar-Research.pdf](docs/OpenSidecar-Research.pdf).

---

## Status

Verified on the reference Windows 11 + iPadOS 26 + USB hardware:

| Stage | Status |
|---|---|
| USB vendor `SET_MODE` -> Configuration 5 (`NCM4`) | Working |
| NCM4 framing, IPv6 ND/RA, mDNS over USB | Working |
| Lockdown / RemoteXPC pre-trigger on `MI_01` | Working |
| Companion Pair-Verify (M1-M4) with an imported Mac identity | Working |
| USB RDLink discovery + Pair-Verify (M1-M4) | Working |
| SidecarRelay open, Display request, `Dinit`, AVC answer | Working |
| Video presentation (`vdisp`) and multi-minute sessions | Working (tuning still in progress) |
| SRTP Suite 5 + H.264 RTP video to the iPad | Working |
| iPad keyboard / trackpad / Pencil / touch -> Windows | Working |
| Automatic reconnect after a USB replug | Working |
| Two-finger touch, pinch and report-6 gestures | Built and self-tested; live confirmation pending |
| Works on every iPadOS/Windows combination | **Not yet** |

The repository is an engineering snapshot, not a signed consumer product. The
live path requires a **Mac identity capture** from a Mac that the iPad already
trusts; see [docs/macos-identity-capture.md](docs/macos-identity-capture.md).
Without that identity, the lower USB/RDLink transport still works, but the iPad
will not accept the Sidecar session.

---

## What is in the box

```text
src/OpenSidecarEncoder/    Protocol, crypto, NCM/IPv6, Companion/RDLink,
                          Rapport, SidecarRelay/Core, AVC, SRTP, H.264, HID
src/OpenSidecarNativeProbe/  CLI + offline self-tests + live USB runner
src/OpenSidecarUsb/       Kernel diagnostic USB driver + control CLI
src/OpenSidecarDriver/    UMDF 2 IddCx virtual display driver
src/OpenSidecarCtl/       Display install/status CLI
src/OpenSidecarSessionHost/  User-mode WinUSB/NCM session host
ui/                       Native Win32 control panel
scripts/                  Build, USB session, capture, and test scripts
tools/native-sidecar/     Protocol/capture/Python helpers and tests
tools/macos-lab/          Mac identity and Sidecar capture helpers
profiles/                 Display-init and NWPath stream profiles
docs/research-report/     HTML source and build script for the research PDF
external/libsodium/       Pinned libsodium 1.0.22 source (ISC)
```

The detailed component and wire-flow map is in
[docs/architecture.md](docs/architecture.md).

---

## Quick start

The full walkthrough, from a clean clone to a live session, is
[**docs/reproduce.md**](docs/reproduce.md). It covers both machines: the Windows
build and the one-time identity clone on your own Mac. The shorter, one-sitting
version is [docs/getting-started.md](docs/getting-started.md). If you are an
agent or a helper guiding someone else, follow
[**easy_agent_setup.md**](easy_agent_setup.md) checkpoint by checkpoint.

The short version:

### 0. Get the source

```powershell
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
```

`external/libsodium` is vendored, so the build does not need network access.

### 1. Prerequisites

- Windows 11 x64, PowerShell 7.
- Visual Studio 2026 with the C++ desktop workload, Windows SDK 10.0.28000,
  WDK 10.1.28000, and the Spectre-mitigated x64 runtime.
- Python 3.10+ for the helper tools.
- An iPad you own, a USB data cable, and a Mac you own that has previously used
  Sidecar with that iPad.
- A disposable test machine is strongly recommended: the USB path binds a
  kernel diagnostic driver.

The build scripts locate Visual Studio/WDK automatically via
`scripts/resolve-windows-build-toolchain.ps1`.

### 2. Build the native probe and run the offline checks

The one-step path creates the local Python venv, installs `cryptography`, builds
both probe outputs, and runs the offline suite:

```powershell
.\scripts\bootstrap.ps1
```

The equivalent manual steps:

```powershell
.\scripts\build-native-probe.ps1 -Configuration Release
.\scripts\build-native-probe.ps1 -Configuration Release -UsbTriggerBuild

.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json
```

Both offline checks must exit `0` before touching hardware.

### 3. Capture the Mac identity (one time, on your own Mac)

On the Mac, clone the repository and run the capture. It validates everything
before it offers anything for transfer:

```sh
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
./tools/macos-lab/capture-mac-identity.sh
```

Or double-click `tools/macos-lab/Capture-OpenSidecar-Identity.command` in Finder.

The capture writes `~/Desktop/OpenSidecar-Captures/` with the identity JSON, the
host profile, a `Transfer-<stamp>/` folder and, by default, a
password-protected `OpenSidecar-Transfer-<stamp>.zip`. Move the archive to the
Windows host over a channel you control, then:

```powershell
# With the iPad connected and the normal Apple composite driver still active:
.\scripts\refresh-native-credential-target.ps1
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
```

The import verifies `SHA256SUMS.txt`, checks the key pair, and protects the
identity with the current Windows user's DPAPI under `.phase-a-private/`. Never
commit or share that directory. Full walkthrough and troubleshooting:
[docs/macos-identity-capture.md](docs/macos-identity-capture.md).

### 4. Run the live USB Sidecar session

```powershell
# One-time, from an Administrator PowerShell: register the elevated runner.
.\scripts\register-first-frame-probe-task.ps1

# From a normal PowerShell, with the iPad unlocked and connected:
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

Read the sanitized result in `artifacts\usb-debug\first-frame-current-usb.log`.
The runner always releases the USB pipes in its `finally` block. The full
hardware sequence, expected log milestones, and restore steps are in
[docs/usb-runbook.md](docs/usb-runbook.md).

---

## Optional components

- **Virtual display driver** (desktop frames as the video source):
  `.\scripts\build.ps1 -Configuration Release`, then
  `.\scripts\install.ps1 -PackagePath .\build\package\Release`.
- **Control panel:** `.\scripts\build-sidecar-ui.ps1`.
- **OpenSSL runtime** (only for Pair-Setup/SRP enrollment, not for the imported
  clone path): obtain OpenSSL 3 x64 and pass `-OpenSslCryptoDll <path>`, or put
  `libcrypto-3-x64.dll` in `external\openssl\`.

---

## Documentation

- [docs/reproduce.md](docs/reproduce.md) - the complete path: offline kit, Windows source build, macOS identity clone, live session, cleanup.
- [easy_agent_setup.md](easy_agent_setup.md) - the same path as a guided, checkpoint-by-checkpoint runbook for an agent or a helper.
- [docs/OpenSidecar-Research.pdf](docs/OpenSidecar-Research.pdf) - the illustrated report, including the full reproduction path and the macOS clone.
- [docs/getting-started.md](docs/getting-started.md) - clean clone to a working session, step by step.
- [docs/architecture.md](docs/architecture.md) - transport, auth, Sidecar, media, input.
- [docs/research.md](docs/research.md) - what was established, what remains open, and the evidence gates.
- [docs/status.md](docs/status.md) - what is verified, what is experimental, known limits.
- [docs/build.md](docs/build.md) - toolchain, build targets, common build errors.
- [docs/usb-runbook.md](docs/usb-runbook.md) - live USB sequence and log milestones.
- [docs/macos-identity-capture.md](docs/macos-identity-capture.md) - the one-time Mac capture and DPAPI import.
- [docs/troubleshooting.md](docs/troubleshooting.md) - USB, auth, display, and media failures.
- [docs/rtcp-sender-report-plan.md](docs/rtcp-sender-report-plan.md) - RTCP sender-report design notes.
- [docs/publication-notes.md](docs/publication-notes.md) - what is included/excluded and why.
- [tools/native-sidecar/README.md](tools/native-sidecar/README.md) - protocol helpers and offline tests.
- [tools/macos-lab/README.md](tools/macos-lab/README.md) - Mac capture helpers.

The report is generated from [docs/research-report/report.html](docs/research-report/report.html)
by [docs/research-report/build_research_pdf.py](docs/research-report/build_research_pdf.py),
which renders it with a local Chrome or Edge:

```powershell
python .\docs\research-report\build_research_pdf.py
```

---

## Contact

- Issues: <https://github.com/opensidecar/OpenSidecar/issues>

For security-sensitive reports, follow [SECURITY.md](SECURITY.md) instead of a
public issue.

---

## Legal and safety

- Independent project; not affiliated with Apple.
- No Apple code, binaries, SDKs, keys, pairing records, UDIDs, or personal
  captures are included.
- The identity capture/import features are for **your own Mac and iPad**. Using
  them on devices you do not own may be illegal or may violate a software
  license. You are responsible for your use.
- Kernel driver loading can require a repair install. Use a test machine.
- The software is provided "as is"; see [LICENSE](LICENSE).

Third-party licenses and attribution are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
