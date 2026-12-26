<p align="center">
  <img src="docs/figures/brand-wordmark.png" alt="OpenSidecar" width="420">
</p>

<h3 align="center">A Windows desktop on an iPad, over USB.</h3>

<p align="center">
  Native Sidecar interoperability research.<br>
  No app, browser or helper installed on the iPad.
</p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-research%20preview-0F5C66?style=flat-square">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2011%20ARM64%20%7C%20x64-1F6FEB?style=flat-square">
  <img alt="iPadOS" src="https://img.shields.io/badge/iPadOS-26%20tested-111111?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-2EA44F?style=flat-square">
</p>

## Surface Pro 12 inch and Windows ARM64

This fork adds native Windows ARM64 programs and test drivers. Start with the
[Surface Pro 12 inch guide](docs/surface-pro-12.md) and the complete
[ARM64 kit from a successful main build](https://github.com/nut1414/OpenSidecar/actions/workflows/windows.yml?query=branch%3Amain).
In the extracted folder, run these commands in Windows PowerShell 5.1 or PowerShell 7.

```powershell
.\scripts\get-arm64-ffmpeg.ps1
.\scripts\check-surface-pro.ps1
```

With FFmpeg in place, double click `Check-Snapdragon.cmd` for a five second
video check. In the app, choose **Auto** to try Snapdragon hardware first, **HW** to require hardware,
or **CPU** to use x264. Look for `QualcommEncoded = True` to confirm the
Snapdragon encoder processed frames. The local check works with Secure Boot
enabled. The live USB path requires a lab machine that accepts test drivers.
The results below were measured on the upstream x64 hardware.

<p align="center">
  <img src="docs/figures/hero-setup.jpg" alt="Concept illustration of a Windows laptop driving an iPad as a second display over a USB cable" width="860">
  <br>
  <sub>Concept illustration, not a screenshot. The verified path is documented below.</sub>
</p>

**OpenSidecar** is an independent interoperability and research project. Windows
presents a virtual secondary display, authenticates with the iPad over Apple's
USB Sidecar transports, sends H.264 video, and receives the
iPad keyboard, trackpad/Pencil and touch input — with the iPad running only the
Sidecar receiver that is already part of iPadOS.

It is not affiliated with Apple Inc. Read [DISCLAIMER.md](DISCLAIMER.md) and
[SECURITY.md](SECURITY.md) before running anything on real hardware.

**Project site:** [opensidecar.github.io/OpenSidecar-website](https://opensidecar.github.io/OpenSidecar-website/)

---

## What it does

| Path | Implementation |
|---|---|
| **Display** | Desktop or IddCx virtual display → H.264 (Windows hardware, NVENC or x264) → SRTP → RTP over USB NCM4 → iPad Sidecar receiver |
| **Input** | iPad keyboard, trackpad, touch and Pencil → HIDRelay over TCP → Windows |
| **Control** | Companion / RDLink Pair-Verify → SidecarRelay → display admission → AVC negotiation |

![Windows sends control and video to the iPad; input reports travel back to Windows.](docs/figures/architecture.png)

The detailed component and wire-flow map is in
[docs/architecture.md](docs/architecture.md).

---

## Evidence, not a demo reel

Five checkpoints separate a connected cable from a frame a person can actually
see. Each one is documented, reproducible and kept separate from the others.

![Five-stage path: USB transport, authenticated link, display admission, media negotiation, video playback.](docs/figures/milestones.png)

Verified on the reference Windows 11 + iPadOS 26 + USB hardware:

| Stage | State |
|---|---|
| USB vendor `SET_MODE` → Configuration 5 (`NCM4`) | Working |
| NCM4 framing, IPv6 ND/RA, mDNS over USB | Working |
| Lockdown / RemoteXPC pre-trigger on `MI_01` | Working |
| Companion Pair-Verify (M1–M4) with an imported Mac identity | Working |
| USB RDLink discovery + Pair-Verify (M1–M4) | Working |
| SidecarRelay open, Display request, `Dinit`, AVC answer | Working |
| Video presentation (`vdisp`) and multi-minute sessions | Working — tuning in progress |
| SRTP Suite 5 + H.264 RTP video to the iPad | Working |
| iPad keyboard / trackpad / Pencil / touch → Windows | Working |
| Automatic reconnect after a USB replug | Working |
| Two-finger touch, pinch and report-6 gestures | Self-tested; live confirmation pending |
| Works on every iPadOS / Windows combination | **Not yet** |

The repository is an engineering snapshot, not a signed consumer product. The
live path needs a **one-time Mac identity capture** from a Mac that the iPad
already trusts. Without that identity the lower USB/RDLink transport still
works, but the iPad will not accept the Sidecar session.

The findings, evidence gates and open questions are in
[docs/research.md](docs/research.md); the current verified state is in
[docs/status.md](docs/status.md).

---

## Quick start for x64

The complete path — offline kit, Windows source build, macOS identity clone,
live session and cleanup — is [**docs/reproduce.md**](docs/reproduce.md). For a
shorter first sitting, use [docs/getting-started.md](docs/getting-started.md). If
you are an agent or guiding someone else, follow
[**easy_agent_setup.md**](easy_agent_setup.md) checkpoint by checkpoint.

### 0 · Get the source

```powershell
git clone https://github.com/nut1414/OpenSidecar.git
cd OpenSidecar
```

`external/libsodium` is vendored, so the build needs no network access.

### 1 · Prerequisites

| You need | Why |
|---|---|
| Windows 11 x64, PowerShell 7 | host build and runner |
| Visual Studio 2026 + Windows SDK 10.0.28000 + WDK 10.1.28000 | kernel and UMDF builds |
| Python 3.10+ | helper tools and offline tests |
| iPad, USB data cable | the display and input device |
| A Mac that has already used Sidecar with that iPad | one-time identity capture |
| A disposable test machine | the USB path binds a diagnostic driver |

### 2 · Build and run the offline checks

```powershell
.\scripts\bootstrap.ps1
```

The manual equivalent:

```powershell
.\scripts\build-native-probe.ps1 -Configuration Release
.\scripts\build-native-probe.ps1 -Configuration Release -UsbTriggerBuild

.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json
```

Both offline checks must exit `0` before touching hardware.

### 3 · Capture the Mac identity (one time, on your own Mac)

```sh
git clone https://github.com/nut1414/OpenSidecar.git
cd OpenSidecar
./tools/macos-lab/capture-mac-identity.sh
```

Or double-click `tools/macos-lab/Capture-OpenSidecar-Identity.command` in Finder.

The capture writes `~/Desktop/OpenSidecar-Captures/` with the identity, host
profile, a transfer folder and a password-protected archive. Move the archive to
the Windows host over a channel you control, then:

```powershell
# With the iPad connected and the normal Apple composite driver still active:
.\scripts\refresh-native-credential-target.ps1
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
```

The import verifies `SHA256SUMS.txt`, checks the key pair and protects the
identity with the current Windows user's DPAPI under `.phase-a-private/`. Never
commit or share that directory. Full walkthrough:
[docs/macos-identity-capture.md](docs/macos-identity-capture.md).

### 4 · Run the live USB Sidecar session

```powershell
# One-time, from an Administrator PowerShell: register the elevated runner.
.\scripts\register-first-frame-probe-task.ps1

# From a normal PowerShell, with the iPad unlocked and connected:
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

Read the sanitized result in `artifacts\usb-debug\first-frame-current-usb.log`.
The runner always releases the USB pipes in its `finally` block. The hardware
sequence, expected milestones and restore steps are in
[docs/usb-runbook.md](docs/usb-runbook.md).

---

## What is in the box

| Path | Role |
|---|---|
| `src/OpenSidecarEncoder/` | Protocol, crypto, NCM/IPv6, Companion/RDLink, Rapport, SidecarRelay/Core, AVC, SRTP, H.264, HID |
| `src/OpenSidecarNativeProbe/` | CLI, offline self-tests and live USB runner |
| `src/OpenSidecarUsb/` | Kernel diagnostic USB driver and control CLI |
| `src/OpenSidecarDriver/` | UMDF 2 IddCx virtual display driver |
| `src/OpenSidecarCtl/` | Display install/status CLI |
| `src/OpenSidecarSessionHost/` | User-mode WinUSB/NCM session host |
| `ui/` | Native Win32 control panel |
| `scripts/` | Build, USB session, capture and test scripts |
| `tools/native-sidecar/` | Protocol, capture and Python helpers with tests |
| `tools/macos-lab/` | Mac identity and Sidecar capture helpers |
| `profiles/` | Display-init and NWPath stream profiles |
| `docs/research-report/` | HTML source and build script for the research PDF |
| `external/libsodium/` | Pinned libsodium 1.0.22 source (ISC) |

---

## Documentation

| Start here | Deep dives |
|---|---|
| [Reproduction guide](docs/reproduce.md) | [Architecture](docs/architecture.md) |
| [Agent runbook](easy_agent_setup.md) | [Research findings](docs/research.md) |
| [Getting started](docs/getting-started.md) | [Verified status](docs/status.md) |
| [Research PDF](docs/OpenSidecar-Research.pdf) | [Build guide](docs/build.md) |
| [Troubleshooting](docs/troubleshooting.md) | [USB runbook](docs/usb-runbook.md) |
| [Mac identity capture](docs/macos-identity-capture.md) | [RTCP sender reports](docs/rtcp-sender-report-plan.md) |

The report is generated from
[docs/research-report/report.html](docs/research-report/report.html) by
[docs/research-report/build_research_pdf.py](docs/research-report/build_research_pdf.py),
rendered with a local Chrome or Edge:

```powershell
python .\docs\research-report\build_research_pdf.py
```

Helper documentation:
[tools/native-sidecar/README.md](tools/native-sidecar/README.md) and
[tools/macos-lab/README.md](tools/macos-lab/README.md).

---

## Optional components

- **Virtual display driver** (desktop frames as the video source):
  `.\scripts\build.ps1 -Configuration Release`, then
  `.\scripts\install.ps1 -PackagePath .\build\package\Release`.
- **Control panel:** `.\scripts\build-sidecar-ui.ps1`.
- **OpenSSL runtime** (only for Pair-Setup/SRP enrollment, not the imported clone
  path): provide an OpenSSL 3 build for your platform via `-OpenSslCryptoDll <path>`, or place
  `libcrypto-3-arm64.dll` or `libcrypto-3-x64.dll` in `external\openssl\`.

---

## Scope and limits

> **What this is.** A reproducible research snapshot of one working path from a
> Windows PC to the iPad's built-in Sidecar receiver, with the evidence kept
> separate at every stage.
>
> **What it is not.** A supported product, a universal compatibility claim, or a
> way to bypass the iPad's trust model. The prebuilt kit runs local tests only;
> the live session requires your own Mac, your own iPad and the documented
> one-time identity capture.

---

## Contact

- Issues: <https://github.com/opensidecar/OpenSidecar/issues>
- Maintainer: [opensidecar](https://github.com/opensidecar)

For security-sensitive reports, follow [SECURITY.md](SECURITY.md) instead of a
public issue.

---

## Legal and safety

- Independent project; not affiliated with Apple.
- No Apple code, binaries, SDKs, keys, pairing records, UDIDs or personal
  captures are included.
- The identity capture/import features are for **your own Mac and iPad**. Using
  them on devices you do not own may be illegal or may violate a software
  license. You are responsible for your use.
- Kernel driver loading can require a repair install. Use a test machine.
- The software is provided "as is"; see [LICENSE](LICENSE).

Third-party licenses and attribution are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<p align="center">
  <br>
  <sub>OpenSidecar · independent interoperability research</sub>
</p>
