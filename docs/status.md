# Project status

This page separates what has been demonstrated on real hardware from what is
only built, tested offline, or still experimental. Do not promote a lower gate
to a higher one in a bug report or a release note.

## Windows ARM64 in this fork

The [Surface guide](surface-pro-12.md) describes the native builds, media
checks and test drivers. GitHub's ARM64 runner can exercise the software path,
the hardware rejection path and the Sidecar packetizer.

On a physical Surface Pro 12 inch with Snapdragon X Plus, FFmpeg selected
**QCOM Hardware Encoder - H264**. Synthetic video passed at 1440 × 1080 and
2196 × 1464 at both 30 and 60 fps. At the panel resolution, 300 frames
arrived at 60.22 fps in a paced 60 fps check.

After reconnecting a supported iPad, Windows started the ARM64 driver and
exposed one matching interface. **Resume** confirmed configuration 5 without
requesting another mode change. Both USB network interfaces started, the
probe received 13 Ethernet frames and opened a TCP connection to the iPad's
Companion service. The probe released both interfaces.

The ARM64 release and USB trigger programs accepted a display profile
generated locally on macOS with AVConference. Both checks ran offline.
The Surface needs a confirmed pairing for a live session. The
[direct Windows pairing test](surface-pro-12.md#request-a-direct-ipad-pairing)
depends on iPad approval. Authentication, desktop streaming, iPad playback
and input remain unverified on this hardware.

The live measurements below describe the upstream x64 setup.

## Reference environment

- Windows 11 x64, PowerShell 7.
- Visual Studio 2026 + Windows SDK 10.0.28000 + WDK 10.1.28000.
- iPadOS 26 generation, USB-C.
- One iPad at a time.
- A Mac that has already used Sidecar with that iPad, used only to export the
  local Rapport identity.

Results on other iPadOS, Windows, USB controller, or iPad models may differ.

## Verified end to end

| Gate | Evidence |
|---|---|
| Apple USB `SET_MODE` -> configuration `05030300`, config 5 | Live USB descriptor/mode capture |
| NCM4 control + bulk data, NTB-16, interrupt-IN drain | Live IPv6/mDNS traffic over NCM4 |
| IPv6 link-local ND/RA, unicast and multicast mDNS | Live discovery on the USB link |
| Lockdown TLS + NotificationProxy/AFC on `MI_01` | Live pre-trigger session |
| RemoteXPC RSD on `_remoted._tcp` | Live handshake |
| Companion Pair-Verify M1-M4 with an imported Mac identity | Live accept |
| RDLink discovery + Pair-Verify M1-M4 | Live accept |
| Relay type-3 open, Display type-1 request, type-2 accept | Live session |
| `Dinit` + binary-plist AVC offer/answer | Live negotiation |
| `vdisp` presentation transfer after the AVC answer | Connecting sheet dismissed, desktop keeps presenting |
| SRTP Suite 5 + H.264 RTP playback on the iPad | Live desktop visible on the iPad |
| Multi-minute session (436.8 s, 12,860 AUs, 29.44 fps) | Sender and receiver counters, visible motion |
| iPad keyboard / trackpad / Pencil / touch -> Windows | Live input injection |
| Reconnect after a USB replug | Fresh authenticated link, same display session identity |

The gate-by-gate figure, the mechanism behind each row and the remaining open
questions are in [research.md](research.md).

## Experimental / tuning

- Two-contact multi-touch, report-6 gesture lanes (pinch, two-finger scroll) and
  the pointer convergence curve: implemented and covered by offline self-tests,
  **not yet confirmed on live hardware**. The counters that answer each question
  are listed in [research.md](research.md#4-input).
- Smoothness and pacing on long sessions. The reference path has run for many
  minutes with H.264 and RTCP, but bursty USB writes and packet loss can still
  cause visible skips in the seventh minute and beyond.
- Reconnect and resume behaviour under repeated unplug/replug and driver
  re-enumeration.
- Different encoders (Media Foundation, NVENC) and capture sources.
- Multiple displays, unusual aspect ratios, and non-native iPad modes.
- Repeated driver install/uninstall cycles on non-reference machines.
- WinUSB-only path (alternate to the kernel diagnostic driver).

## Known limits

- The iPad must already trust the Mac identity being cloned. A brand-new iPad
  with no prior Sidecar relationship is not supported by the clone path.
- The identity is bound to the current Windows user by DPAPI and to the measured
  USB target. Moving the DPAPI file to another account or machine fails closed.
- The code expects exactly one present Apple iPad USB device during target
  measurement.
- The USB diagnostic driver is a test-signed kernel driver. Production signing
  is out of scope.
- Wi-Fi/cellular routing can confuse the USB path on some hosts. The reference
  runbook optionally asks the operator to disable Wi-Fi/cellular for the test;
  this is a workaround, not a requirement of the protocol.
- No Apple code or proprietary SDK is used. All protocol behavior is
  independently implemented from observed interoperability.
- The identity clone path cannot create a new trust relationship. A host
  identity that the iPad has never approved stays silent after the Display
  request, and the `rpHA`/`rpHI` HomeKit fields are implemented but no authentic
  key source is published here.

## What "verified" means here

A gate is verified only when the matching live hardware log shows its own
milestone, for example:

- `rdlink_tcp=connected` and `rdlink_pairverify=verified` for RDLink auth,
- `matching_relay_packets > 0` and `display_accept_correlated=true` for
  admission,
- a visible frame on the iPad plus the sender's access-unit counters for video,
- `hidrelay_input` counters for input.

Offline self-tests prove parsing, crypto vectors, and state machines. They do
not prove that an iPad accepted a session.
