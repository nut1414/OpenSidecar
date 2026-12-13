# Architecture

OpenSidecar implements the Windows side of the native USB Sidecar path. The
iPad runs only Apple's built-in Continuity/Sidecar software.

![Windows sends control and video to the iPad; input reports travel back to Windows.](figures/architecture.png)

The research findings and the evidence gate for each stage are in
[research.md](research.md); the current verified state is in [status.md](status.md).

## End-to-end pipeline

```text
Windows desktop / IddCx swap chain        (src/OpenSidecarDriver)
        |
        |  BGRA -> NV12 -> H.264 Annex-B  (LiveAvcEncoder / MediaFoundationEncoder / NVENC)
        v
H264RtpPacketizer -> Suite5RtpTransform   (RFC 6184 + SRTP Suite 5)
        |
        |  keyed by the Display session UUID; routed with nwClientID
        v
SidecarRelay / SidecarCore over encrypted Rapport events
  1. Relay open          (type=3, com.apple.sidecar.display)
  2. Display request     (type=1, SidecarServiceNameDisplay) -> type=2 accept
  3. Dinit               (init UUID, defaults, AVC binary-plist offer)
  4. AVC answer          (binary plist, negotiated geometry/codec)
  5. vdisp + RTP media + RTCP   (virtual display ready, then video)
        |
        v
Dual authenticated sessions over USB configuration 5 / NCM4
  - Companion (_companion-link._tcp): Pair-Verify M1-M4 + host Bonjour TXT
  - RDLink    (_rdlink._tcp):        discovery + Pair-Verify M1-M4 + events
  - Pre-trigger: MI_01 lockdownd TLS + NotificationProxy/AFC, _remoted RSD
        |
        v
IPv6 link-local (ICMPv6 ND/RA + mDNS + TCP/UDP) over NCM NTB-16
        |
        v
USB configuration 5 (Apple VID/PID, mode 05030300)
  Path A: OpenSidecarUsbDriver.sys + OpenSidecarUsbCtl.exe + DiagnosticNcmBulkChannel
  Path B: WinUSB on MI_04/MI_05 + WinUsbNcmUnionFunctionSession
```

## iPad USB configuration 5 interface map

Apple's vendor `SET_MODE` moves the iPad from `03030300` (four configurations)
to `05030300` (five). Configuration 5 exposes:

| Interface | Function | Role |
|---|---|---|
| `MI_00` | PTP / still image | idle during Sidecar |
| `MI_01` | Apple USB multiplexor (`usbmux`) | `lockdownd` TLS, NotificationProxy, AFC pre-trigger |
| `MI_02` / `MI_03` | CDC NCM2 control / data | secondary NCM pair |
| `MI_04` / `MI_05` | **CDC NCM4 control / data** | primary Sidecar link: IPv6, mDNS, Rapport, RTP |

The iPad stalls NCM bulk-IN traffic unless the CDC interrupt-IN notifications
(`NETWORK_CONNECTION`, `CONNECTION_SPEED_CHANGE`) on `MI_04` are drained
continuously. Both the kernel diagnostic driver and the WinUSB session drain
them.

## Authentication and credential model

The clone path imports a Mac's local Rapport identity:

- Ed25519 identity: 32-byte seed + 32-byte public key + identifier.
- Optional 16-byte local IRK used for the rotating `rpAD` / `rpBA` / `rpHA` /
  `rpHI` advertisement fields.
- The iPad must already trust that Mac identity from a previous Sidecar use.

On Windows the identity is stored as a DPAPI-protected JSON record in
`.phase-a-private/` and bound to the measured USB target. The native loader
fails closed if the current user, machine, or USB binding does not match.

Pair-Verify uses the imported identity for both the Companion and RDLink
sessions. A separate `host-profile.json` reproduces the Mac's
`_companion-link._tcp` TXT policy values (`rpMac`, `rpFl`, and optional HomeKit
fields). The profile is not a secret; the identity is.

## Sidecar session state machine

`NativeSidecarDeviceWorker` / `NativeSidecarSessionCoordinator` drive:

1. Discover `_companion-link._tcp` and `_rdlink._tcp` over NCM4.
2. Complete Pair-Verify on each required session.
3. Open the SidecarRelay channel and send the Display request.
4. Wait for the type-2 display accept.
5. Send `Dinit` and the AVC binary-plist offer; parse the answer.
6. Derive SRTP Suite 5 keys from the Display session UUID.
7. Start RTP + RTCP and the HIDRelay type-2 stream.
8. Send a HIDRelay keepalive every 5 s while the stream is idle.
9. Send the `vdisp` virtual-display-ready transfer once the media window is up,
   and keep the RDLink control pump serviced for the whole session.

The implementation keeps admission, media, and input as separate gates in its
logs. A successful transport is not admission; admission is not a visible
frame; a visible frame is not input.

### Session identity and reconnect

The Display session UUID (SRTP key derivation) is distinct from `nwClientID`
(AVC socket setup). A reconnect must reuse the identity the iPad already
accepted:

- `OPENSIDECAR_SESSION_UUID` pins one display session per user-initiated
  connection, so a replug resumes the session instead of creating a new one.
- `OPENSIDECAR_RELAY_CHANNEL` pins the SidecarRelay channel. A new channel makes
  iPadOS close the Sidecar app; a second `start` transfer for the same request
  makes it tear RDLink down.
- The USB diagnostic interface allows a single open, so the held lockdown
  session and the probe channel must release the old device handle before
  configuration 5 can be re-armed on the reattached parent.

`scripts/run-first-frame-probe-elevated.ps1` and `scripts/run-usb-diagnostic.ps1`
implement the wait/retry loop, and `scripts/sidecar-connection.ps1` holds the
shared session-owner helpers (single-owner lock, attachment checks, backoff).

## Media

- `LiveAvcEncoder` / `MediaFoundationEncoder` / `FfmpegAvcEncoder` produce
  Annex-B access units.
- `H264RtpPacketizer` emits single-NAL or FU-A packets.
- `Suite5RtpTransform` derives AES-256 / AUTH_NONE session material and applies
  the SRTP cipher stream.
- `NcmIpv6UdpRtp` / `NcmIpv6UdpRtpNtbSink` carry the UDP datagrams over NCM
  NTB-16.
- RTCP sender reports and pacing are configurable for tuning.

**Presentation.** Good media is not a visible picture. After the AVC answer and
the display start transfer, the host also sends a `vdisp` transfer (item name
`vdisp`, payload `e0`, same display request id, fresh transfer id) once the
virtual display is configured. Without it the iPad keeps its connecting sheet
and freezes the last decoded frame even though the player keeps decoding.
Repeating `start` instead is wrong and tears the session down.

**Long sessions.** The iPad's `rapportd` drops an RDLink connection that carries
no host application data for about ten seconds, so the established-session pump
runs alongside the media sender for the whole media window and re-issues the
already-answered `_systemInfo` request every 3 s. The pump presents a TCP-only
view of the NCM channel because RTCP receiver reports share the channel as UDP.

## Input

The iPad's type-2 `HIDRelay` stream carries a standard HID descriptor and raw
numbered reports. Two protocol facts matter: the HKDF stream name is `"main"`
(the `XXXXXXXX:HIDRelay` value is only the routing identifier), and an idle
stream is invalidated unless the host sends an empty HIDRelay event every 5 s.

`HidReportDescriptor` + `HidInputEventTranslator` + `NativeSidecarHidRelayInputBridge`
map the reports:

| Report | Declared / transmitted | Handling |
|---|---|---|
| 1 | 8 B / 8 B | keyboard -> Set 1 make/break with E0 modifiers |
| 4 | 76 B / 21 B | Pencil and pointer -> Windows Ink pen, or absolute mouse |
| 5 | 77 B / 23 B | touch screen / trackpad, two contact slots + contact count |
| 6 | 72 B / 23 B | gesture lanes: rotation, scale magnitude, scroll |
| 7 | 32 B / none seen | not observed live |

Report 5 is decoded slot by slot in descriptor field order. Contact 0 keeps the
single-pointer behaviour (trackpad latch, absolute finger mouse); a touching
slot other than 0 is injected as Windows touch through `InjectTouchInput`, with
pointer ids matched to slots by nearest previous position. Two touching
trackpad contacts become a two-finger scroll or pinch via
`MapHidRelayTwoFingerGesture`, suppressed for 400 ms after a report-6 lane
delivers the same intent.

Report 6 is accepted at its transmitted 23-byte length. Scale is a magnitude for
the whole gesture and is applied as Ctrl+wheel (how a precision touchpad pinch
reaches a non-gesture-aware application); the paired scroll lanes are absolute
inside a gesture, so only their difference becomes a wheel delta; rotation is
decoded and counted only.

Pointer feel is handled by `HidRelayPointerConvergence`: the raw absolute
position stays authoritative, but only a fraction of the remaining distance is
covered per sample, which removes HID quantisation jitter while still settling
exactly on the iPad position. Runtime environment switches:
`OPENSIDECAR_POINTER_GAIN` (default 80), `OPENSIDECAR_POINTER_DEADBAND`
(default 1500, in 1/1000 px) and `OPENSIDECAR_HIDRELAY_GESTURES` (`0` disables
zoom and scroll injection). The elevated runner can also read
`pointer-gain-kind.txt`, `pointer-deadband-kind.txt` and `gestures-kind.txt`
from `artifacts/usb-debug/`.

`SidecarInputProfile` selects Desk, Draw, All, or Off at runtime. Input changes
apply to the running session; video settings apply to the next one.

Finger input also needs the finger icon enabled in the iPad Sidecar bar. The
host advertises `allowFingerTouches` and `enableKeyboard` in the `Dinit`
defaults as a hint, but the iPad preference remains authoritative.

## Source map

| Path | Contents |
|---|---|
| `src/OpenSidecarEncoder/` | NCM/IPv6, mDNS, Pair-Setup/Verify, Rapport AEAD/OPACK, Relay/Core, AVC plist, SRTP, H.264, HID |
| `src/OpenSidecarNativeProbe/` | CLI, synthetic tests, NCM4 route/RSD probes, imported-verify, full session worker |
| `src/OpenSidecarUsb/` | WDF USB diagnostic driver, control CLI, config/NCM plans |
| `src/OpenSidecarDriver/` | UMDF 2 IddCx virtual monitor and frame consumer |
| `src/OpenSidecarCtl/` | display install/status CLI |
| `src/OpenSidecarSessionHost/` | user-mode WinUSB/UsbNcm host and preflight |
| `ui/` | Win32/Direct2D control panel |
| `scripts/` | build, run, capture, validation |
| `tools/native-sidecar/` | Python protocol and capture helpers |
| `tools/macos-lab/` | Mac-side capture helpers |

## Configuration and credential contracts

| Path | Committed? | Purpose |
|---|---|---|
| `profiles/display-init-profile.json` | no (generated per host) | `Dinit` profile: AVC offer, defaults, Sidecar version. Produce it from your own Mac with `tools/macos-lab/make_display_init_profile.py` |
| `profiles/nwpath-stream-profile-control.json` | yes | NWPath stream profile |
| `.phase-a-private/pairing-export/identity-rapport-self-clone.dpapi` | no | DPAPI-protected imported Mac identity |
| `.phase-a-private/windows-import/host-irk-clone.dpapi` | no | DPAPI-protected local IRK |
| `.phase-a-private/windows-import/host-profile.json` | no | host Bonjour TXT profile |
| `.phase-a-private/windows-import/target.json` | no | USB binding hash for the measured iPad |
| `artifacts/usb-debug/credential-target.json` | no | freshly measured target before import |

The display-init profile is not shipped because it describes one host's Mac:
the media blob and endpoint information come from that Mac's own Sidecar
session. Generate it from your own capture as described in
[getting-started.md](getting-started.md); the probe falls back to a
Display-accept-only run when the file is absent.
