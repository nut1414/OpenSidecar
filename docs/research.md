# Research findings

[Architecture](architecture.md) - [Status](status.md) - [USB runbook](usb-runbook.md) - [Reproduction](build.md)

**Research question.** Can a Windows host present a desktop through the iPad's
built-in Sidecar receiver, and receive the iPad's keyboard, pointer, Pencil and
touch input, over a single USB-C cable, with no app, browser or helper on the
iPad?

**Observed result.** Yes, on the reference configuration in
[docs/status.md](status.md), *given a host identity the iPad already trusts*.
The trust is the hard part, and this repository makes it explicit: the
reproduction path exports the local Rapport identity from your own Mac (one that
has already used Sidecar with that iPad) and imports it on Windows under the
current user's DPAPI. See [macos-identity-capture.md](macos-identity-capture.md).

![Windows sends control and video to the iPad; input reports travel back to Windows.](figures/architecture.png)

---

## 1. The six gates

The project keeps six separately provable gates. Each row of the figure below
names the mechanism and the log field that proves it, so a result can never be
promoted from one gate to the next by accident.

![Six evidence gates with their mechanism and the log field that proves each one.](figures/evidence-gates.svg)

![The same gates as a milestone sequence: transport, authenticated link, admission, negotiation, playback.](figures/milestones.png)

The distinction matters because the failures were real:

- **Transport worked while authentication did not.** IPv6, mDNS and TCP were
  healthy long before either Pair-Verify completed.
- **Authentication worked while admission did not.** Both sessions verified
  (`rdlink_tcp=connected`, `rdlink_pairverify=verified`) while the iPad stayed
  silent after the Display request: `matching_relay_packets=0`,
  `peer_closed=false`, no type-4 close, `decrypted_frames=0`.
- **Admission worked while the picture did not.** Video packets were accepted,
  the iPad decoded them, and the iPad still showed its "connecting" sheet.

## 2. What each layer required

| Layer | Finding |
|---|---|
| USB mode | Apple's vendor `SET_MODE` moves the iPad from `03030300` to `05030300`, exposing configuration 5. The Sidecar link lives on the NCM4 pair (`MI_04`/`MI_05`). |
| NCM4 | The iPad stalls bulk-IN unless the CDC interrupt-IN notifications on the control interface (`NETWORK_CONNECTION`, `CONNECTION_SPEED_CHANGE`) are drained continuously. This one omission looks exactly like a dead link. |
| Discovery | `_companion-link._tcp` and `_rdlink._tcp` are both reachable over the USB link. A fresh RDLink endpoint must be resolved for every attachment; the port changes. |
| Authentication | Pair-Verify M1-M4 completes on both sessions with the imported identity. The RDLink session is a separate Pair-Verify, not a continuation of the Companion one. |
| Rapport events | The encrypted event envelope carries four OPACK keys `{_c, _i, _t, _x}` with a per-connection monotonic XID. Omitting `_x` was a real defect, but not the admission blocker. |
| Admission | A successful Relay type-3 open sends **no** packet; only a failure sends a type-4 close. Silence is therefore not success, and the only positive signal is a correlated Display type-2 accept. |
| Identity | The receiver resolves the advertising peer through its Continuity/IDS registration. A host identity that is not the trusted one keeps the session silent, which is why the clone path exists. |
| Presentation | After the AVC answer, the iPad also needs a `vdisp` (virtual display ready) transfer. Without it the connecting sheet stays and the last frame freezes even though decoding continues on the glass. |
| RDLink liveness | The iPad's `rapportd` drops an RDLink connection that carries no host application data for roughly ten seconds. ACKs are not enough; the control pump must keep sending during media. |

## 3. Media

- **Geometry** comes from the AVC answer, not from the host's wish list. The
  reference iPad answered 1366x1024 points at scale 2, i.e. 2732x2048 pixels,
  and the SPS, the start transfer and the stream must agree.
- **Session identity**: the Display session UUID used for SRTP key derivation
  is distinct from `nwClientID`, which belongs to the AVC socket setup. Mixing
  them produces a stream the receiver cannot key.
- **Pacing** dominates smoothness. Grouping RTP datagrams into fewer NCM
  transfers and pacing inside the frame budget moved the reference run from
  about 14 fps to a stable ~29.5 fps sender rate.

Counters describe different things. A high average sender rate still allows
visible skips, so report elapsed time and both median and 95th-percentile frame
intervals, and say whether the operator saw motion. The reference run reached
436.8 s with 12,860 access units (29.44 fps), zero RTCP timeouts and zero null
decoder frames, with a burst of send stalls in the seventh minute. No stable
60 fps claim is made.

## 4. Input

The iPad's type-2 `HIDRelay` stream carries a standard HID descriptor and raw
numbered reports, whose payloads match the legacy `_c` case-4..7 lengths:

| Report | Declared | Transmitted | Used for |
|---|---|---|---|
| 1 | 8 B | 8 B | keyboard |
| 4 | 76 B | 21 B | Pencil / pointer |
| 5 | 77 B | 23 B | touch screen / trackpad, two contact slots |
| 6 | 72 B | 23 B | vendor gesture lanes (rotation, scale, scroll) |

Two protocol facts were required and are easy to get wrong:

1. **The HKDF stream name is `"main"`**, not `HIDRelay`. The dynamic
   `XXXXXXXX:HIDRelay` value is only the routing identifier. Using it as the
   key label makes every frame fail authentication.
2. **The stream needs a keepalive.** An idle HIDRelay stream is invalidated;
   the host sends an empty `HIDRelay` event every 5 s on the same authenticated
   TCP stream.

The descriptor's declared usages for report 6 are not trustworthy: the real
gesture payload is 23 bytes and its first fields overlap the verified lanes.
Treating a short report as malformed rejects every live two-finger gesture.

Finger input is also gated by the iPad itself: the operator must enable the
finger icon in the Sidecar bar. Host-side `allowFingerTouches` defaults are a
hint, not the authority.

Keyboard, Pencil/pointer, single-finger touch and the five-second keepalive were
confirmed live. Two-contact multi-touch, the report-6 gesture lanes and the
pointer convergence curve were added later and are still awaiting a live
confirmation; [status.md](status.md) lists what is experimental and the
diagnostic counters (`second_slot5`, `second_touch5`, `touch_frames`, `gesture6`,
`zoom_ticks`, `scroll_ticks`) answer each open question.

## 5. Reconnect

A replug is not a resume. Three things had to be separated:

- a fresh authenticated RDLink connection (the port changes),
- the preserved *display session identity*: the runner reuses one session UUID
  and one SidecarRelay channel per user-initiated connection, so the iPad
  resumes the display instead of treating the reconnect as a new request,
- the USB attachment itself: the diagnostic driver allows a single open, so the
  held lockdown session and the probe channel must release the old handle
  before configuration 5 can be re-armed.

Reusing the channel matters in both directions: a second `start` transfer for
the same display request makes the iPad tear the session down, while a *new*
relay channel makes it close the Sidecar app.

## 6. What this repository does not establish

- **No independent trust path.** The clone path needs a Mac that the iPad
  already trusts. A provisioned, independent Windows Continuity identity remains
  open research; the `rpHA`/`rpHI` HomeKit fields are implemented but no
  authentic source for their key material is published here.
- **No multi-device matrix.** One iPad, one Windows machine, one USB controller.
- **No 60 fps or production quality claim.** Long sessions are stable but not
  smooth by measurement in every window.
- **No signing claim.** The USB diagnostic driver is a test-signed kernel
  driver; production signing is out of scope.
- **No Apple code.** Everything here is independently implemented from observed
  interoperability. No Apple binary, SDK, framework or extracted code is
  included.

## 7. Reproducing the research locally

The complete path, including the macOS identity clone and the live session, is
[reproduce.md](reproduce.md). The offline part:

```powershell
.\scripts\bootstrap.ps1      # venv, both probe builds, offline checks, Python suites
.\scripts\scan-repo.ps1      # maintainer pre-publication scan (no secrets, no lab addresses)
```

The offline suites prove parsing, crypto vectors and state machines. They do not
prove that an iPad accepted a session; only the live gates do, and only with the
fields listed in `docs/status.md`.
