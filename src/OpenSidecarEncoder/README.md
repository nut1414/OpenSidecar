# Native Windows encoder and protocol engineering notes

> **Public snapshot note.** This is a working engineering log, not a polished
> manual. Some links point to private research notes that are not part of this
> repository, and some early paragraphs describe a stage before live Sidecar
> admission was reached. The code in this directory and `docs/architecture.md`
> are authoritative. Do not treat an old "not yet" sentence as the current
> status; see `docs/status.md`.

`MediaFoundationVideoEncoder` accepts the BGRA D3D11 textures supplied by the
existing display-capture path and writes an AVC/H.264 or HEVC/H.265 MP4. The
codec can be selected with the final `avc` or `hevc` argument. HEVC remains the
default for compatibility with earlier test commands.

Build the synthetic GPU pattern and real virtual-display capture harnesses:

```powershell
.\scripts\build-encoder.ps1 -Configuration Release
.\scripts\build-desktop-encoder.ps1 -Configuration Release
```

For a short AVC encode/decode check:

```powershell
.\build\x64\Release\OpenSidecarEncoderTest.exe artifacts\encode\avc-smoke.mp4 640 360 60 30 6000000 avc
.\build\x64\Release\OpenSidecarDecodeCheck.exe artifacts\encode\avc-smoke.mp4
```

For the attached OpenSidecar virtual display, the desktop harness accepts the
same codec selector:

```powershell
.\build\x64\Release\OpenSidecarDesktopEncoderTest.exe artifacts\encode\desktop-avc.mp4 5 30 avc
```

The Sink Writer produces a file container for validation. This is not the
low-latency Annex-B access-unit callback already explored in the separate web
screen code, and it does not create a Rapport stream, send video to the iPad,
or establish which runtime codec/profile Sidecar negotiates. Keep those gates
separate until a trusted native session is accepted.

The native project also has `LiveAvcEncoder`, which accepts either packed NV12
or a BGRA D3D11 texture. Its texture path first tries D3D11 video processing
and falls back to a CPU BGRA-to-NV12 conversion if video processing or its
NV12 surface cannot be created. `LiveAvcConfig::ForceCpuBgraConversion` can
select the CPU path directly. Both paths feed the synchronous Media Foundation
H.264 MFT and emit one borrowed Annex-B access unit per callback. The WARP smoke
test exercises CPU conversion, software H.264 encoding, and SPS/PPS/IDR output:

```powershell
.\build\x64\Release\OpenSidecarLiveAvcTest.exe --cpu-bgra-fallback-test
```
The WARP and full synthetic encode-to-NCM results, including their hardware
limits, are recorded in
[`native-avc-encoder-20261013.md`](../../research/native-avc-encoder-20261013.md).

`AvcAccessUnitQueue` copies units into a queue bounded by frame and byte limits.
On overflow it drops dependent frames, waits for an IDR and asks the producer
to force a keyframe. The synthetic test writes from a separate consumer thread
and runs a deterministic overflow/recovery regression before encoding:

```powershell
.\scripts\build-live-avc.ps1 -Configuration Release
.\build\x64\Release\OpenSidecarLiveAvcTest.exe artifacts\encode\live-avc-smoke.h264 640 360 60 30
```

The 1920x1080/30 run wrote 60/60 access units, including two IDRs and SPS/PPS,
with no queue drops. The regression separately exercises overflow, dropping
dependent units while waiting for an IDR, resuming on an IDR, byte limits and
queue closure. This is a CPU-readback baseline with a local file consumer, not a
USB/NCM or Rapport sender. It does not authenticate Companion or send any frame
to the iPad. Encoder acceleration is reported by the test, not assumed.

The live AVC test also sends every emitted access unit through the generic
`H264RtpPacketizer` in memory. It validates single-NAL packets, FU-A fragments,
RTP sequence rollover and access-unit marker placement using synthetic RTP
parameters. This is a local check only: packets are not written to the network
or negotiated with an iPad. To run it, rebuild and invoke the same live AVC
test command above; its summary includes packetized access units, packet count,
FU-A count and the synthetic MTU.

The harness additionally derives a synthetic suite-5 context and applies the
static-research AES-CM transform to each RTP packet, then transforms it back
and compares all bytes. Windows CNG key derivation and packet encryption match
frozen independent vectors. Static analysis confirms the RTP counter byte
layout in iPadOS 18.7.8 (22H352). Runtime profile selection, initial counter
values, and live Apple packet acceptance remain unverified; the target iPad
runs a newer OS build. The key, SSRC,
payload type, timestamps and MTU in this harness are synthetic. It does not
open a network stream or communicate with the iPad. The CNG regression also
checks suite-5 SRTCP encryption/decryption against an independent fixture,
including the clear 8-byte prefix and appended 31-bit index/E-bit word.

The reusable `AvcRtpPipeline` component now owns the serial
Annex-B-to-RTP-to-suite-5 path and reports each encrypted RTP packet to an
injected sink callback. It converts encoder 100-ns timestamps to the RTP
90-kHz clock, and treats a partial sink failure as terminal because RTP
sequence state has already advanced for that access unit. The harness sink
decrypts each packet, verifies its metadata, and wraps it in a synthetic
IPv6/UDP Ethernet frame and one NCM16 NTB. All addresses, ports, keys and NCM
limits in that harness are synthetic; the callback still only stores and
checks data in memory. There is no USB write, native Rapport admission, or
iPad-verified media parameter in this path.

`NcmNtb16.h` now provides a bounded in-memory NCM 1.0 NTB16 encoder for
CRC-free Ethernet datagrams and a parser for input limits from the 28-byte
GET_NTB_PARAMETERS reply plus the values accepted by NCM setup. The encoder
validates negotiated OUT size, divisor,
remainder, NDP alignment, frame size and datagram count before building an
NTH16/NDP16 block. Its decoder validates one completed NTB atomically, rejects
overlap and malformed terminators, and accepts a zero block length only when
the USB completion reports a proven short packet. Its receiver reassembles
explicit-length NTBs across bulk reads, extracts consecutive NTBs from one
completion, and becomes terminal on truncation or malformed data until reset.
`Ipv6UdpEthernet.h` can wrap an opaque payload in an
Ethernet/IPv6/UDP frame from explicit caller-supplied addresses, MACs, ports,
and hop limit, including the IPv6 pseudo-header checksum. The harness checks
the checksum and header fields, then carries a synthetic IPv6/UDP Ethernet
frame in an NCM NTB16 with exact offsets and alignment. The same helpers wrap
each encrypted RTP packet produced by the test pipeline. Neither helper
performs discovery, session negotiation, driver IO, nor USB writes; real
negotiated endpoints and media parameters are still required.

`Ipv6TcpEthernet.h` adds bounded Ethernet/IPv6/TCP segment construction and
parsing for the native C++ path. It pins inbound packets to the previously
verified MAC/IP/port tuple, rejects IPv6 extension headers and fragments, and
checks the TCP pseudo-header checksum before exposing sequence, flags, options
and payload. Synthetic regressions build a SYN and a payload-bearing reply,
then reject checksum corruption and a mismatched peer MAC. This is only packet
framing. `Ipv6TcpRequestStream.h` now adds a bounded one-shot TCP request and
response state machine: SYN/MSS negotiation, sequence and ACK checks, request
segmentation by the peer window/MSS, bounded response collection, FIN handling,
and up to four caller-timed retransmissions. `FrameSent` commits state only
after the caller confirms a successful USB write. Its regression exercises a
synthetic handshake, request, reply, ACK and retry limit. The caller still has
to pump these frames through a live `DiagnosticNcmBulkChannel` and supply the
retransmission timer; USB-session ownership is not yet integrated into a
Sidecar caller, and this is not a general TCP stack. No iPad traffic,
Companion authentication, or Sidecar session was verified by these tests.

`NcmIpv6TcpRequestStream.h` now composes the stream with the existing NTB16
receiver and encoder. The owner supplies each USB bulk-IN completion and sends
the returned NTB over bulk OUT, then reports successful writes back to the
adapter. A synthetic end-to-end-in-memory regression carries SYN, request,
reply and ACK through actual NTB16 encode/decode, then appends an M3-shaped
message on the still-open TCP connection. This makes the byte-stream layer
usable for the multi-message Pair-Verify exchange. It does not frame or
authenticate Pair-Verify itself; the application still needs to select and
configure the device, pump bulk transfers through the stream and schedule TCP
retries.

`DiagnosticNcmBulkChannel.h` now supplies the user-mode USB boundary for the
diagnostic whole-device driver. It opens exactly one published device
interface, verifies iPad VID/PID, configuration 5, the selected active NTB16
CRC-off NCM function, negotiated IN/OUT limits and bulk-pipe packet sizes. It
then exposes bounded NTB OUT writes and one raw IN completion at a time,
including only the driver's proven short-packet flag, so the TCP/NCM stream
adapter can consume the exact transfer bytes. Its `WriteNtbCallback` adapter
also lets `NativeSidecarAvcNcmSession` use the open channel directly as its
NCM output callback. It refuses to switch device mode,
select configuration, or start/stop NCM; setup and restoration remain the
explicit driver's operator workflow. The header compiles into the Release test
target, but this desktop session lacks access to the diagnostic device
interface, so no live transfer was run. `Ipv6Icmpv6Ethernet.h` and
`NcmIpv6DadMdns.h` now adds random local link identity generation, a DAD probe,
a system-RNG randomized 0–1 second delay before the probe (unbiased bounded
rejection sampling), a one-second
duplicate-address gate, and an mDNS query emitted only after a successful DAD
interval. `NcmIpv6MdnsDiscovery.h` parses bounded DNS-SD answers
into unauthenticated service candidates. `NcmIpv6DiscoverySession.h` now
composes the framing and state machine across fragmented/coalesced NCM bulk-IN
completions, and `NativeNcmDiscoveryPump.h` pumps it through an already-open
NCM channel, respecting the channel timeout envelope. `NcmBulkChannel.h` holds
the transport-neutral bulk-read result and interface implemented by the
diagnostic adapter; shared protocol pumps and AVC reception consume that
contract. This factoring does not add a production WinUSB backend: the current
adapter still depends on the diagnostic whole-device driver. The
standalone `OpenSidecarNativeProbe.exe --ncm4|--ncm2 [seconds]` opens only an
already-bound, configured NCM function; it does not bind the driver or change
USB mode/configuration. Synthetic tests cover NCM framing, the DAD deadline,
duplicate detection, IPv6/UDP/ICMPv6 checksums and the full
PTR/SRV/TXT/AAAA candidate join. Build the bounded console probe with
`scripts/build-native-probe.ps1 -Configuration Release`. No live transfer has
run through this new C++ pump yet. On a Companion Link candidate with a
link-local AAAA record, the pump now sends an NDP solicitation and continues
reading NCM frames until the matching solicited advertisement arrives or the
bounded observation period expires. It reports the peer IPv6 address, MAC and
Companion port only as unauthenticated routing metadata. Synthetic coverage
checks that the discovery session remains readable after the DNS-SD candidate
is found and exposes later Ethernet frames to the NDP resolver. The next
transport step now opens a bounded TCP connection to that tuple and reports
`companion_tcp_connected` only after a valid SYN-ACK and successful ACK write.
The report retains the connected TCP/NCM stream so the same channel owner can
continue directly into Pair-Setup or Pair-Verify. Discovery sends no
application payload. The live TCP handshake remains unverified because the
diagnostic interface is unavailable. The operator-provided PIN boundary
remains explicit.

The probe also resolves the iPad's `_remoted._tcp` route over that same raw
NCM link. `--remoted-connect-ncm4|--remoted-connect-ncm2 [seconds 5..30]`
performs a transport-only TCP active open to the freshly discovered endpoint;
it sends no application payload and reports authentication and Sidecar
admission as false. This is a diagnostic reachability step, not RemoteDisplay
Pair-Verify or session admission. The current Windows machine has no diagnostic
NCM interface, so this live handshake has not yet been exercised.

The NCM mDNS query also collects `_rdlink._tcp` candidates. The native probe
resolves a link-local RDLink neighbor with NDP and prints numeric address and port,
while omitting device instance names and TXT values. This reports neighbor reachability
only; it sends no RDLink TCP SYN or application bytes. Companion TCP setup remains
independent. `NativeNcmTcpActiveOpen.h` now supplies a bounded, reusable
active-open pump that retains the established duplex stream for later
Pair-Verify and Rapport. Its shared-flow overload feeds each bulk-IN transfer
to an existing authenticated flow during the TCP handshake and preserves
partial NCM input state. The opt-in `--rdlink-verify-ncm4|--rdlink-verify-ncm2`
probe now verifies Companion Link first, then keeps it active while opening
RDLink and running a second Pair-Verify with the same trusted credential. It
requires both neighbors to resolve during discovery and stops before claiming
Sidecar admission or video. The dual-flow Pair-Verify pump is covered by a
focused regression for CLink response writes and RDLink verification. Media
startup still requires the Network.framework path client UUID; it is distinct
from `_streamID` and the Companion session counter, and its peer-visible source
is unresolved. Test evidence and remaining integration limits are recorded in
[`native-windows-rdlink-active-open-20261021.md`](../../research/native-windows-rdlink-active-open-20261021.md).

This client/client probe is diagnostic only and does not reproduce the
observed native Mac initiation roles. The current Mac Sidecar trace records
Companion Link server-role Pair-Verify, followed by an outbound RDLink
client-role Pair-Verify. Windows has a passive NCM Companion Pair-Verify server
and can send `_sessionStart` over its retained verified flow, but local
Companion service activation and Windows sources for `rpMac`, `rpHN`, `rpHA`,
and `rpHI` remain unresolved. Current-Mac `rapportd` analysis has traced the
host producer: `rpHA`/`rpHI` depend on a HomeKit pairing identity, while
Windows Pair-Setup supplies only its Companion Ed25519 identity and `altIRK`.
The TXT builder can derive these fields when a profile explicitly supplies
`homeKitLongTermPublicKey` (32-byte public LTPK),
`bluetoothRotatingIdentifier` (six bytes), and `homeKitHostUniqueId` (six
bytes); all three must be present. It derives the HomeKit IRK and rotating key
with the source-observed HKDF-SHA512 labels, computes `rpHA`, and encrypts the
stable host ID for `rpHI` using the advertisement's `rpHN` as the nonce suffix.
These values must come from the Windows host's own valid HomeKit identity and
current Bluetooth/discovery state. The implementation does not read Apple
credentials or substitute Pair-Setup `altIRK`, and current Windows inputs have
not been established. The synthetic fixture is wire-format coverage only,
not a production identity. A result from
`--rdlink-verify` does not validate that host-role path.

`NativeNcmDiscoveryReport` also retains the randomized local MAC/IPv6 identity
and the negotiated IN/OUT NTB limits created for that discovery run. A follow-on
control or media session can therefore reuse the exact NCM interface context
instead of generating a second identity that the iPad has not observed.
`DiagnosticNcmBulkChannel::WriteNtb` now serializes all bulk-OUT writers and
rewrites each validated NTH16 sequence through one per-interface counter. This
keeps independently encoded Companion TCP and RTP/media blocks unique on the
same USB function, including 16-bit wraparound.

`NcmIpv6CompanionLinkAdvertiser.h` builds a raw NCM mDNS response for the
caller-supplied Companion Link TXT profile and exact local IPv6 address and
listener port. It handles service enumeration, normal multicast PTR queries,
and QU unicast queries, then wraps the response in IPv6/UDP and NCM NTB16.
Its synthetic regression confirms that the existing DNS-SD parser resolves the
advertised endpoint and TXT keys. The helper does not source the unresolved
identity fields, run a receive loop, open the TCP listener, or prove the iPad
accepts the service. `RunNativeNcmCompanionLinkServer` now pumps raw NCM
input while the passive listener is pending, answers valid Companion Link
mDNS queries, emits the TCP SYN-ACK on the same NCM channel, and continues the
accepted stream into server-role Pair-Verify. It requires the advertiser,
listener, and NCM output limits to describe the same endpoint, and requires a
10-second total budget so at least five seconds remain for Pair-Verify after a
fast accept. An in-memory NCM regression confirms the mDNS answer and SYN-ACK,
completes the three-way handshake, and reaches the server verifier's
credential-readiness gate. The fixture intentionally has no enrolled verifier
and stops there; hardware behavior and the provenance of the advertised
identity fields remain unverified.

`OpenSidecarNativeProbe --companion-host-ncm4|ncm2` composes this path with a
trusted DPAPI credential and required caller-sourced host profile. After
server-role Pair-Verify it sends `_sessionStart` and `_systemInfo` on the same
TCP/NCM flow, using a separate `native-self-info.json` containing `name`, `mac`,
and optional `wifiMAC`; the verified auth-8 session inserts `_sigRP`. Without
the optional NWPath profile it waits for an iPad-originated request, validates
an inbound `_streamStart`, validates its peer media route against the accepted
NCM/TCP tuple, and returns an authenticated type-3 response with a fresh key.
After a successful response it keeps reading the same NCM interface for the
remaining host window, services the Rapport control stream, and counts
reverse-route encrypted RTP v2 packets. It validates only the visible fixed
header; CSRC, extension, and padding details may be opaque under media
encryption. The `inbound_video_rtp_bytes_after_base_header` counter therefore
means bytes after the 12-byte base header, not plaintext payload. Packet bytes
are never retained or decrypted by this monitor. These counts help distinguish
a missing media flow from a later suite-5/session-UUID failure, but do not
establish Sidecar admission or a decoded frame. The receiver still requires the
peer-correlated native session UUID before media decryption.
With that profile, it first resolves one RDLink
candidate on the same NCM link, reuses the DAD-checked local identity for the
CLink server, then opens RDLink as a client after CLink `_sessionStart` and
`_systemInfo`. It requires auth-type-8 Pair-Verify on both flows to verify the
same peer ID and signing key, then builds a `NativeNcmSidecarLinkHandoff`
containing the correlated CLink session and exact NCM-resolved RDLink route
before sending type-3 `_streamStart` on RDLink;
the CLink flow continues to be pumped during RDLink TCP, Pair-Verify, and
Rapport activity. This mode requires at least 15 seconds to reserve discovery
and host-session time. It reports endpoint negotiation only: the stream key is
cleared, and the native media UUID/RTP listener/admission path still prevents
video startup. `OpenSidecarLiveAvcTest --companion-host-self-test` isolates and
passes the TXT, advertiser, TCP accept, and Pair-Verify gate regressions without
running unrelated socket/Pair-Setup tests.

`NativeSidecarAttachmentSupervisor` is the first production-host lifecycle
component: it retains one joinable worker per device-instance generation,
signals cancellation and joins before replacing/removing a worker, and ignores
stale removal notifications. `OpenSidecarLiveAvcTest
--attachment-supervisor-self-test` exercises arrival, duplicate/stale events,
stop/join, and replacement without querying or opening USB hardware. The
supervisor is wired by `NativeSidecarDeviceHost`: its manager thread registers
notifications before taking the initial snapshot, resolves present interface
paths to Apple parent IDs, records registered interface-number path candidates,
and reconciles the complete present set after every notification. For each
parent, it reads the active config-5 CDC Union map through the standard
parent-hub descriptor path and joins each function to exactly one registered
control/data path under the same parent and ContainerId. It starts a worker
only when exactly one supported NCM function is joined; multiple eligible
functions remain ambiguous and keep the worker closed. The worker receives
the exact joined pair and descriptor metadata plus a borrowed cancellation
event. The supervisor initializes COM as MTA
for each callback thread and balances that initialization when the worker
returns. `Query` reports scan errors, pair state, generation, and live worker
completion state. The callback/manager do not open USB; the worker owns that
responsibility. Its contract is a persistent
attachment loop with bounded retry and prompt cancellation. Hardware-free
pair/generation and notification decoding regressions run under
`--native-device-monitor-self-test`.

The manager's status snapshot also reports whether both SetupAPI passes in the
non-atomic reconciliation completed for paths registered under the OpenSidecar
NCM interface GUID, and whether those paths carry MI_02, MI_03, MI_04, or MI_05
hardware-ID shapes under each Apple parent. A complete empty inventory means
no present path was found for this registered GUID in that reconciliation; it
does not mean Windows has no matching PDO, that the device is not in another
USB mode, or that another interface class is absent. The MI_02/MI_03/MI_04/MI_05
fields are literal interface-number observations, not control/data roles or
pair-selection policy. The production selector uses the full CDC Union
relation and exact PnP join; this status inventory neither opens interfaces
nor sends USB/NCM requests. Probe status prints a local ordinal
instead of the parent instance identifier, and marks retained registered-path
fields stale when the latest SetupAPI inventory did not complete. A separate
reconciliation error may describe a later worker transition failure.

The bounded IPv6 DAD and NCM discovery pumps accept the same borrowed stop
event. They check it before their first channel write, during the DAD wait, and
around each bounded input read, returning an explicit `Cancelled` result. The
`--native-ncm-startup-cancellation-self-test` verifies both pre-cancelled
no-I/O behavior and cancellation while DAD/discovery waits on a synthetic
channel read. The authenticated Rapport request pump also accepts the same
borrowed event, checking before writes and after its bounded reads; the
`--native-device-monitor-self-test` fixture verifies cancellation before any
I/O and while a synthetic read is in progress.

`NativeSidecarDeviceMonitor` wraps Configuration Manager's
`CM_Register_Notification` for the WinUSB NCM interface class. Its callback
only validates and copies the symbolic link into a bounded queue; queue
overflow or allocation failure collapses to a `RescanRequired` event. The
`NativeSidecarDeviceHost` manager registers first, enumerates current links,
then treats every callback as a request to reconcile that complete present
set. A removal matching either path of an active pair invalidates that worker
even if the same symbolic path is already present again, so path reuse cannot
preserve the previous attachment generation. If queue overflow loses the
removal history, the host restarts workers after the fresh scan. This also
retries failed SetupAPI scans. Its Windows notification loop is connected to
the attachment supervisor, but a production protocol worker has not yet been
supplied.

During reconciliation, the host also registers an exact Configuration Manager
device-instance watcher for each Apple parent found in the current NCM-interface
inventory, before descriptor discovery or worker startup. A parent-removal event
invalidates that parent worker even if a fresh scan has already found matching
interface paths again. Watch registration failure is reported and prevents a
new worker from starting without parent-removal coverage. Watchers are added,
removed and queried only on the serialized manager thread; interface events
remain the startup/race fallback. These PnP notifications improve attachment
generation freshness but are not physical identity proof or an absolute epoch
if Windows loses both notification streams.

The legacy WinUSB discovery API retains measured MI_02/03 and MI_04/05 helpers
for diagnostic callers. The production manager instead uses
`DiscoverJoinedCandidatesForDevice`, which returns config-5 candidates joined
from parent-hub descriptors and exact parent/ContainerId-scoped PnP paths. The
manager fails closed when it sees zero or multiple joined NCM functions. Before
opening either path, the session repeats the complete joined snapshot and
requires the same unique paths and descriptor metadata.

For a USB composite function PDO, `usbccgp` can return a function-specific
partial configuration descriptor to the function driver rather than the full
device configuration. `WinUsbNcmControlNegotiator` therefore accepts either
the complete six-interface configuration used by the diagnostic owner or a
strict one/two-interface NCM control-function descriptor containing the CDC
Union, NCM functional, and Ethernet descriptors. This parser change does not
create or bind NCM PDOs; the production split-PDO path requires the complete
active config-5 parent-hub descriptor and does not infer a Union relationship
from a partial WinUSB projection. See Microsoft's [composite
configuration selection](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/how-to-select-a-configuration-for-a-usb-device)
documentation for the function-specific descriptor behavior.

The session worker now has a backend-parameterized implementation,
`NativeSidecarDeviceWorkerImpl<Channel>`, while the existing
`NativeSidecarDeviceWorker` name remains an alias for the split-PDO
`WinUsbNcmSession` path. Its `RunGroupedFunctionPreflight` overload accepts one
caller-supplied `WinUsbNcmUnionFunctionSessionConfig`, validates the parent and
ContainerId scope before opening, binds host credentials to that parent, and
uses the same authenticated-session worker after NCM metadata validates. This
remains a grouped-PDO adapter seam: `NativeSidecarDeviceHost` production
discovery uses descriptor-derived split-PDO pairs. No callback-created PDO
discovery, INF, callback implementation, or grouped production route is
present. `WinUsbNcmUnionFunctionSession::InspectCandidate`
opens and initializes WinUSB, so it is not passive inventory; `Open` sends NCM
control requests and selects data alternate 1. Use neither outside the owning,
authorized attachment lifecycle with cleanup/restore handling.

`NativeSidecarDeviceWorker` now
provides a per-attachment preflight operation: it requires an initialized MTA,
validates the exact discovered pair, loads host configuration bound to that
Apple parent ID, initializes the DPAPI credentials, then opens the exact pair
through `WinUsbNcmSession::OpenDiscoveredPair`. It closes the channel on
cancellation or failure and reports the last stage and native error. The same
worker can continue to Companion Link admission with `RunAutomaticCompanionAdmission`:
it completes IPv6 DAD, derives the host name/port/sequences using
`NativeSidecarAdmissionBootstrap`, and starts the CLink server on the same
attachment and cancellation handle. After admission, `RunRapportControl` can
continue `_sessionStart` and `_systemInfo` over that same authenticated session
and NCM channel. The worker reports `RapportControl` and `ControlVerified`
separately, and this stage takes no media identifier. The opt-in
`--winusb-ncm-watch-route` mode now composes preflight, RDLink discovery,
Companion admission, Rapport control, authenticated RDLink Pair-Verify, and
type-3 route negotiation on the same attachment callback. It accepts a
schema-checked caller stream profile for route diagnostics, retries classified
transport failures with a fresh worker using a repeating three-attempt cycle
and bounded 500/1000/2000 ms delays until cancellation. Authentication,
configuration, protocol-integrity, and local setup failures terminate the
worker rather than retrying. It reports route readiness separately
from media readiness. It does not start Sidecar media because a peer-correlated
media UUID and production media-start identity are still unresolved. The
preflight-only `--winusb-ncm-watch-preflight` and admission-only
`--winusb-ncm-watch-admission` modes remain available; all watcher modes stop
workers on Ctrl+C. The one-shot `--winusb-companion-host-ncm4` route remains
separate; its opt-in pointer variant is
`--winusb-companion-host-pointer-ncm4` (or `-PointerInput` in
`scripts/run-winusb-native-host.ps1`). The launcher remains diagnostics-only
unless that switch is explicitly supplied, and pointer mode cannot be combined
with `-RouteWatch`.

The borrowed attachment cancellation event now reaches the authenticated
control and route coordinators. The stream-start-alongside pump checks it before
starting, while advancing protocol writes, and between bounded reads; TCP
active-open reports a distinct `Cancelled` result and checks before starting
and on each read cycle. Synchronous WinUSB writes still cannot be interrupted
mid-call, so detach latency remains bounded by the transport write timeout.

The companion-host probe also accepts an optional final
`--diagnostic-unverified-media-uuid=<uuid>` argument after the NWPath profile.
When supplied, a valid correlated type-3 response and exact peer route
initialize the diagnostic AVC sender with the response's stream key and the
measured `rtpPayloadType`/`rtpMaxPacketSize` profile. The CLI value is explicitly
unverified: it is not proven to belong to this native media session and is never
inferred from a stream ID or Companion counters. The bridge uses the existing
UMDF-restricted AVC named pipe and writes encrypted RTP through the authenticated
NCM channel. The pipe bridge runs on a worker while the session thread continues
to read NCM input into both authenticated CLink and RDLink TCP/Rapport sessions,
process acknowledgements, and serialize bulk-OUT NTB sequence assignment.
Inbound Rapport requests remain queued on their owning session for
application-specific handling; this diagnostic continuation does not claim
every request type is serviced. The control pump is bounded by the host-session
deadline and cancels the bridge worker on timeout or transport failure. It
reports input/output counts and maximum queued Rapport requests separately for
each flow, with `sidecar_admitted` and `video_verified` false, so working
admission and visible video remain unproven.

`OpenSidecarNativeProbe --rdlink-streamstart-ncm4|ncm2` extends the existing
two-link credential diagnostic: after both Pair-Verify flows succeed, it sends
the caller-profiled type-3 `_streamStart` on the authenticated RDLink flow,
validates the correlated response, and checks the returned media endpoint
against the active NCM route. The Companion flow continues to be pumped during
RDLink `_streamStart`. Its optional final argument must be explicitly marked
`--diagnostic-unverified-media-uuid=<uuid>` to enable the diagnostic media
runtime after Pair-Verify, a complete correlated type-3 response, and exact
peer-address/MAC route matching. The CLI UUID is unverified and is not proven
to belong to that authenticated peer/session; it is never inferred from
`streamID` or Companion counters. The marker prevents a bare diagnostic value
from being mistaken for a production-correlated identity. Media mode also requires `rtpPayloadType` and
`rtpMaxPacketSize` in the stream profile, obtained from a measured media profile.
The runtime retains the stream key only while initializing the suite-5 sender,
then serves the driver's UMDF-restricted AVC named pipe and emits encrypted RTP
over the existing NCM channel. It reports access units sent separately and
keeps `sidecar_admitted` and `video_verified` false; a running bridge is not
evidence of admission or displayed video. Without the optional UUID, this
remains a client/client negotiation diagnostic. The profile-enabled
Companion-host path remains the separate server/client role sequence.
The probe prints a diagnostic-only warning and reports
`diagnostic_media_uuid_unverified` in its result when this path is enabled.
The process returns failure if authentication fails, a requested stream-start
or peer-route check fails, or the optional media runtime cannot initialize or
run its input bridge; exit success accounts for requested steps only and does
not assert Sidecar admission or visible video.

`CompanionNcmPairVerify.h` composes that transport with
`CompanionPairVerifyClient` and the incremental Rapport frame decoder. The
caller supplies an initialized client with its local signing identity and
trusted peer key, then advances the exchange after each completed bulk write.
Both Pair-Setup and Pair-Verify coordinators can now start on an already
established TCP stream, so a caller can preserve the NCM/TCP owner across the
discovery-to-authentication transition.
After M4 it can keep the same TCP/NCM link open, add the auth-type-8
`_sigRP` to a caller-sourced `_systemInfo` body, encrypt a Rapport request,
decrypt the response and correlate its xid. Further requests can reuse that
same AEAD stream and its nonce counters; the type-3 `_streamStart` body builder
feeds this path. The generic bounded OPACK codec supports the string-keyed
maps and values used by the current native request profile. An end-to-end
regression routes M1, M2, M3, M4, `_systemInfo` and type-3 request/response
frames through in-memory TCP and NTB16 packets, and checks the inserted
identity proof, directional encryption and xid matches using test keys.
It then passes the correlated synthetic type-3 response into
`NativeSidecarAvcNcmSession`, sends a synthetic SPS/PPS/IDR access unit, and
checks all three encrypted RTP datagrams inside IPv6/UDP NCM blocks, including
NTB sequence rollover. This validates the host-side auth-to-media composition
with fixtures; it does not authenticate or start a session on an iPad.
The session also ports the observed unsigned 32-bit XID increment rule,
including skipping zero on wrap; a seeded prior value is available when the
native counter is learned from an earlier state.
This verifies C++ state/wire composition only; the request bodies and peer are
synthetic, and real USB I/O, legitimate enrollment, Sidecar admission and iPad
acceptance remain unverified. Failed transport or protocol transitions cancel
Pair-Verify and clear the session outputs.
`--native-media-route-self-test` runs the focused route-to-NCM composition
regression without entering the loopback socket fixtures.

`Ipv6TcpPassiveOpen.h` and `NcmIpv6TcpPassiveOpen.h` add the server-side
transport needed by the observed CLink Pair-Verify role. They accept one
explicitly configured local IPv6/TCP endpoint, validate the SYN checksum and
three-way sequence/acknowledgment state, encode the SYN-ACK in NCM, and transfer
the same NCM reassembler/output sequence into an established duplex stream.
`RunNativeCompanionPairVerifyServer` then waits on that accepted flow and drives
the pinned-credential Pair-Verify server role while retaining the stream and
session in caller-owned `NativeCompanionPairVerifyServerSession` state for
subsequent Rapport work. Tests cover checksum rejection,
passive handshake, NCM sequence continuation, and adapter handoff. Address
assignment, DAD/NDP, service advertisement and TXT data, endpoint selection,
credential enrollment, and live iPad acceptance remain caller-owned and
unverified; the port and identity must be learned from valid runtime sources.

`SodiumEd25519.{h,cpp}` provides the production callback implementation using
the pinned libsodium 1.0.22 source in `external/libsodium`. It imports only a
32-byte seed, derives and checks the enrolled public key, requires the private
key page to be locked, zeroes and unlocks it when the signer callback lifetime
ends, and verifies peer signatures against the caller's already trusted key.
The self-test checks RFC 8032's empty-message vector and rejects a changed
signature. `scripts/build-libsodium.ps1` builds the static x64 dependency; the
live test build script invokes it automatically. `CompanionCredentialLoader`
reads one explicitly selected, same-user DPAPI enrollment result and refuses
records with another USB binding/protocol, incomplete M6 trust flags, the
wrong auth type/category, malformed proof TLV, or a host key pair mismatch.
It initializes Pair-Verify as Companion auth type 8 in either role only after
those checks. The server-role loader signs as the enrolled Windows host and
verifies only the peer identifier and public key already established by M6;
it does not accept a key supplied by an incoming M3. Its credential regression
loads a generated verified record into both roles and completes a synthetic
server/client Pair-Verify transcript with matching directional keys.
The caller must derive the expected binding from the currently enumerated USB
serial and initialize Windows Runtime on its calling thread; the loader does
not select devices or treat the RemotePairing namespace as Companion trust.
Its DPAPI fixture self-test uses RFC test keys and proves parser/guard wiring
only, not an iPad enrollment or authenticated session.

`RapportFraming.h` provides the bounded TCP frame decoder recovered from the
iPadOS 18.7.8 static trace: one tag byte plus a 24-bit big-endian body length.
It reassembles fragmented reads and emits coalesced complete frames, leaving
tags and encryption to the caller. The C++ regression covers partial
headers/bodies, coalescing, oversized frames and buffer-limit reset. This only
recreates framing; it does not establish Rapport keys or authenticate a peer.

The type-3 Sidecar media path has an explicit key-context entry point:
`AvcRtpPipeline::InitializeForSidecarSession` accepts the 32-byte `streamKey`
and the session UUID bytes, appends the first 14 UUID bytes, then derives the
suite-5 AES-256 key and salt. This 46-byte construction follows the exact
Continuity Capture and AVConference traces in
`research/ipad18-continuitycapture-cipherkey-trace-20261014.md`. It is ready to
consume verified negotiated values, but the project has not yet received an
accepted Sidecar stream key or session UUID from a live iPad session.
`BuildSidecarMediaKey` rejects an all-zero UUID and clears its output on
failure. This catches an unset input only; it does not authenticate the UUID
or establish same-session peer correlation.
The suite-5 cipher wipes its retained session salt when the cipher is destroyed;
the AES key object is wiped after its BCrypt key handle is released.

For native application integration, the byte-taking media-session overloads
accept UUID bytes in `NSUUID getUUIDBytes:` order; the UUID-text overload
strictly parses into that same representation. Do not copy the raw memory of a
Windows `GUID`. The UUID must come from the same authenticated native session;
these overloads do not establish its provenance or peer correlation.
`RunNativeUdpNwPathStreamStart` sends the recovered
type-3 request on the already authenticated Rapport TCP session and returns the
peer endpoint/key only after parsing the correlated response. Then
`NativeSidecarAvcNcmSession` joins those values with the measured local NCM
interface, initializes the AVC/RTP suite-5 sender, and writes each encrypted
RTP packet through a caller-owned NCM bulk-write callback. Keep the native
session UUID, endpoint, local addresses/MAC, negotiated NCM limits, packetizer
profile, and callback context tied to the same live session/interface.
The parsed response owns its stream key and securely clears it when reset,
replaced, moved from, or destroyed. Once the type-3 parser copies the key, the
authenticated Rapport session also wipes the key bytes retained in its decoded
`_c` response while preserving the XID and other routing metadata. Callers
should keep the parsed key's lifetime no longer than media-session setup
requires. The receive loop also uses a scoped wipe for temporary response
envelopes, including unmatched or rejected responses; request-side ephemeral
public keys remain available to the type-2 handshake.

The iPad-originated type-3 server direction is also modeled by
`QueueNativeUdpNwPathStreamStartResponse` and
`NativeSidecarAvcNcmSession::InitializeAsResponder`: the response endpoint/key
are Windows-local, while the request endpoint is the media destination. The
API requires the same fresh key to be placed in the encrypted Rapport response
and used by the media pipeline. Neither direction has been accepted by a live
iPad session; the active control route and media transport still require
authenticated hardware validation.

`NativeSidecarLiveAvcSender` connects `LiveAvcEncoder` to that initialized
media session. It copies borrowed Annex-B access units into a bounded queue;
a worker thread performs packetization, encryption and NCM writes so USB
latency does not hold the encoder callback. Queue overflow drops dependent
frames and requests an IDR before resuming. The sender borrows the media
session, so its NCM callback context must remain valid until `End()` completes.
The regression exercises its worker through synthetic AVC, RTP, IPv6/UDP and
NCM output, including sequence rollover, and confirms it refuses to start
without a ready session. This is in-memory output only; it does not claim live
USB video.

`AvcAccessUnitIpc.h` defines a version-1, bounded byte-stream record for the
separate IddCx encoder and native sender processes: sequence, HNS timestamp,
IDR flag, and up to 8 MiB of Annex-B data. Its synchronous read/write helpers
handle partial byte-stream transfers and reject malformed headers, oversize
units, invalid Annex-B prefixes, and sequence gaps. `AvcAccessUnitIpcStreamWriter`
matches the encoder's access-unit callback signature;
`NativeSidecarAvcIpcPump` forwards each record into an already-ready native
media session. The synthetic native media-route regression exercises that full
local-pipe-to-NCM path. `AvcAccessUnitNamedPipe.h` adds a local-only named-pipe
endpoint: the server rejects remote clients, grants writes to the UMDF service
SID, and checks the connected process token and `WUDFHost.exe` image; the driver
side owns the framed writer. The focused security regression passes in this
restricted test environment because its client is denied by the pipe ACL before
server-side identity inspection. The driver keeps diagnostic frame monitoring
active while the server is absent and retries during active presentation. When
the pipe appears it switches to AVC capture; a broken pipe is retried from the
encoder callback and requests a fresh IDR after reconnection. The wrapper also
compiles in the driver-independent AVC consumer test project, whose synthetic
D3D-to-AVC resolution-change regression passes. A complete UMDF build and
authenticated pipe reconnection remain unverified. Creating the server from
an authenticated, ready native session remains production integration work.
The native runtime owns a manual-reset stop event and exposes
`RequestInputBridgeStop()` for its session owner. Since the server uses
synchronous pipe I/O, the owner signals stop, repeatedly calls
`CancelSynchronousIo` on the still-open bridge worker handle, and joins that
worker before destroying the runtime or its NCM writer context. The native
media-route regression covers both an already-requested stop and stopping
while the bridge is waiting for a UMDF pipe client.

`NativeSidecarAvcPlayback` supplies the receive-side counterpart: it binds an
already-open diagnostic NCM bulk-IN channel to the IPv6/UDP/RTP receiver and
Media Foundation decoder. The caller passes the authenticated session key and
ID, negotiated route and inbound NCM limits, decoder dimensions/rate, and an
NV12 callback, then polls `PumpOne`; timeout is reported as `S_FALSE`. It must
run on a COM-initialized owner thread and does not open USB, perform Sidecar
session admission, or present the frames to a window. Completed access units
retain their RTP timestamps through depacketization; playback converts the
standard AVC 90 kHz clock to Media Foundation 100-ns timestamps, including
32-bit timestamp wraparound.

Run the focused receive-side regressions with
`OpenSidecarLiveAvcTest.exe --avc-receive-self-test`. This checks timestamp
preservation alongside depacketization, suite-5 decryption/replay handling,
90 kHz-to-100 ns conversion including 32-bit RTP rollover, and NCM/IPv6/UDP
framing using synthetic packets; it does not verify Apple’s live receive
parameters.

`NativeAvcPreviewWindow` is a separate incoming-video target for decoded
frames. Create and pump it on the UI thread, then pass `FrameCallback()` to
`NativeSidecarAvcPlayback::Begin`; the callback converts NV12 to BGRA and
updates a letterboxed Win32 preview window. Its CPU conversion and hidden
window lifecycle are covered by `--avc-receive-self-test`; frame notifications
are coalesced so a slow UI cannot accumulate an unbounded posted-message queue,
and the helper pumps only its own window messages. Stop playback before
closing the preview so the callback cannot outlive its target. This does not
write to the IddCx source swap chain or prove live playback performance.

`NativeSidecarInputSink` is the Windows event endpoint for decoded Sidecar
input: it maps virtual-key transitions and normalized pointer coordinates to
the selected display in the Windows virtual desktop, injects them with
`SendInput`, tracks held state, and releases held keys/buttons on shutdown. It
also injects vertical and horizontal wheel deltas in Windows `MOUSEINPUT`
units; conversion from native Sidecar scroll values is still a separate,
unverified protocol step. Its `--input-map-self-test` validates translation
without injecting events.
`HidReportDescriptor` parses caller-supplied HID 1.11 descriptors and extracts
bounded Input fields by report ID, bit offset, usage, and signed logical value;
`--hid-report-self-test` covers the bounded SidecarHID request-record codec,
synthetic keyboard/mouse descriptors, and the
static iPadOS 18 SidecarHID multitouch descriptor. That descriptor validates
the parser against Apple's contact fields and 63-byte extension layout; it
does not establish the live HIDRelay packet format. The translator can decode
its two 5-bit contact indices, touch/in-range flags, and 15-bit X/Y values into
normalized contact records and dispatch them through Windows `InjectTouchInput`
with stable per-contact IDs and down/move/up transitions. The injectable sink
is ready for a decoded report source; this iPadOS 18 schema is not assumed to
match the attached device.
The implementation follows the item model in the [USB-IF HID 1.11
specification](https://www.usb.org/sites/default/files/hid1_11.pdf).
The iPad-side input arrives host-bound over the native type-2 `HIDRelay`
stream. `SidecarHidRequestRecord.h` separately parses the iPadOS
`HIDRequest(rawData:)` inner record shape recovered from `ContinuityDisplay`:
an eight-byte header, little-endian `wValue`/`wIndex`/payload length, and an
exactly sized payload. Its request discriminator follows the 14-case mapping
in the iPadOS binary and rejects the observed `0x0e` invalid sentinel. This
codec is not wired to HIDRelay input because the authenticated Rapport payload
has not yet been proven to produce this exact SidecarStream callback on the
live type-2 HIDRelay route.
Static tracing now proves that the Mac handler casts its callback object to
`[Int: Data]`, dispatches by integer case key, and passes case-4 Data through
the tag/length checks into its fixed 21-byte report. The Windows pump can
decode the matching OPACK integer-key/Data map. The SidecarStream `setHandler:`
block is also traced reading key `0`, requiring NSData, OPACK-decoding its
bytes, then passing the decoded object to the Mac app handler. Windows validates
the whole map as `[Int: Data]` before dispatching known cases and reports
content-free candidate counts; a synthetic authenticated-pump regression
covers both the raw stream body and a full Rapport `_c` event. The pump now
uses a single checked decoder for the verified SidecarStream body shape.
Rapport's decrypted `_c` to SidecarStream callback join and live peer
correlation remain unverified, so reports are not routed to
`NativeSidecarInputSink`. See
[`macos-sidecarstream-opack-callback-boundary-20261023.md`](../../research/macos-sidecarstream-opack-callback-boundary-20261023.md).
`ConsumeNativeSidecarHidRelayRapportEvent` now provides a narrow callback
adapter for that checked decode: it invokes a consumer only when the full
Rapport event contains a valid SidecarStream report map, returns `S_FALSE` for
unrelated events, and contains consumer exceptions at the boundary. The adapter
passes decoded report records only; it does not translate them to Windows
keyboard, pointer, touch, or pen events. A source-backed production translator
and live peer correlation are still required before connecting this callback
to the input sink.
The verified macOS x86_64 SidecarDisplayAgent also maps its 23-byte inner
Data case 6 to a Multitouch Rotation/Scale/Scroll processor. The Windows
`DecodeSidecarHidRelayGestureValues` helper reads the four verified UInt16
fields and applies the native constructor scales, including the paired-scroll
validity rule. It also exposes the exact sign-inverted Scroll lane inputs
before multiplication by the native context's two lane scales; those values
are not yet Windows wheel deltas. A separate state object tracks native begin/update/end phase
values independently for Rotation, Scale, and Scroll. These decoded events
are not yet translated into Windows gestures or injected. The case-6 report
callback, context processor, and event-composer call path are statically
traced; the decrypted HIDRelay message-to-report framing and case-4/5/7
child-event payload mappings remain unresolved. For case 4, the Windows
`DecodeSidecarHidRelayCase4FilterValues` helper now reproduces the verified
PointerFilter numeric transforms at offsets 1, 3, 6, 7, 8, and 19, including
the paired normalized values used with the Mac context rectangle. It does not
connect them to input injection. On the uncached Pen `+0x90` path, coordinates,
timestamp, and byte-5 bit-1 `isTouching` reach known parent-record fields;
INRANGE and final pressure/tilt/roll lanes remain unresolved. The case-4
result reaches a child-event adapter that appends selected values as
vendor-defined IOHID events. On the uncached Pen `+0x90` path, report bytes
11–18 are now proven to supply the child payload; other parent fields and
Windows input translation remain partially unresolved. The Mac filter accepts IOHID type 1 with integer
fields `0x10000=0xff00` and `0x10001=0x18`, then reads integer field `0x10003`
and data field `0x10004`. Windows does not yet have this in-process IOHID
event representation or a proven mapping from report bytes to its data.
The child adapter accepts only enum-like first-word values 1–7 and 25–27
(mask `0x0e0000fe`), reads a qword at child-data offset `0x0c`, and appends a
vendor-defined event. The full constructor path is now traced: timestamp is
the qword at input offset `0x0c`, usage page is `0xff11`, usage is `1`, version
is `0`, and options are `0`. Its data pointer and length come from the Swift
`Data` argument's inline, range, storage-backed, or empty representation.
PointerFilter coordinates, timestamp, flags, and click count are mapped into
the parent record on that same path; the final pressure/tilt/roll packed lanes
and Windows input translation remain unresolved.
For case 7, `DecodeSidecarHidRelayCase7ContextInputs` now preserves the exact
raw reads at byte offsets 10, 11, 12, 16, 20, 24, and 28 (UInt32 at offsets
12, 16, 20, 24, and 28). The Mac context calls `IOHIDEventCreateGenericGestureEvent`
with argument 5. Report byte 1 maps by priority (bits 0, 1, 2, 3, then 7) to
phase values 1, 2, 4, 8, and 128; no matching bit maps to 0. The context
appends a vendor-defined child with usage page `0xff00` and usage `0x11`, then
submits the gesture event through the virtual-service wrapper. Tests cover the
individual values and priority for multi-bit inputs. The child-data layout,
generic-gesture field semantics, and Windows equivalent are not yet identified,
so the raw decoder is not connected to input injection. Case 5's child-event mapping
also remains unresolved. Its case-tag path reaches the separate case-5
context processor and updates two optional context state lanes; Windows tests
the native 23-byte copy boundary, without inferring its child-event meaning.
The parser preserves the source length up to the 21-byte case-4 view limit.
The native filter still processes valid 19- and 20-byte reports; it skips only
the optional byte-19 read and passes the resulting zero-initialized value plus
a short-report predicate downstream. The Windows decoder keeps bytes 1, 3,
5-8 available at those lengths and marks byte 19 absent.
The case-4 decoder also names the recovered `PencilData` measurements:
touching comes from byte 5 bit 1, pressure is byte 6 divided by 255, tilt X/Y
are signed bytes 7/8 divided by 90, and optional roll is byte 19 divided by
360. The context-owned
`clickCount` is not synthesized from report bytes. Tests cover both tilt signs
and short reports without roll; these decoded values are not yet wired to
Windows pen injection.
The input endpoint is not connected to raw network input and does not yet
handle Touch Bar reports. It now also has a generic synthetic PT_PEN endpoint
using `CreateSyntheticPointerDevice`/`InjectSyntheticPointerInput`, with
pressure, rotation, tilt, pen-state flags, target-display coordinates and
release handling. These Win32 APIs are resolved at runtime for compatibility
with Windows versions where they are available. Case-4 PencilData has not
been wired to it: normalized tilt now has a bounded conversion to Windows
degrees, but the Apple-to-Windows axis orientation, pointer-coordinate
transform, report-to-generator selection and event dispatch are not resolved.

The full synthetic live-AVC harness now also forwards each encoder-produced
access unit through `NativeSidecarLiveAvcSender` and
`NativeSidecarAvcNcmSession`. It checks every resulting NCM block, IPv6/UDP
route and clear RTP header/sequence against the synthetic session profile.
These fixed stream keys, UUID, addresses and RTP parameters are test fixtures;
the run validates host-side composition only, not Apple negotiation or iPad
acceptance.

To exercise the actual attached, secondary OpenSidecar virtual display as the
capture source, run
`OpenSidecarLiveAvcTest.exe --native-desktop-to-ncm 5 30`. This captures only
that named virtual output and keeps the generated NCM packets in memory; it
does not read the primary desktop or write USB data. The same synthetic session
profile is used, so this remains a host integration diagnostic.
The sender's own Media Foundation callback can be tested independently of any
attached virtual display with
`OpenSidecarLiveAvcTest.exe --native-pattern-to-ncm 2 30`; this drives a
synthetic BGRA texture on D3D11 WARP through the CPU converter, software H.264
MFT, `NativeSidecarLiveAvcSender`, and `NativeSidecarAvcNcmSession`, then
validates the resulting NCM blocks. It also uses a synthetic session profile.

This composition does not create a RemoteDisplay session or prove the iPad
admitted it. The caller still needs a legitimately provisioned auth-type-8
Companion identity, an accepted native session/UUID from the RemoteDisplay
callback path, and runtime confirmation that the peer accepts this suite-5
packet format. No full Windows-origin session or displayed frame has been
verified on hardware.

`RapportOpackStreamStart.h` builds the recovered type-3 `_streamStart` request
body and optional endpoint/MAC/service fields. `RapportOpack.h` supplies the
bounded base Rapport envelope and codec; the type-3 regression compares every
byte with the Python reference serializer for the same deterministic request
and rejects invalid xid/MAC inputs. Request routing and peer authorization
remain separate checks.

The same header now builds the statically recovered type-2 `HIDRelay`
`_streamStart` body from `_streamID`, a 32-byte ephemeral Curve25519 public
key in `_streamKey`, `_streamType=2`, and numeric `_tf`. The matching private
key must remain in `RapportX25519KeyPair` for deriving the response PSK. The
Mac trace also exposes an optional fifth field but its name is unresolved, so
the builder omits it instead of guessing. The focused
`--rapport-opack-streamstart-self-test` round-trips those four fields through
OPACK and validates type-2 replies: response envelope type and XID, rejection
status, unique `_streamKey` and `_streamPort` fields, a 32-byte peer public key,
and a nonzero 16-bit port. `PrepareNativeRapportHidRelayStreamStart` sends the
request over an already authenticated `NativeRapportSocketSession`, parses the
correlated reply, derives the X25519 shared secret and Rapport stream PSK, and
clears its temporary shared-secret buffer. The caller must pass the same
ephemeral keypair whose public half is in the request. The response address is
still obtained from separate native peer metadata; this helper does not open
the returned data port or claim a stream is active. Accepted data transport,
directional stream setup, live HIDRelay report framing, and hardware projection
remain unverified.

For the Windows-host role, `ParseHidRelayStreamStartRequest` validates an
iPad-originated type-2 request, and
`PrepareNativeRapportSocketHidRelayStreamStartAcceptance` creates the server
ephemeral key, derives the PSK, and sends `_streamKey` plus the caller's
already-listening TCP port in the correlated response. The listener must be
ready before the response is sent. The caller retains the returned PSK for the
subsequent TCP stream; this helper does not accept or authenticate that TCP
connection. The focused regression covers known request/response fields,
duplicate and malformed values, X25519, and HKDF, but does not yet exercise the
full inbound socket exchange or live HIDRelay.

`NativeRapportRequestPump.h` now also exposes
`PrepareNativeHidRelayStreamStartAcceptance` for the authenticated NCM/Rapport
session: it validates an inbound type-2 request, generates the Windows
ephemeral key, derives the matching PSK, and queues the correlated response
with the listener's port. A synthetic NCM-session exchange verifies that the
peer-side X25519 derivation produces the same PSK and that malformed requests
are rejected without output. The `--companion-host-ncm4|ncm2` path now detects
an inbound type-2 request, creates the passive NCM/TCP listener before replying,
completes its handshake, and pumps the accepted encrypted stream alongside the
authenticated Rapport flow. Its JSON report includes accepted-flow state and
authenticated frame counts. Static Mac receive traces establish the callback
shape as Rapport `_c` -> SidecarStream key `0` Data -> nested OPACK
`[Int: Data]`; the Windows probe decodes that structure for diagnostics.
`HIDRelay` remains a candidate directional-key name, and a live event has not
been peer/session-correlated, so this path does not claim Sidecar admission or
displayed video.

`HidRelayEncryptedTcpStream.h` composes incremental four-byte Rapport framing,
the existing ChaCha20-Poly1305/AAD implementation, and role-specific directional
HKDF keys for an established TCP flow. The stream name is an explicit argument;
the focused synthetic test currently uses `HIDRelay` to verify client/server
key direction, fragmented TCP frame delivery, round-trip payloads, and rejection
of a tampered tag. That test does not establish that `HIDRelay` is the exact
native HKDF name or recover HIDRelay's decrypted message schema. A live TCP
accept path is now connected to the Companion-host probe, but it still lacks
the decoded HIDRelay message schema and application-level responses.

`NativeHidRelayTcpStream.h` connects the existing NCM passive-open result to
the encrypted codec. It initializes server-role keys after the three-way
handshake, drains received TCP bytes into decrypted messages, and encrypts
outgoing payloads into NCM NTBs. `RunNativeHidRelayTcpPumpAlongsideRapport`
offers a synchronous callback for each AEAD-authenticated message; callback
failure stops the pump and clears its encrypted stream state, and decrypted
bytes are cleared immediately after the callback returns. Message ownership
also clears plaintext on destruction or move replacement, including messages
left in a batch after an I/O or callback failure. The existing overload remains
diagnostics-only. Static Mac traces now ground the SidecarStream receive shape,
and the Windows probe decodes candidate report maps for content-free counts.
The explicit `--companion-host-pointer-ncm4|ncm2` and
`--winusb-companion-host-pointer-ncm4` modes can dispatch only
source-confirmed case-4 position as a button-free pointer move, after Companion
verification, HIDRelay stream acceptance, and selection of exactly one
attached, unrotated OpenSidecar display. The default host mode never injects
input. Click state, pen-versus-mouse selection, touch, release semantics,
display rotation, live projection, and media-session identity remain
unverified.

The native probe now also reports
`inbound_hidrelay_hidrequest_record_candidates`: authenticated message
payloads that pass the iPad-side `HIDRequest(rawData:)` request-discriminator
and eight-byte header length checks. This is a content-free candidate count,
not confirmation that the payload is a HID request or that the record is the
HIDRelay wire schema.
`inbound_hidrelay_hidrequest_discriminant_mask` sets bit N when a candidate
maps to observed request enum discriminant N (0 through 13); it contains no
payload data.

Static call-site analysis of the preserved iPadOS 18.7.8 binary now traces
`TouchController` report construction through `DisplayHIDDevice` to
`SidecarStream.sendOPACK:completion:`. The `SidecarCore` implementation calls
`SidecarOPACKEncode` before forwarding the event through its Rapport stream.
This establishes an OPACK encoding step in the iPad touch-report send path.
Rapport serialization then wraps the event and OPACK-encodes that envelope,
which the native probe reflects in bounded top-level type counts
(`inbound_hidrelay_opack_*`) without retaining or logging payload values.

Follow-up bounded disassembly of `SidecarCore` resolves the iPad-side API
envelope: `-[SidecarStream sendOPACK:completion:]` OPACK-encodes the object,
then calls Rapport `sendEventID:event:options:completion:` with the stream
identifier as the event ID and a one-entry dictionary `{0: encoded NSData}`.
The matching `setHandler:` block reads key `0`, runs `SidecarOPACKDecode`, and
delivers the decoded object to the registered handler.

Follow-up disassembly of iPadOS 18.7.8 Rapport closes the serialization layer:
`RPConnection sendEncryptedEventID:event:options:completion:` constructs a
string-keyed event dictionary using `_c`, `_i`, `_t`, and `_x`, passes the
dictionary to `OPACKEncoderCreateData`, then passes that encoded NSData to the
encrypted-data method. The bounded callsite sets `_t` to `1` and `_x` to the
incremented connection transaction number; the earlier helper-produced `_c`
and `_i` values still need full register-lineage confirmation. The four-byte
frame header is AEAD associated data, so authenticated plaintext is the
OPACK-encoded Rapport event object. The native receive telemetry decodes that
event, extracts its `_c` body, and decodes the nested one-entry
`{0: Data(OPACK([Int: Data]))}` callback object. Hash-verified macOS 14.8.9
receive traces confirm that Rapport passes `_c` through `RPStreamSession` to
SidecarStream, whose handler reads key `0`, OPACK-decodes the Data, and delivers
the integer-keyed report map to SessionState. Windows reports decoded-map
counts, but has not peer/session-correlated a live event or routed a report to
input dispatch. The Mac-generated parent/child event-field mapping and Windows
input semantics also remain incomplete. Exact
static call-site bounds and remaining questions are recorded in
[`ipad18-rapport-encrypted-event-data-boundary-20261023.md`](../../research/ipad18-rapport-encrypted-event-data-boundary-20261023.md).
The Mac receive and callback evidence is recorded in
[`macos-sidecarstream-rapport-receive-join-20261023.md`](../../research/macos-sidecarstream-rapport-receive-join-20261023.md)
and [`macos-sidecarstream-opack-callback-boundary-20261023.md`](../../research/macos-sidecarstream-opack-callback-boundary-20261023.md).
The earlier API-boundary findings remain in
[`windows-sidecar-hidrelay-envelope-update-20261022.md`](../../tools/macos-lab/windows-sidecar-hidrelay-envelope-update-20261022.md).
The probe's authenticated-pump JSON now separately counts strict case-4..7
report-shaped inner Data values under
`inbound_hidrelay_sidecar_event_report_shape_candidates`, with a case bitmask
in `inbound_hidrelay_sidecar_event_report_case_mask`. These counters describe
candidate bytes inside the decoded Rapport event's `_c` body; they do not prove
that the event belongs to the live HIDRelay input route and are not used for
input dispatch. The encrypted synthetic pump test covers direct and wrapped
report/pen-record shapes independently.

The native probe decodes the Rapport event and recognizes the strict one-entry
`{0: Data}` OPACK shape inside `_c`, then decodes the embedded `[Int: Data]`
report map with the bounded report parser. It retains and prints no payload
data. This remains diagnostic report decoding, not proof of live peer/session
association; decoded reports are not passed to the HID request parser or input
device.

`RapportAead.{h,cpp}` now wraps Windows CNG ChaCha20-Poly1305 for 32-byte
directional keys and 12-byte nonces. It validates the provider's supported
16-byte tag length, uses the four-byte Rapport header as AAD, appends/parses
the tag, and advances independent little-endian nonce counters after AEAD
attempts. The Windows build passes the RFC 8439 known-answer vector and a
synthetic encrypted-frame exchange, including counter recovery after a
rejected tag. `RapportKeyAgreement.{h,cpp}` keeps each generated X25519 private
key inside a CNG handle, exports only its public key, imports the peer public
key, and derives the stream PSK and role-specific HKDF-SHA512 keys. Its offline
regression verifies reciprocal CNG agreements and independent PSK/directional
key vectors. This does not establish Companion identity or Sidecar trust; those
must be proven before using any key material with a device.

`CompanionPairVerify.{h,cpp}` ports the bounded Pair-Verify TLV8 transcript,
M1/M3 OPACK framing, M2/M4 response handling, X25519/HKDF keys, encrypted M2/M3
proofs, and the auth-type-8 client identity-proof derivation. Ed25519 signing
and verification are injected callbacks, with a native libsodium implementation
available for correctly provisioned keys. The C++ transcript and NCM/TCP
composition regressions now use actual Ed25519 signatures from fixed test-only
RFC seeds; they verify local crypto and state composition, not an iPad identity
or Companion trust. The DPAPI loader is tested against a same-user protected
fixture, but no live Companion auth-type-8 enrollment exists on this host. A
real USB device owner and Sidecar admission remain to be integrated.

`CompanionPairSetup.{h,cpp}` builds the measured auth-type-8 Pair-Setup M1 and
M3 frames, validates the M2 salt/public challenge, decodes the M4 server proof,
and now composes a single-use M1→M2→M3→M4 SRP client. The operator PIN is passed
only when processing M2 and is not stored by the client. SRP uses OpenSSL 3
`libcrypto-3-x64.dll` beside the executable for constant-time modular
exponentiation. `build-live-avc.ps1` accepts `-OpenSslCryptoDll` and stages the
validated runtime beside its test executable; `build-native-probe.ps1` accepts
the same parameter for auth-8 Pair-Setup. The native probe checks the required
BIGNUM exports before opening USB or sending M1, so a missing provider cannot
lead an operator through PIN entry only to fail at M3. Distribution still
needs a documented, reproducible OpenSSL 3 runtime source and license review. The
module also builds encrypted M5 using a caller-supplied, user-approved identity
signer, and decrypts and verifies M6's accessory signature before returning its
identity plus its verified M6 proof transcript. `CompanionCredentialEnrollment`
generates a page-locked host seed, exposes a checked libsodium signer, and writes
new pending/result records using same-user DPAPI, readback validation and
no-overwrite atomic file creation; the existing loader now accepts the result
record to initialize auth-type-8 Pair-Verify. The local host identity also owns
a page-locked 16-byte IRK, stored with its DPAPI record and automatically added
as `altIRK` to M5 client metadata; caller-supplied duplicate `altIRK` fields are
rejected. A synthetic M5 decrypt test verifies that the transmitted field is
byte-for-byte the persisted IRK. Release tests compare M3 against an
independent deterministic SRP vector, verify M4, exercise M5/M6 encryption and
signature callbacks, reject altered M6, and round-trip a synthetic verified
enrollment through DPAPI into Pair-Verify. `CompanionNcmPairSetup.h` composes
M1 through M6 over the existing TCP/NCM stream and exposes a waiting-for-PIN
state; its caller supplies the user-entered PIN, local identity, device
metadata, USB binding and credential paths. The integrated NCM state machine
is synthetically driven through TCP handshake, M1 and a valid-shaped M2 to its
PIN gate. The test checks byte-identical SYN retransmission, rejects an empty
PIN without output, and confirms the coordinator will not retransmit after M2.
`OpenSidecarLiveAvcTest.exe --companion-ncm-pairsetup-full-self-test` drives a
complete synthetic M1–M6 NCM/TCP transcript, then verifies pending and trusted
DPAPI credential reload plus Pair-Verify initialization from the saved result.
It uses a deterministic SRP server fixture and an ephemeral synthetic peer;
passing does not establish acceptance by a real iPad or live Sidecar admission.
The isolated C++ test build also drives a deterministic synthetic M2 through
the coordinator and checks its M3 TLVs, payload sizes, TCP sequence, and Rapport
XID. That test-only challenge deliberately stops before M4; it is not an iPad
transcript or PIN-acceptance test. Additional synthetic checks prove both
Pair-Setup and Pair-Verify can begin on an established TCP stream and emit
their first application frame without restarting TCP. The coordinator has not
yet been exercised against a complete in-memory SRP server or an iPad. A live
exchange and production OpenSSL provider package remain outstanding; Sidecar
admission and video remain separate unverified gates.

`NativeCompanionPairSetupPump.h` now drives the USB read/write loop for an
already-started Pair-Setup coordinator, including bounded TCP retransmission
and successive protocol writes. Its optional PIN callback is reached only
after a valid M2 challenge. Without an operator-supplied PIN it stops at that
state and sends no M3. A synthetic channel feeds TCP SYN-ACK and a valid-shaped
M2 through this pump and verifies the callback gate and absence of later
application writes. This is an in-memory transport check, not an iPad pairing.

`NativeCompanionPairingPump.h` now composes NCM discovery, the TCP handshake,
Pair-Setup, same-user DPAPI credential reload and Pair-Verify while retaining
one channel and TCP stream. It requires the caller to initialize Windows
Runtime for the protected credential loader and to supply the USB binding,
local identity and peer/device metadata. If the PIN callback is not ready when
M2 arrives, the report retains both the TCP stream and Pair-Setup state; the
caller can resume that state later with an explicit callback and no new M1.
When the resumed enrollment reaches verified M6, the caller can continue with
`ContinueNativeCompanionPairVerify` using that same report and channel.
Pair-Verify stops at verified
Companion identity; `_systemInfo`, Sidecar admission and video remain separate
steps. The report retains the Pair-Verify client/session after M4 so its
derived keys and TCP sequence state can be used for later Rapport messages.
`NativeRapportRequestPump.h` sends one caller-sourced encrypted Rapport request
and pumps its matching response; the `_systemInfo` body and type-3 route must
still come from verified native sources. Only the Pair-Setup stage has a
synthetic Pair-Setup PIN-gate peer so far; Pair-Verify and encrypted Rapport
request/response now have a separate in-memory peer regression. The full
discovery-to-enrollment-to-authentication chain has not yet been exercised
against one simulated peer or hardware.

`RapportRdLinkAdvertisement.h` generates the six-byte local rotating identifier
for the current Mac's RemoteDisplay server profile, computes `rpAD` from the
enrolled host IRK, and formats `rpBA` with `rpVr=580.4`. The deterministic test
recomputes the tag and checks the TXT values. `NativeRdLinkDnsSdPublisher.h`
registers `RDLink._rdlink._tcp.local` through Windows DNS-SD in mDNS mode using
the caller's live IPv6 address, listener port and interface index. These
components cover the reverse server role; they do not implement the primary
Windows-to-iPad client path. The current iPad advertises `rpVr=715.2`; the
Windows sender needs to discover and resolve that dynamic endpoint before
opening an outbound authenticated connection. See
`research/native-windows-rdlink-discovery-20261021.md`.
The current Mac SSH retry and unresolved authenticated CLink-to-RDLink proof
boundary are recorded in
[`protocol-analysis-access-status-20261021.md`](../../research/protocol-analysis-access-status-20261021.md).

`NativeRdLinkDnsSdBrowser.h` adds a bounded Windows DNS-SD browse for
`_rdlink._tcp.local`; its diagnostic mode reports only the number of service
instances and does not print their names or open a session:

```powershell
./build/x64/Release/OpenSidecarLiveAvcTest.exe --browse-rdlink 5000
./build/x64/Release/OpenSidecarLiveAvcTest.exe --browse-rdlink 5000 4
```

The optional interface index limits browsing to one Windows network adapter;
omitting it browses all interfaces.

The browse uses Windows `DnsServiceBrowse`, frees each returned DNS record set,
and waits for the cancellation callback before releasing its context. It does
not resolve service records by itself. Once a full DNS-SD instance name is
available, the resolver reports its host, port, addresses, discovery interface,
and TXT keys. TXT values are omitted except `rpVr`, since several RDLink TXT
values are transient. For example:

```powershell
./build/x64/Release/OpenSidecarLiveAvcTest.exe --resolve-rdlink "<instance>._rdlink._tcp.local" 5000 4
```

The resolver frees each returned service instance and waits for the
cancellation callback before releasing its context. It discovers an endpoint;
it does not authenticate the remote device or complete the CompanionLink to
RDLink session handoff.

`OpenSidecarNativeProbe.exe` now has an explicit Companion auth-8 Pair-Verify
operation that runs discovery, retains the open TCP/NCM stream, validates a
fresh PnP/USB target record and same-user enrollment result, and only then sends
Pair-Verify M1. The open diagnostic interface's current PnP instance hash must
match the preflight record, and the protected credential must match that
record's serial-derived binding. Refresh the target while Apple `usbccgp` is
active, before diagnostic binding, with:

```powershell
./scripts/refresh-native-credential-target.ps1
OpenSidecarNativeProbe.exe --companion-verify-ncm4 8 <credential-target.json> <credential-result.dpapi>
OpenSidecarNativeProbe.exe --rdlink-verify-ncm4 8 <credential-target.json> <credential-result.dpapi>
```

The read-only preparation cross-checks the current PnP instance against one
Apple usbmux USB record and keeps the raw instance ID only in a temporary file
that it removes immediately.

The Companion verify command reports `companion_auth=verified` only after peer
signature and M4 verification. The RDLink verify command additionally requires
both routes during discovery, opens RDLink while preserving CLink, and reports
the second Pair-Verify separately. Both report Sidecar admission and video as
false. The native probe build now compiles its Pair-
Verify and credential-loader dependencies against the pinned libsodium build.
The command and identity-match gate have only been compiled; this PC still
cannot open the diagnostic interface, so no Companion M1 was sent and no live
credential has been accepted by the iPad.

The same native executable now also exposes the complete user-mediated auth-8
Pair-Setup entry point. Prepare the current USB target before diagnostic
binding, export the measured Windows name/MAC identity, and create the private
credential directory:

```powershell
./scripts/refresh-native-credential-target.ps1
& python -E -s tools/native-sidecar/windows_pairing_identity.py --write-native-self-info
New-Item -ItemType Directory -Force artifacts/native-credentials
```

With configuration 5 and the requested NCM function active, run:

```powershell
./build/x64/Release/OpenSidecarNativeProbe.exe --companion-pair-ncm4 8 90 artifacts/usb-debug/credential-target.json artifacts/usb-debug/native-self-info.json artifacts/native-credentials/pending.dpapi artifacts/native-credentials/result.dpapi
```

It requires an interactive console before opening the USB channel, validates
the exact PnP target and self-info file, then performs auth-8 M1/M2. Only after
a valid M2 does it request the pairing code in the console; console echo is
disabled, and the PIN is cleared after M3 is formed. The operator must be able
to see the iPad and enter its displayed pairing code.
The command then verifies M4, sends M5 using the durable DPAPI pending identity,
validates M6, saves the result credential, and performs Pair-Verify. It then
tries the source-guided `_sessionStart` request with the exact Sidecar
CompanionLink service type `com.apple.sidecar`, then sends `_systemInfo` only
after a correlated session-start response. This fresh USB-only probe uses the
first session-counter value and false Bluetooth-priority flags. Its JSON
reports Companion auth, `_sessionStart`, and `_systemInfo` separately; even a
correlated response leaves Sidecar admission and video false. The sequence and
runtime field values remain unverified until an enrolled iPad session accepts
them. Pending/result paths must be distinct files in existing non-reparse
directories. A pending record keeps
the host identifier and key under same-user DPAPI. If the iPad closes the
connection or M5/M6 fails after the record is saved, resume with that pending
file and a new result path:

The exact Mac SidecarRelay initializer also creates an `RPCompanionLinkClient`
and sets its Companion Link service type to `com.apple.sidecar`; this
corroborates the native meaning of the same `_sessionStart` field. The bounded,
hash-verified trace and remaining advertisement-profile limits are documented
in [`macos14-companion-link-host-init-20261021.md`](../../research/macos14-companion-link-host-init-20261021.md).
SidecarRelay constructs that host before a separate private XPC event activates
it; this is a Mac process lifecycle detail, not a Windows wire request.

```powershell
./build/x64/Release/OpenSidecarNativeProbe.exe --companion-resume-ncm4 8 90 artifacts/usb-debug/credential-target.json artifacts/usb-debug/native-self-info.json artifacts/native-credentials/pending.dpapi artifacts/native-credentials/result-retry.dpapi
```

Resume validates the pending phase, auth type, USB binding, and Ed25519
seed/public-key match. It reuses the same identity without overwriting the
pending file. The operator must enter the current code after a fresh M2; PINs
are never stored. Give every resume attempt a distinct new result file.

The verified result record can also reload its local Pair-Setup `altIRK` for
host-side Companion Link identity generation with
`InitializeCompanionTrustedIdentityFromDpapiFile`. It first passes the normal
trusted-result Pair-Verify server validation, checks the result trust flags and
USB binding, and page-locks the recovered IRK. The `rpAD`/`rpBA` generator can
then create rotating CLink TXT identity fields. Do not use a pending identity
for advertising, and do not log the IRK or generated identity fields.

`RapportCompanionLinkAdvertisement.h` builds the five required CLink TXT
fields (`rpMac`, `rpHN`, `rpVr`, `rpAD`, `rpBA`). It includes `rpFl` only
when the 64-bit flag word is nonzero, and includes optional `rpHA`/`rpHI` only
when supplied. If the caller omits `rpHN`, it generates the
six-byte discovery nonce with the system RNG and formats it as uppercase hex,
matching the traced Mac producer. `rpAD`/`rpBA` use the locally protected
Pair-Setup IRK. `NativeCompanionLinkDnsSdPublisher`
registers it as `_companion-link._tcp.local` on a selected interface using the
actual listener port and IPv6 address. `NativeCompanionLinkServer` now loads
the verified DPAPI enrollment, binds an IPv6-only ephemeral TCP listener,
publishes the matching endpoint, accepts one peer, and runs the framed native
Pair-Verify server flow before exposing the still-open verified socket. Its
caller must supply the service/host labels, selected interface and local TXT
profile. `ComputeRapportCompanionLinkRpMac` mirrors the traced Mac mapping from
AirPlay access-control/p2p preferences, but the equivalent Windows policy
inputs remain caller-owned. `rpFl` is serialized as the Mac's 64-bit
`0x`-prefixed uppercase hexadecimal word; its input feature bits are still
provided through `RapportCompanionLinkRpFlInputs`, which applies the traced
device/status bit transformations. The caller must still map actual Windows
capabilities to those inputs. Any applicable Windows
HomeKit inputs for `rpHA`/`rpHI` also remain unresolved, so the lifecycle is
compile- and loopback-tested but has not been advertised to the live Mac/iPad
or exercised on the LAN.

`NativeCompanionPairVerifySocketClient.h` provides the matching client role for
an already-connected ordinary TCP stream. Together with
`NativeIpv6TcpSocketConnect.h`, it supplies the Pair-Verify pieces for a future
inbox-UsbNcm/NDIS socket route; the production session host does not call this
socket client yet. It loads no identity itself:
the caller supplies a `CompanionPairVerifyClient` initialized from the trusted
DPAPI result, chooses whether to create the auth-8 client identity proof, and
retains socket ownership. On success it returns directionally named Rapport
keys and leaves the TCP connection open. The IPv6 loopback regression now runs
this socket client against the native server and checks both key directions;
it also confirms that bytes sent immediately after the Pair-Verify response
remain available to the next stream layer. The endpoint has not yet been tested
against an iPad.

`NativeRapportSocketSession.h` carries the authenticated socket into the
encrypted Rapport request/response layer. It preserves the directional keys
and AEAD counters across serial requests, advances correlated XIDs, rejects
rejected or mismatched responses, and inserts the Pair-Verify `_sigRP` into
`_systemInfo` only when the caller supplies the verified local proof. It also
queues peer-initiated requests such as `_streamStart` while waiting for an
outbound response, exposes them to the caller, and sends a correlated encrypted
response on the same stream. The caller still parses each request and must
provide an independently valid response body. Failures retire the session
because nonce state may already have advanced.

The same host lifecycle can now publish the separate native Sidecar RDLink
service. `RapportNativeRdLinkProfile` is based on the current Mac's
`RPRemoteDisplayDaemon._serverBonjourEnsureStarted` and
`_serverBonjourUpdateTXT` traces: label `RDLink`, type `_rdlink._tcp`, and TXT
keys `rpAD`, `rpBA`, `rpVr` with the local rotating identity and version
`580.4`. `StartRdLinkAdvertisement` takes the actual RDLink listener port,
host name, local IPv6 address, and interface index; the CLink and RDLink ports
remain separate. Native Sidecar admission/handoff between these services and
end-to-end media still require implementation and live validation.

For the actual Windows-to-iPad sender direction,
`SelectNativeSidecarRdLinkEndpoint` consumes resolved DNS-SD results and
requires exactly one endpoint on the requested interface with a caller-chosen
`rpVr`, nonzero SRV port, `rpAD`, and IPv6 link-local address. It rejects
ambiguous matches and does not bake the currently observed iPad version into
the general protocol path. The regression covers current iPad `715.2`, Mac
receiver `580.4`, wrong-interface, missing-address, and ambiguous-result cases.
This selects an authenticated-connection candidate only; the RDLink
Pair-Verify must still match the Companion peer identifier and signing key,
and native Sidecar admission remains a separate gate.

`NativeSidecarLinkHandoff.h` now joins a correlated successful CLink
`_sessionStart` result with one resolved RDLink endpoint. It carries both
32-bit CLink counters, the canonical 64-bit handle, and the dynamic RDLink
instance/host/address/port/interface/version/`rpAD`. Construction requires two completed auth-type-8 PairVerify sessions whose
verified peer identifiers and signing keys both match; callers cannot assert
identity mapping with a boolean. PairVerify retains this separate proof only
after successful M4 while clearing transient trust material, and cancellation
or failure removes the proof. Regression tests verify same-peer joins across
client/client and client/server roles, reject a different peer, and cover
failed session-start responses and incomplete RDLink records. The DNS-SD
handoff type above remains a helper for ordinary network-interface routes.
The production NCM host path uses the separate `NativeNcmSidecarLinkHandoff`
to bind the authenticated peer and CLink session to its validated USB-side
IPv6/MAC/port route before `_streamStart`. Neither handoff establishes native
Sidecar admission or video delivery.
After type-3 negotiation, `BuildNativeNcmSidecarMediaConfig` additionally
requires the returned media IPv6 address and optional MAC to match that same
handoff peer; a stale or redirected route is rejected with an empty output
config. The RDLink TCP port remains distinct from the negotiated media UDP
port. The probe's `outbound_media_transport_config_valid` therefore confirms
same-peer route consistency only, not native admission or media delivery.
The handoff also recomputes the canonical 64-bit CLink handle from its two
32-bit counters, checks the DNS-SD instance suffix, and validates `rpAD` as
exactly 12 hexadecimal characters before copying the endpoint.
RDLink selection and handoff accept only textual IPv6 addresses inside the
actual `fe80::/10` link-local range, not any address that merely begins with
`fe`.
The raw NCM DNS-SD parser now retains printable TXT key/value properties in
memory so the validated RDLink candidate can carry `rpVr` and `rpAD` into a
future handoff. Diagnostics continue to omit those values. Handoff validation
rejects duplicate `rpVr` or `rpAD` properties rather than selecting an
ambiguous first value.
The parser also retains each printable TXT key's value length, including for
binary values, without retaining those bytes in the shape record. The native
probe reports count and minimum/maximum value lengths for `lcid`, `rcid`,
`eval`, and `rift` across candidates from its three verified NCM browse types
(`_companion-link`, `_remoted`, and `_rdlink`) and separately on the selected
RDLink record; raw values are never emitted. The iPadOS IDS candidate handler
is a separate Network.framework path, and its Bonjour service type has not
been established. These counters can show whether the keys are present in the
queried DNS-SD records; they do not observe internal IDS metadata. Run
`OpenSidecarLiveAvcTest.exe --mdns-dns-sd-self-test` for the focused fixture,
which covers repeated keys, a binary 16-byte `eval` value, and aggregation
across multiple service candidates.
The NCM RDLink stream-start probe now uses
`RunNativeUdpNwPathStreamStartAlongside`: it services incoming bulk transfers
through both authenticated Companion and RDLink TCP/Rapport sessions and
sends outputs from both through the same NCM sequencer. Its synthetic
regression verifies that one transfer advances both flows and writes the
Companion response while completing the RDLink request. This preserves the
Companion link during type-3 media negotiation; media UUID derivation, RTP
listener startup, native Sidecar admission, and video delivery remain open.
`RunNativeNcmEstablishedSessionPump` also has an opt-in app-request handler:
the owner can inspect the front queued request, defer it while a correlated
outbound Rapport response is pending, or queue its authenticated response for
the pump to write and advance. The default overload continues to retain
requests for the caller. Its focused regression checks both-session dispatch,
response writes, queue removal, and peak pending-request telemetry. The live
media call site replies to `_systemInfo` using the loaded host identity and the
same auth-8 Pair-Verify proof, while leaving other requests queued. Synthetic
coverage checks the signed response and rejects a caller-supplied duplicate
proof. Run `OpenSidecarLiveAvcTest.exe
--companion-ncm-pair-verify-composition-self-test` for the authenticated
response round-trip. HIDRelay and other unsolicited app requests still need
their own application-level handlers.
The type-3 stream-start response parser independently requires a Rapport
response envelope with the expected XID and rejects `_ec`/`_em` errors before
returning endpoint or stream-key fields, even when called outside the main
request pump.

The responder composition helper `PrepareNativeUdpNwPathStreamStartAcceptance` validates an iPad-originated `_streamStart`, creates a fresh 32-byte key with the Windows system RNG, and queues its correlated encrypted Rapport response. It zeros the key and clears output on failure. Regression coverage includes malformed request rejection and successful parsing of the response with the generated key. This remains a protocol helper: listener ownership, native session UUID, trusted CLink/RDLink mapping, and native Sidecar admission must be supplied by the caller or completed elsewhere.

`NativeRapportSocketStreamStart.h` provides the same responder composition over the retained TCP Rapport session. It validates the inbound request, generates a fresh key with the Windows system RNG, builds the shared IPv6 response body, and sends the authenticated correlated response. Its loopback regression parses the response through the existing type-3 response parser and confirms the transmitted key matches the generated key. The caller must bind the UDP listener before advertising its endpoint; this does not establish the session UUID or prove iPad admission.

`NativeSidecarAvcRuntime` owns the authenticated route-to-UMDF-pipe
boundary. Its initializer requires a completed correlated type-3 report, the
authenticated same-peer NCM handoff (or the authenticated RDLink route
overload), and a `CallerSuppliedSidecarSessionId`. This wrapper type labels the
UUID as caller input; it does not prove Network.framework provenance or
same-session correlation. Only after those inputs initialize the encrypted NCM sender can
`RunInputBridge` create the UMDF-restricted AVC pipe and forward encoded display
frames. For an iPad-initiated type-3 request, the Companion host's opt-in media
mode now initializes the responder runtime from the same fresh stream key it
places in the encrypted response and the peer endpoint observed on that
authenticated CLink. It runs the AVC bridge beside the bounded Rapport and
inbound-media pump, then cancels synchronous pipe I/O and joins the worker when
the window expires. The RDLink stream-start probe retains its opt-in route
initializer and pumps both authenticated Companion and RDLink sessions while
the bridge runs. Both diagnostic paths require the explicitly caller-supplied
UUID marker and measured RTP packetizer values; neither infers identity from
stream IDs or Companion counters. Synthetic regressions cover the responder route and runtime
initializer, but no live UUID, admission, packet reception, or visible iPad
video has been verified.

`NativeSidecarSessionCoordinator.h` now composes the outbound NCM route flow in
two stages. `RunNativeSidecarControlCoordinator` performs Companion
`_sessionStart` and `_systemInfo` before the RDLink connection exists;
`ContinueNativeSidecarRouteCoordinator` runs after RDLink Pair-Verify, checks
that both authenticated sessions identify the same peer, builds the NCM
handoff, negotiates type-3 while pumping Companion requests, and validates the
returned route. The native probe uses these stages in that order and keeps its
existing diagnostic media initializer separate. The route report contains no
media UUID and reports media readiness as false; it is not evidence of Sidecar
admission or displayed video.

`NativeSidecarPersistentRoute.h` provides the next-stage reusable continuation
for callers that already completed `_sessionStart` and `_systemInfo`: it
validates the combined session identity, starts RDLink Pair-Verify while
servicing the authenticated Companion session, then delegates to the same
type-3 route validator. NativeProbe now uses this continuation in its outbound
route path instead of duplicating Pair-Verify and route orchestration. A
pre-cancel regression confirms it opens no RDLink flow and performs no NCM I/O
when cancellation is already signaled. The helper still reports route only;
it does not promote a diagnostic media UUID into production identity.

`NativeSidecarSessionWorker.h` now owns the Companion identity, Pair-Verify
credentials, link advertisement, and route report for one interactive-user
session. Its DPAPI load fails closed for LocalSystem, LocalService,
NetworkService, and impersonated threads. The worker runs control and route
stages synchronously against borrowed channel/session objects, retains no
protocol references between calls, and wipes its type-3 stream-key copy on
replacement or destruction. It exposes route readiness separately and always
reports media readiness as false. The current native probe uses this worker
core, while its NCM transport, listener, and Pair-Verify session are still
created by the diagnostic executable; an installed per-user service/worker
entrypoint and package integration remain future work.

`NativeSidecarApplicationSessionHost.h` adds the reusable interactive-user
attachment lifecycle. It owns per-device workers through route bootstrap,
Relay open, and correlated Display-service acceptance, then pumps the accepted
session until detach or cancellation. Its public snapshots omit device/session
identifiers and always keep Sidecar admission and media readiness false. This
is a pre-media application-host seam, not a shipped UI/service or a verified
video path; admission, AVC negotiation, HIDRelay delivery, and rendered video
still require protocol evidence and product integration.


`HidInputEventTranslator` maps standard HID keyboard usages and Generic Desktop
mouse fields into neutral events, preserves key state across report IDs, and
ignores unknown pages/usages. `Dispatch` connects those events to the Windows
sink, including relative mouse movement. `Translate` and `Reset` reserve and
stage each complete output batch before committing state, so allocation failure
returns an HRESULT without leaving a key or button latched. Its synthetic checks run under
`--hid-report-self-test`; live input still requires HIDRelay framing and a
captured iPad descriptor/report.

Case-4 report slots 1 and 3 now have an independently checked sender-side
interpretation: the preserved iPadOS 18.7.8 `TouchController` clamps two
axes to 0..1 and stores them through `HIDReport.storeValue` with a 32767
maximum; the Mac case-4 filter reads the same UInt16 slots and divides by
32767. `MapSidecarHidRelayCase4PositionAxes` converts those values to Windows'
0..65535 absolute-axis range. Event-type selection and display-orientation
transforms remain outside this helper, and it is not wired to live input.
The hash-verified macOS `PointerFilter` function is bounded by adjacent
`LC_FUNCTION_STARTS` entries `[0x100060cb7,0x100061218)`. Its cached-generator
path selects vtable slot `+0x98` when report byte 5 bit 0 is set and `+0xa0`
when clear; with no cached generator, either of byte 5's low two bits enters
mode-tag-4 initialization and dispatches to `+0x90`. The Windows dispatch
helper mirrors these call sites and retains the cached generator kind. The
mode getter's `LC_FUNCTION_STARTS` body `[0x10005ffd6,0x1000600ec)` selects
`PenGenerator` when the raw owner `+0x30` byte equals 1, and
`LeftMouseButtonGenerator` otherwise. The meaning of that field and the
generator event/field mapping remain unresolved.

Resolving the getter's other switch arms against their chained-fixup class
metadata establishes the complete mode-tag factory table: 0 → Move, 1 and 4
→ Pen when owner `+0x30` equals 1 and LeftMouse otherwise, 2 → OtherMouse,
3 → RightMouse, and 5 → Eraser. `ResolveSidecarPointerFilterGeneratorKind`
models only this verified factory selection. It does not reconstruct the
generator's cached state or infer event meaning from the class names.

Further bounded disassembly of the mode-4 `PenGenerator` method (`+0x90`,
`[0x100063a67,0x100063c40)`) and its event helper
(`[0x1000634b1,0x100063689)`) shows a guarded event-construction path. The
helper builds a `0x7c`-byte value with type tag `0x0e`; its floating-point
coordinates are checked for finite, representable values and converted to
signed 32-bit integers. The surrounding generator passes two stored doubles
through that constructor and updates its last-coordinate state with the same
values. Tracing those doubles backward through `PointerFilter` proves the
coordinates are `CGRect.origin + CGRect.size * (UInt16(report[1 or 3]) / 32767)`;
the event constructor truncates each result toward zero. The new
`MapSidecarHidRelayCase4DisplayPoint` helper models that exact arithmetic for
the supplied display rectangle and its tests cover negative origins and
fractional truncation. This resolves coordinate provenance and conversion,
but not the semantics of the remaining event fields or the complete generator
selection/input-injection behavior.

The Apple multitouch decoder accepts only the observed unnumbered 76-byte,
two-contact schema: all 11 field offsets, widths, usages, flags, and logical
ranges are checked against the iPadOS 18.7.8 descriptor. The focused self-test
checks contact decoding and rejects a same-size descriptor with X/Y usages
swapped. This validates the local report boundary only; it does not connect
decrypted HIDRelay payloads to touch injection or establish their framing.

The authenticated Rapport receive path recognizes generic `_t=1` event
envelopes and preserves integer-keyed OPACK dictionaries (including integer
key `0`, distinct from string key `"0"`). Established NCM sessions queue these
events with their encrypted frame tag and report pending/handled counts. The
Mac receive path now establishes the `_c` -> SidecarStream key-0 Data -> nested
OPACK `[Int: Data]` report map, which Windows decodes for diagnostics. Live
peer/session correlation and Mac-generated event-to-Windows input semantics
remain open; no Windows input injection is performed from an unverified event
payload.
For the next paired-device attempt, the authenticated type-2 receive pump also
counts direct decrypted payloads whose exact length and leading case tag match
the known HIDRelay report decoder (case 4: 19–21 bytes; cases 5/6: 23 bytes;
case 7: 32 bytes). The native probe exposes only a candidate count and case
mask. This shape check does not inspect wrapper contents, prove the Mac
callback's framing, or route events to the Windows input sink.

`WinUsbNcmBulkChannel.h` adds user-mode WinUSB control and bulk components for
the measured NCM interface pair. `WinUsbNcmControlNegotiator` opens a supplied,
already-bound control-interface path, validates its descriptor, reads the
28-byte `GET_NTB_PARAMETERS`, applies the shared NCM planner, performs and
readback-validates the supported input-size, max-datagram, and CRC controls,
and returns bounded input/output NTB16 limits plus the paired data-interface
number. It reads the device's configuration descriptors and reuses the strict
configuration-5 parser for NCM capabilities and max-segment metadata.
`WinUsbNcmBulkChannel` opens a supplied, already-bound data-interface
path, verifies VID/PID and CDC data descriptors, discovers one bulk endpoint
per direction on alternate 1, applies transfer timeouts, and restores alternate
0 on close. `WinUsbNcmSession` composes both handles and exposes one
`NcmBulkChannel` with control-before-data startup and reverse-order shutdown.
`WinUsbNcmInterfaceDiscovery::DiscoverJoinedCandidatesForDevice` reads the
active config-5 CDC Union map from the parent hub and joins arbitrary interface
numbers to registered OpenSidecar GUID paths under the same parent and
ContainerId. The application host starts a split-PDO worker only when this
produces one supported function; it carries the derived metadata through two
pre-open revalidations. It does not route by MI number or Mac shape. The older
`Discover(controlInterface)` and measured-pair helpers remain for legacy
diagnostic callers. The active Windows snapshot is config1 with no NCM or
Union descriptors, so this source path has not yet been exercised against a
live eligible function. WinUSB binding/GUID packaging and driver readiness
remain separate gates.
`WinUsbNcmParentHubDescriptorReader::ReadAll(parentInstanceId, containerId, ...)`
now provides a bounded in-memory projection of every NCM function in the
currently active config-5 descriptor set, bracketed by the same parent/hub
port/container/configuration checks as the single-pair reader. It returns
descriptor topology only and performs the existing standard parent-hub
descriptor reads; it opens no WinUSB function interface and sends no vendor or
class request, configuration selection, or NCM negotiation. This is a source
source used by `DiscoverJoinedCandidatesForDevice`; pairing each result with
registered interface paths requires exact same-parent/container/interface-
number joins. The application host currently refuses multiple valid functions
because no same-peer route policy selects among them. NCM capability acceptance
policy remains separate from descriptor topology.
`WinUsbNcmInterfaceDiscovery::EnumerateForDevice(parentInstanceId, ...)` now
inventories every currently registered Apple NCM GUID path by parsing its
actual MI byte, without assigning control/data roles or opening a path.
`JoinWinUsbNcmInterfaceCandidates(...)` joins those paths to the descriptor
reader's config-5 Union records by exact parent instance ID, ContainerId, and
interface number, returning a vector of candidate pairs. Missing/duplicate
interface matches fail closed. Enumeration and descriptor reads are separate
snapshots, so a join is non-atomic; it neither opens a pair nor chooses among
multiple functions for Sidecar.
`DiscoverJoinedCandidatesForDevice(...)` is an explicit source-level
coordinator: it inventories paths, requires a non-null single ContainerId,
calls `ReadAll` (which sends standard parent-hub GET_DESCRIPTOR requests), then
re-enumerates and requires the exact path/MI/parent/container set to match
before joining. This narrows attachment races but cannot rule out detach/reattach
to identical paths or a later configuration change. It opens no WinUSB path.
The production host uses this coordinator, and the session repeats the full
joined snapshot twice before opening either path; detach can still race after
the last snapshot.
An optional sanitized status output preserves one row per parsed descriptor
function even when another function has missing or duplicate interface paths.
Its `Complete` flag is set only after all supplied descriptor-function rows
are projected; it remains false if the coordinator stops before a complete
descriptor/path snapshot is available. Rows contain config/interface numbers, descriptor-derived NCM metadata, path
match counts and a join-status enum, but no device/path/container identifiers,
addresses or peer values. The production host currently accepts exactly one
supported joined function and fails closed for multiple functions. The reader
alone is not evidence that a function PDO started or that its path is safe to
open.
If no registered NCM GUID path exists at all, discovery returns before reading
descriptors; an unavailable/empty result in that case is not proof that the
active USB descriptor tree contains no NCM function.
`tools/native-sidecar/register-winusb-ncm-interface.ps1` reversibly registers
that GUID on the two already-bound function nodes; Windows requires an iPad
reconnect before those paths appear. The helper was not run. Driver binding and
USB configuration selection remain separate setup steps, and the diagnostic
native probe now has an explicit `--winusb-companion-host-ncm4` route that uses
the WinUSB session while leaving existing diagnostic commands on their prior
channel. Discovery carries the physical Apple USB parent instance ID into the
existing credential-target check, and rejects MI child IDs or mismatched
control/data parents. The route builds, but it has not been exercised against
hardware. Its WinUSB interfaces must already be bound and registered, and
configuration 5 must already be active. Before opening the WinUSB session or
sending NCM control requests, the host route validates the discovered parent
ID against the credential target; a mismatch exits without USB requests.
After the first state-changing NCM request, a failed setup marks device state
uncertain and the host advises reconnecting before retry. Failure to restore
data alternate 0 is retained and reported during cleanup. Bulk endpoint
selection also rejects reserved address bits and endpoint zero.

Descriptor retrieval remains a topology gate: Microsoft documents that
WinUSB supports only the first USB configuration, and documents usbccgp's
partial configuration projection for the WDM function-driver URB path. The
WinUsb_GetDescriptor page does not promise that same projection for a WinUSB
function PDO. The negotiator therefore queries descriptor index 0 only; using
the partial NCM parser on that result is a candidate path pending verification
on the intended PDO, not proof that WinUSB can expose the selected config-5
descriptor. If index 0 is not configuration value 5, config-5 NCM metadata is
not available through this current WinUSB query path.

## Persistent RDLink route watch — 2026-10-26

NativeProbe now offers an explicit `--winusb-ncm-watch-route` mode requiring a schema-valid caller-supplied NWPath stream profile. Its stream ID is not verified as belonging to the authenticated peer or current Sidecar session, so this is a diagnostic route test only. For each exact Apple NCM attachment it runs discovery once, reuses that discovered MAC/IPv6 identity for Companion admission, performs `_sessionStart`/`_systemInfo`, and continues through authenticated RDLink Pair-Verify and type-3 route negotiation. On classified timeouts or transport I/O errors it repeats a three-attempt recovery cycle with cancellable 500/1000/2000 ms backoff until cancelled or a non-retryable failure; auth/config/protocol-integrity/setup failures stop immediately. Output reports `authenticated_route_ready` and always `media_ready=false`; this mode does not start RTP/media. The wrapper `scripts/run-winusb-native-host.ps1 -RouteWatch -NwPathStreamProfilePath <file>` launches this mode. Use it only when a matching Apple NCM pair is enumerated and host credential/profile files target that device.
