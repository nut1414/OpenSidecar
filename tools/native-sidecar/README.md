# Native Sidecar protocol helpers

Python helpers for the Windows side of the project. They are used by the
PowerShell runners and by the offline tests. Nothing here is required to build
the native binaries.

## Setup

Python 3.10+ is enough for most tools. A few need `cryptography`:

```powershell
python -m venv .venv-native-identity
.\.venv-native-identity\Scripts\python.exe -m pip install cryptography
```

Optional tools may use `srptools` or `capstone`; install them only if a command
asks for them. The repository does not vendor Python packages.

## Offline tests

```powershell
python -m unittest discover -s tools/native-sidecar -p "test_*.py" -v
```

The tests cover:

- DNS-SD compression, truncation, goodbye records, TXT redaction,
- OPACK references/indefinite containers/bounds,
- RTP/HEVC bounds and H.264 FU-A packetization,
- Companion Pair-Verify synthetic transcripts and rejection cases,
- NCM NTB-16 codec and IPv6 framing,
- SRTP Suite 5 derivation and packet transforms,
- USB descriptor and usbmux framing summaries.

They use synthetic identities and fixed vectors. Never point a test at a real
capture.

## Credential and clone helpers

The live clone path is documented in `docs/macos-identity-capture.md`. The
relevant tools are:

| Tool | Purpose |
|---|---|
| `credential_target_probe.py` | Measure the connected iPad's USB binding hash (no pairing records) |
| `import_mac_capture.py` | Validate a Mac capture and write DPAPI credential files |
| `package_cloned_identity.py` | DPAPI primitives and legacy credential packaging |
| `convert_pairing_record.py` | Inspect/convert a selected Mac pairing record |
| `prepare_selected_identity_import.py` | Bind a selected identity bundle to current USB inventory |
| `credential_provider.py`, `credential_store.py` | Load/inspect verified DPAPI records |
| `pairing-record-conversion.md` | The detailed selected-record conversion workflow |

Do not print, log, or commit key material. The helpers emit status and booleans
only.

## Protocol helpers

### Discovery and transport

| Tool | Purpose |
|---|---|
| `dns_probe.py` | One bounded mDNS PTR query for `_rdlink._tcp` |
| `ipv6_link.py` | Link-local endpoint validation and checksums |
| `link_discovery.py` | Passive ARP/IP/IPv6/ND/mDNS observations over NCM |
| `ncm_codec.py` | NTB-16/32 encode/decode, CRC, bulk reassembly |
| `ncm_probe.py` | Bounded NCM metadata probe |
| `ncm_ipv6_probe.py` | Active IPv6 DAD/ND/mDNS readiness |
| `ncm_tcp_probe.py`, `ncm_tcp_stream.py` | Bounded TCP handshake / one-request stream |
| `usbmux_probe.py`, `usbmux_wire.py` | Local usbmux and raw multiplexor framing |
| `raw_usbmux_probe.py`, `raw_usbmux_lockdown_session.py` | Prepared raw-mux / lockdownd session |
| `wifi_rdlink_mdns_probe.py` | mDNS discovery over a normal interface |

### Authentication and Rapport

| Tool | Purpose |
|---|---|
| `companion_auth.py` | Companion Pair-Verify primitive (X25519/Ed25519/HKDF/ChaCha20-Poly1305) |
| `companion_m1_probe.py`, `companion_pairing_probe.py`, `companion_setup_probe.py` | Bounded Pair-Setup probes |
| `companion_verify_probe.py`, `companion_verify_server.py`, `companion_verify_socket.py` | Pair-Verify client/server helpers |
| `companion_rapport_session.py` | Pair-Verify + one encrypted Rapport request |
| `rapport_framing.py`, `rapport_stream.py`, `rapport_auth.py` helpers | Rapport frame and AEAD helpers |
| `opack_inspect.py`, `opack_decode.py`, `compare_opack.py` | OPACK inspection |
| `rapport_requests.py`, `rapport_request_wire.py`, `rapport_response.py` | Request/response envelopes |
| `rapport_stream_start.py` | NWPath stream-start request builder |
| `rp_*` probes | RemotePairing service, setup, SRP, enrollment, verify |

### Media

| Tool | Purpose |
|---|---|
| `srtp_suite5.py` | AES-256 / AUTH_NONE Suite 5 key derivation and packet transform |
| `rtp_h264.py` | Annex-B -> RFC 6184 RTP packetizer and Suite 5 wrapper |
| `pcap_rtp_inspect.py` | Metadata-only RTP summary from pcap/pcapng |
| `media_inspect.py` | MP4 hvc1/hev1 and clear RTP inspection |
| `usb_pcap_meta.py` | Metadata-only USB transfer summary |

## Capture and sanitizing

The PowerShell runners under `scripts/` stream the collectors to the Mac over
SSH. The collectors live in `tools/macos-lab/` and are documented there.

Typical flow:

```powershell
# Read-only Mac-side metadata while one Sidecar attempt runs.
.\scripts\capture-usb-sidecar-activation.ps1

# Historical trigger summary.
.\scripts\read-mac-sidecar-trigger-history.ps1 -SourceReport <report.log>
```

Keep raw captures under `artifacts/` or `run-logs/`. Share only the sanitized
summary.

## Source references

Where a helper adapts public code, the pinned revision and hashes are in
`THIRD_PARTY.md`. The OPACK and Companion helpers adapt pyatv's public
implementation (MIT). No Apple code is included.

## Safety

- These tools can open USB, TCP, and mDNS endpoints. Use them only on hardware
  you own.
- Probes that could change state are explicit and bounded; do not remove their
  guards to "make it work".
- Never add a real identity, pairing record, or device identifier as a test
  fixture.
