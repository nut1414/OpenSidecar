# RTCP Sender Report — implementation plan

Status: **implemented and confirmed on hardware (2026-12-09)**. With the fixes
below the iPad presents continuous motion from the animated synthetic source
for the whole probe run; the earlier "frozen first frame" was the idle desktop
(no cursor or motion in GDI capture) combined with rejected RTCP. When the
probe exits, the iPad shows the localized "connection lost" alert and keeps
the last frame - that teardown is the probe's finite run, not a display stall.

## 1. AvcRtpPipeline (src/OpenSidecarEncoder/AvcRtpPipeline.h/.cpp)

Expose the existing suite-5 transform:

```cpp
HRESULT EncryptRtcpPacket(uint32_t index, const uint8_t* packet, size_t size,
                          std::vector<uint8_t>& out);
// -> m_Cipher.EncryptSrtcpPacket(index, packet, size, out)
```

The SRTCP index is a 31-bit counter, independent of the RTP packet index.

## 2. NcmIpv6UdpRtpNtbSink (src/OpenSidecarEncoder/NcmIpv6UdpRtpNtbSink.h)

Add `WriteRtcpDatagram(const uint8_t* data, size_t size)`:

- clone `m_Config`;
- set the UDP destination port to `peerPort + 1`;
- `EncodeRtpDatagramAsNcmNtb16(..., m_NextSequence, config, ntb)`;
- `m_Writer(ntb.data(), ntb.size(), error, m_Context)`.

Do **not** reuse `WriteEncryptedPacket`: it validates a 12-byte RTP header and
RTCP has an 8-byte one.

## 3. NativeSidecarAvcNcmSession (src/OpenSidecarEncoder/NativeSidecarAvcNcmSession.h)

```cpp
HRESULT SendRtcpSenderReport(uint32_t rtpTimestamp, uint32_t packetCount,
                             uint32_t octetCount);
```

RTCP SR, 28 bytes, no report blocks:

| field | value |
|---|---|
| byte 0 | `0x80` (V=2, P=0, RC=0) |
| byte 1 | `200` (SR) |
| bytes 2-3 | length `6` (words - 1) |
| bytes 4-7 | SSRC (`packetizer.Ssrc`) |
| bytes 8-15 | NTP seconds since 1900 + fraction |
| bytes 16-19 | RTP timestamp for that instant |
| bytes 20-23 | sender packet count |
| bytes 24-27 | sender octet count |

NTP: `GetSystemTimePreciseAsFileTime`, add 2208988800 s, fraction from the
sub-second part. Optionally follow with an SDES (PT=202) CNAME item.
Encrypt with `m_Pipeline->EncryptRtcpPacket(...)`, send with
`m_Sink->WriteRtcpDatagram(...)`.

## 4. Probe (src/OpenSidecarNativeProbe/main.cpp)

In both media loops, once per second:

- compute the RTP timestamp the same way `SendAccessUnit` does
  (`elapsed / 1000 * 9`; note the pipeline expects 1/100 units);
- keep running packet and octet totals;
- call `avcSession.SendRtcpSenderReport(...)`.

## 5. Verify

- `.\scripts\build-native-probe.ps1` and `-UsbTriggerBuild` (exit 0);
- `OpenSidecarLiveAvcTest.exe --self-test`, `--rdlink-verify-wifi-selftest`;
- hardware: elevate the probe task, then confirm the iPad log no longer
  emits `_VCVideoPlayer_GetPlayoutRTPTimestamp` and that the picture updates.

## Hardware corrections (2026-12-09)

Two findings from the live iPad trace supersede the original text above:

1. **RTCP port is the peer RTP port, not `peerPort + 1`.** The iPad's
   `AVCVideoStream` `UDPNWPath` flow is a single muxed socket pair
   (`Session started ... OurEP ::.<port> ... PeerAddr ...:<our port>`), and
   the `+1` port never appears anywhere in the trace. `WriteRtcpDatagram`
   therefore addresses the negotiated peer port and relies on RTCP payload
   type demultiplexing.
2. **SRTCP must be authenticated.** The stream config advertises
   `vcMediaStreamSRTCPCipherSuite = 7`; a report encrypted without the
   HMAC-SHA1-80 tag is dropped before parsing, leaving
   `Last RTCP packet receive time:nan` and firing the 3 s `RTCP Timeout`.
   `AvcRtpPipeline::EncryptRtcpPacket` now appends the RFC 3711 SRTCP tag
   whenever authentication is enabled.
3. **SRTCP uses its own key set: cipher label 3, auth label 4, salt label 5**
   (RTP uses 0/1/2). A captured iPad receiver report decrypts to
   `43a9e66b 00000000 00000001 00000000` only with cipher 3 / salt 5, and its
   tag matches HMAC-SHA1 at auth label 4 over the whole SRTCP packet
   (16/16 packets). `AvcRtpPipeline` keeps a separate `Suite5RtpCipher` for
   RTCP initialized with those labels; reusing the RTP auth key produces
   `SRTCPVerifyAuthenticationTag: Authentication tag doesn't match`.
4. **The Sidecar video RTP clock is 24 kHz, not 90 kHz.** The iPad's
   `VideoReceiver` config logs `videoTSRate=24000`, and with a 90 kHz sender
   its playout timeline (`_VCVideoPlayer_GetPlayoutRTPTimestamp` samples)
   advances at a 3.749925 slope against display time - exactly 90000/24000.
   `H264RtpPacketizerConfig::RtpClockRateHz` now carries the rate (default
   90000) and the probe selects 24000 for both access units and SR reports.

## Known-good reference points

- Encoder: `OPENSIDECAR_AVC_ENCODER=ffmpeg` (libx264 via FFmpeg). The Microsoft
  H.264 MFT bitstream is rejected by the iPad decoder.
- Aspect: `OPENSIDECAR_AVC_FIT=fit|stretch|crop` (default `fit`).
- Replay diagnostic: `OPENSIDECAR_AVC_REPLAY=<annexb file>`.
- Synthetic diagnostic: `OPENSIDECAR_AVC_SOURCE=testsrc`.
- These are fed through `scripts/run-first-frame-probe-elevated.ps1`, which
  reads `artifacts/usb-debug/avc-encoder-kind.txt`, `avc-source-kind.txt` and
  `replay-avc-path.txt`.
