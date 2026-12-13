#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    struct H264RtpPacketizerConfig
    {
        uint8_t PayloadType = 96;
        uint32_t Ssrc = 0;
        size_t MaxPacketSize = 1200; // RTP bytes; excludes UDP/IP headers.
        uint16_t InitialSequence = 0;
        uint32_t InitialRolloverCounter = 0;
        // RTP clock for the 100 ns input timestamps consumed by
        // AvcRtpPipeline::SendAccessUnit. RFC 6184 video normally runs at
        // 90 kHz, but the Sidecar AVConference receiver clocks video at
        // 24 kHz (its VideoReceiver config logs videoTSRate=24000, and a live
        // run drifts at exactly 90/24 when the sender uses 90 kHz). The
        // default preserves the RFC path; the probe selects 24000.
        uint32_t RtpClockRateHz = 90000;
        // Suite-5 SRTP authentication (consumed by AvcRtpPipeline, ignored by
        // the packetizer). 0 = AUTH_NONE (default). When nonzero, each RTP
        // packet gets an HMAC-SHA1 auth tag of this many bytes appended, keyed
        // by a key derived from the media context using SrtpAuthKeyLabel.
        size_t SrtpAuthTagLength = 0;
        uint8_t SrtpAuthKeyLabel = 0x01;
        // KDF label for the AES-CM session (cipher) key. Default 3 matches the
        // original suite-5 analysis and frozen tests; the live device path uses
        // standard SRTP label 0 (see DeriveSuite5SessionMaterial).
        uint8_t SrtpCipherKeyLabel = 3;
        // Apple AVConference RTP header extension, recovered from a live
        // Mac->iPad Sidecar capture. When true, each packet sets the RTP X bit
        // (byte0 0x90) and carries an 8-byte extension after the 12-byte RTP
        // header: profile (AppleRtpExtensionProfile) + length word 0x0001 +
        // uint16 media-packet-count (packets in this access unit) + uint16
        // per-access-unit block index. The iPad VideoPacketBuffer reads the
        // count as videoPacketsExpected; without it the frame never assembles.
        // The extension stays in the SRTP clear prefix (clearPrefixLength 20).
        bool EmitAppleRtpExtension = false;
        uint16_t AppleRtpExtensionProfile = 0x9311;
        uint16_t InitialFrameBlockIndex = 0;
        // When true, split the access unit's raw bytes into MaxPacketSize-sized
        // chunks (no RFC-6184 FU-A/STAP framing) so concatenating every packet
        // payload reproduces the access unit exactly. AVConference reconstructs
        // a frame by concatenating payloads; FU-A headers would be miscounted as
        // extra slices (iSlices >= MAX_SLICES). Pairs with EmitAppleRtpExtension.
        bool RawAccessUnitFragmentation = false;
        // When true (with RawAccessUnitFragmentation), prepend the AVConference
        // per-packet media header recovered from a live Mac->iPad DTrace capture:
        // start-of-frame packets get 8 bytes [0x3d][flags][frameIdx BE16][sub-
        // header 4B], continuation packets get 4 bytes [0x3d][flags][frameIdx].
        // flags: 0x80 start-of-frame, 0x40 end-of-frame, 0x04 keyframe/IDR, 0x01
        // always. The header sits inside the SRTP-encrypted region (after the
        // 12B RTP header + 8B extension). The frame's H.264 bytes (start codes
        // stripped) are split raw across the packets after the header.
        bool EmitAppleMediaHeader = false;
        // Video dimensions written into the avc1 config packet's VisualSampleEntry
        // (0x92 config packet). When EmitAppleMediaHeader is set and an access
        // unit carries SPS+PPS, a 0x92 config packet is emitted carrying the
        // SPS/PPS as an avcC record (out-of-band), and the 0x3d frame packets
        // then carry only the slice RBSP (NAL header stripped, SPS/PPS removed).
        uint16_t AppleVideoWidth = 0;
        uint16_t AppleVideoHeight = 0;
        // Operator diagnostics: print one sanitized JSON line per payload group
        // (RTP timestamp, block index, media count, and the first four bytes of
        // each payload). The group is the unit the iPad's VideoPacketBuffer
        // merges by timestamp, so this proves how each access unit is split.
        // Only header bytes are logged; frame content is never emitted.
        bool EmitGroupDiagnostics = false;
    };

    struct H264RtpPacket
    {
        std::vector<uint8_t> Bytes;
        uint16_t Sequence = 0;
        uint32_t RolloverCounter = 0;
        uint64_t PacketIndex = 0;
        uint32_t Timestamp = 0;
        bool Marker = false;
    };

    // RFC 6184 non-interleaved AVC packetization. The negotiated payload type,
    // SSRC, MTU and sequence state remain explicit caller inputs.
    class H264RtpPacketizer
    {
    public:
        explicit H264RtpPacketizer(const H264RtpPacketizerConfig& Config);

        HRESULT PacketizeAccessUnit(
            const uint8_t* AnnexB,
            size_t Size,
            uint32_t Timestamp90Khz,
            std::vector<H264RtpPacket>& Packets);

        uint16_t NextSequence() const { return m_NextSequence; }
        uint32_t NextRolloverCounter() const { return m_NextRolloverCounter; }
        uint16_t NextFrameBlockIndex() const { return m_NextFrameBlockIndex; }
        size_t ConfigGroupsEmitted() const { return m_ConfigGroupsEmitted; }

    private:
        H264RtpPacketizerConfig m_Config;
        uint16_t m_NextSequence;
        uint32_t m_NextRolloverCounter;
        uint16_t m_NextFrameBlockIndex;
        bool m_Exhausted = false;
        // Last SPS/PPS advertised through an imgdesc group. The imgdesc is only
        // re-sent when these change; repeating it per IDR makes the receiver
        // rebuild its decoder and drop the reference picture.
        std::vector<uint8_t> m_LastSps;
        std::vector<uint8_t> m_LastPps;
        bool m_HaveEmittedConfig = false;
        size_t m_ConfigGroupsEmitted = 0;
    };
}
