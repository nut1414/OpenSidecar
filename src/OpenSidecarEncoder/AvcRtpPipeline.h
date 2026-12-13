#pragma once

#include "H264RtpPacketizer.h"
#include "Suite5RtpTransform.h"

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace OpenSidecar
{
    // Convert a 100 ns input timestamp into an RTP timestamp at the given
    // clock rate. Sidecar's AVConference receiver clocks video at 24 kHz,
    // while RFC 6184 RTP elsewhere uses 90 kHz, so the rate is explicit.
    inline uint32_t AvcRtpTimestampForHns(int64_t TimeHns, uint32_t ClockRateHz)
    {
        if (TimeHns < 0 || ClockRateHz == 0) return 0;
        constexpr uint64_t ticksPerSecond = 10000000ull;
        const uint64_t ticks = static_cast<uint64_t>(TimeHns);
        const uint64_t seconds = ticks / ticksPerSecond;
        const uint64_t remainder = ticks % ticksPerSecond;
        return static_cast<uint32_t>(
            (seconds * ClockRateHz +
                remainder * ClockRateHz / ticksPerSecond) & 0xFFFFFFFFull);
    }

    // Return S_OK only after accepting the complete packet. Any other result,
    // including S_FALSE, stops the stream because the RTP sequence has advanced.
    using EncryptedRtpPacketSink = HRESULT(CALLBACK*)(
        const uint8_t* PacketBytes,
        size_t PacketSize,
        const H264RtpPacket& ClearPacketMetadata,
        void* Context);

    struct AvcRtpPipelineStats
    {
        uint64_t AccessUnitsAccepted = 0;
        uint64_t PacketsAcceptedBySink = 0;
        // RTP payload octets (clear bytes after the RTP header/extension) in
        // packets accepted by the sink. The RTCP sender report carries this
        // as its 32-bit sender octet count.
        uint64_t PayloadOctetsAcceptedBySink = 0;
    };

    // Serial, caller-configured Annex-B AVC -> RTP -> suite-5 model pipeline.
    // The sink owns network delivery; this class does not select a peer or route.
    class AvcRtpPipeline
    {
    public:
        AvcRtpPipeline(
            const H264RtpPacketizerConfig& PacketizerConfig,
            size_t RtpClearPrefixLength);

        HRESULT Initialize(
            const uint8_t* MediaKeyContext,
            size_t MediaKeyContextSize,
            EncryptedRtpPacketSink Sink,
            void* SinkContext);

        HRESULT InitializeWithCallerSuppliedSessionId(
            const uint8_t* StreamKey,
            size_t StreamKeySize,
            const CallerSuppliedSidecarSessionId& SessionId,
            EncryptedRtpPacketSink Sink,
            void* SinkContext);

        HRESULT SendAccessUnit(
            const uint8_t* AnnexB,
            size_t Size,
            int64_t TimeHns);

        // Encrypt one RTCP compound packet with the suite-5 SRTCP transform.
        // The SRTCP index is a 31-bit counter that is independent of the RTP
        // packet index. RTCP uses an 8-byte header, so this cannot reuse the
        // 12-byte RTP header validation of SendAccessUnit.
        HRESULT EncryptRtcpPacket(
            uint32_t Index,
            const uint8_t* Packet,
            size_t Size,
            std::vector<uint8_t>& Out);

        const AvcRtpPipelineStats& Stats() const { return m_Stats; }
        bool Failed() const noexcept { return m_Failed; }

    private:
        H264RtpPacketizerConfig m_Config;
        size_t m_ClearPrefixLength;
        H264RtpPacketizer m_Packetizer;
        Suite5RtpCipher m_Cipher;
        // SRTCP uses a distinct key set (cipher 3 / auth 4 / salt 5); the RTP
        // keys must not be reused for RTCP.
        Suite5RtpCipher m_RtcpCipher;
        EncryptedRtpPacketSink m_Sink = nullptr;
        void* m_SinkContext = nullptr;
        AvcRtpPipelineStats m_Stats;
        bool m_Initialized = false;
        bool m_Failed = false;
    };
}
