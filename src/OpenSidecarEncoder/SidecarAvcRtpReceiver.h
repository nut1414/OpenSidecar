#pragma once

#include "H264RtpDepacketizer.h"
#include "Suite5RtpTransform.h"

#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    struct SidecarAvcRtpReceiverConfig
    {
        uint8_t PayloadType = 96;
        uint32_t Ssrc = 0;
        uint32_t InitialRolloverCounter = 0;
        size_t MaxAccessUnitSize = 16 * 1024 * 1024;
    };

    struct SidecarAvcRtpReceiverStats
    {
        uint64_t PacketsAccepted = 0;
        uint64_t AccessUnitsCompleted = 0;
        uint64_t PacketsRejected = 0;
    };

    // Receives the current suite-5 profile: bare RTP v2 with the first 12
    // bytes clear and the payload transformed using the SRTP-shaped packet
    // index. This transform/profile still needs live-device confirmation.
    class SidecarAvcRtpReceiver
    {
    public:
        explicit SidecarAvcRtpReceiver(const SidecarAvcRtpReceiverConfig& config);

        HRESULT Initialize(
            const uint8_t* MediaKeyContext,
            size_t MediaKeyContextSize);
        HRESULT InitializeForSidecarSession(
            const uint8_t* StreamKey,
            size_t StreamKeySize,
            const SidecarSessionId& SessionId);

        HRESULT ProcessEncryptedRtpPacket(
            const uint8_t* Packet,
            size_t PacketSize,
            bool& AccessUnitComplete,
            std::vector<uint8_t>& AnnexB,
            uint32_t* AccessUnitTimestamp = nullptr);

        const SidecarAvcRtpReceiverStats& Stats() const { return m_Stats; }
        void Reset();

    private:
        HRESULT EstimatePacketIndex(uint16_t Sequence, uint64_t& PacketIndex) const;
        void CommitPacketIndex(uint64_t PacketIndex);

        SidecarAvcRtpReceiverConfig m_Config;
        H264RtpDepacketizer m_Depacketizer;
        Suite5RtpCipher m_Cipher;
        SidecarAvcRtpReceiverStats m_Stats;
        uint64_t m_HighestPacketIndex = 0;
        uint64_t m_ReplayBitmap = 0;
        bool m_HavePacketIndex = false;
        bool m_Initialized = false;
    };
}
