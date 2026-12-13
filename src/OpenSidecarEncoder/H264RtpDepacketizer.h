#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    struct H264RtpDepacketizerConfig
    {
        uint8_t PayloadType = 96;
        uint32_t Ssrc = 0;
        size_t MaxAccessUnitSize = 16 * 1024 * 1024;
    };

    // Reassembles one non-interleaved RFC 6184 access unit at a time.
    // The caller supplies suite-5-decrypted RTP bytes in arrival order.
    class H264RtpDepacketizer
    {
    public:
        explicit H264RtpDepacketizer(const H264RtpDepacketizerConfig& config);

        HRESULT FeedRtpPacket(
            const uint8_t* packet,
            size_t packetSize,
            bool& accessUnitComplete,
            std::vector<uint8_t>& annexB,
            uint32_t* accessUnitTimestamp = nullptr);

        void Reset();

    private:
        H264RtpDepacketizerConfig m_Config;
        bool m_HaveSequence = false;
        bool m_HaveTimestamp = false;
        bool m_FuActive = false;
        bool m_DroppingTimestamp = false;
        uint16_t m_NextSequence = 0;
        uint32_t m_Timestamp = 0;
        uint32_t m_DroppedTimestamp = 0;
        std::vector<uint8_t> m_AccessUnit;
    };
}
