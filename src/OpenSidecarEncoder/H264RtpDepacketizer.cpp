#include "H264RtpDepacketizer.h"

#include <new>

namespace OpenSidecar
{
    namespace
    {
        constexpr uint8_t NalTypeMask = 0x1F;
        constexpr uint8_t FuAType = 28;
        constexpr uint8_t ForbiddenZeroBit = 0x80;
        constexpr uint8_t AnnexBStartCode[] = { 0, 0, 0, 1 };
    }

    H264RtpDepacketizer::H264RtpDepacketizer(const H264RtpDepacketizerConfig& config)
        : m_Config(config)
    {
    }

    void H264RtpDepacketizer::Reset()
    {
        m_HaveSequence = false;
        m_HaveTimestamp = false;
        m_FuActive = false;
        m_DroppingTimestamp = false;
        m_NextSequence = 0;
        m_Timestamp = 0;
        m_DroppedTimestamp = 0;
        m_AccessUnit.clear();
    }

    HRESULT H264RtpDepacketizer::FeedRtpPacket(
        const uint8_t* packet,
        size_t packetSize,
        bool& accessUnitComplete,
        std::vector<uint8_t>& annexB,
        uint32_t* accessUnitTimestamp)
    {
        accessUnitComplete = false;
        annexB.clear();
        if (accessUnitTimestamp) *accessUnitTimestamp = 0;
        if (!packet || packetSize < 13 || m_Config.PayloadType > 0x7F ||
            m_Config.MaxAccessUnitSize < 5)
        {
            return E_INVALIDARG;
        }

        // Sidecar's current profile uses a bare 12-byte RTP header. CSRCs,
        // header extensions, padding, and RTP variants are rejected until
        // their exact wire profile is negotiated and implemented.
        const uint8_t first = packet[0];
        const uint8_t second = packet[1];
        if ((first >> 6) != 2 || (first & 0x3F) != 0 ||
            (second & 0x7F) != m_Config.PayloadType || (first & 0x20) != 0)
        {
            Reset();
            return E_INVALIDARG;
        }

        const uint16_t sequence = static_cast<uint16_t>(
            (static_cast<uint16_t>(packet[2]) << 8) | packet[3]);
        const uint32_t timestamp =
            (static_cast<uint32_t>(packet[4]) << 24) |
            (static_cast<uint32_t>(packet[5]) << 16) |
            (static_cast<uint32_t>(packet[6]) << 8) |
            static_cast<uint32_t>(packet[7]);
        const uint32_t ssrc =
            (static_cast<uint32_t>(packet[8]) << 24) |
            (static_cast<uint32_t>(packet[9]) << 16) |
            (static_cast<uint32_t>(packet[10]) << 8) |
            static_cast<uint32_t>(packet[11]);
        const bool marker = (second & 0x80) != 0;
        const uint8_t* payload = packet + 12;
        const size_t payloadSize = packetSize - 12;
        const uint8_t nalType = payload[0] & NalTypeMask;
        if (ssrc != m_Config.Ssrc || (payload[0] & ForbiddenZeroBit) != 0 ||
            nalType == 0 || (nalType >= 24 && nalType != FuAType))
        {
            Reset();
            return E_INVALIDARG;
        }

        if (m_DroppingTimestamp && timestamp == m_DroppedTimestamp)
        {
            m_HaveSequence = true;
            m_NextSequence = static_cast<uint16_t>(sequence + 1);
            return S_OK;
        }

        const bool sequenceGap = m_HaveSequence && sequence != m_NextSequence;
        const bool timestampChanged = m_HaveTimestamp && timestamp != m_Timestamp;
        if (sequenceGap)
        {
            Reset();
            // Even with no buffered timestamp, the missing sequence may have
            // been the first packet of this access unit. Discard every packet
            // carrying this timestamp, including packets after a marked gap
            // packet, until the next timestamp establishes a clean boundary.
            m_DroppingTimestamp = true;
            m_DroppedTimestamp = timestamp;
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        if (m_DroppingTimestamp || timestampChanged)
        {
            // A clean sequence boundary with a new timestamp ends any damaged
            // access unit and permits this packet to start the next one.
            Reset();
        }
        if (m_AccessUnit.size() > m_Config.MaxAccessUnitSize)
        {
            Reset();
            return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
        }

        try
        {
            if (nalType == FuAType)
            {
                if (payloadSize < 3)
                {
                    Reset();
                    return E_INVALIDARG;
                }
                const uint8_t fuHeader = payload[1];
                const bool start = (fuHeader & 0x80) != 0;
                const bool end = (fuHeader & 0x40) != 0;
                const uint8_t originalType = fuHeader & NalTypeMask;
                if ((fuHeader & 0x20) != 0 || originalType == 0 ||
                    originalType >= 24 || originalType == FuAType || (start && end) ||
                    (start == m_FuActive))
                {
                    Reset();
                    return E_INVALIDARG;
                }

                const size_t fragmentSize = payloadSize - 2;
                const size_t additionalSize = fragmentSize + (start ? 5 : 0);
                if (additionalSize > m_Config.MaxAccessUnitSize ||
                    m_AccessUnit.size() > m_Config.MaxAccessUnitSize - additionalSize)
                {
                    Reset();
                    return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
                }
                if (start)
                {
                    m_AccessUnit.insert(m_AccessUnit.end(),
                        std::begin(AnnexBStartCode), std::end(AnnexBStartCode));
                    m_AccessUnit.push_back(static_cast<uint8_t>(
                        (payload[0] & 0xE0) | originalType));
                    m_FuActive = true;
                }
                m_AccessUnit.insert(m_AccessUnit.end(), payload + 2, payload + payloadSize);
                if (end) m_FuActive = false;
            }
            else
            {
                if (m_FuActive || payloadSize > m_Config.MaxAccessUnitSize - 4 ||
                    m_AccessUnit.size() > m_Config.MaxAccessUnitSize - 4 - payloadSize)
                {
                    const bool hadActiveFu = m_FuActive;
                    Reset();
                    return hadActiveFu
                        ? HRESULT_FROM_WIN32(ERROR_INVALID_DATA)
                        : HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
                }
                m_AccessUnit.insert(m_AccessUnit.end(),
                    std::begin(AnnexBStartCode), std::end(AnnexBStartCode));
                m_AccessUnit.insert(m_AccessUnit.end(), payload, payload + payloadSize);
            }

            if (marker)
            {
                if (m_FuActive || m_AccessUnit.empty())
                {
                    Reset();
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                annexB.swap(m_AccessUnit);
                accessUnitComplete = true;
                if (accessUnitTimestamp) *accessUnitTimestamp = timestamp;
                m_AccessUnit.clear();
                m_HaveTimestamp = false;
            }

            m_HaveSequence = true;
            m_NextSequence = static_cast<uint16_t>(sequence + 1);
            if (!marker)
            {
                m_HaveTimestamp = true;
                m_Timestamp = timestamp;
            }
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            Reset();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            Reset();
            return E_FAIL;
        }
    }
}
