#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    constexpr size_t RapportFrameHeaderSize = 4;
    constexpr uint32_t RapportMaximumFrameBody = 0x00FFFFFF;

    inline bool DecodeRapportFrameHeader(
        const uint8_t* header,
        size_t size,
        uint8_t& tag,
        uint32_t& bodyLength)
    {
        if (!header || size != RapportFrameHeaderSize) { return false; }
        tag = header[0];
        bodyLength = (static_cast<uint32_t>(header[1]) << 16) |
            (static_cast<uint32_t>(header[2]) << 8) |
            static_cast<uint32_t>(header[3]);
        return true;
    }

    enum class RapportFrameFeedResult
    {
        Accepted,
        InvalidArgument,
        BufferLimitExceeded,
        MalformedHeader,
        AllocationFailure
    };

    // Incremental TCP framing only. Tags and encrypted payload semantics remain
    // caller-owned. A feed is bounded to at most one configured maximum frame.
    class RapportFrameDecoder
    {
    public:
        explicit RapportFrameDecoder(uint32_t maximumBody = RapportMaximumFrameBody)
            : m_MaximumBody(maximumBody)
        {
            if (maximumBody > RapportMaximumFrameBody)
            {
                m_Valid = false;
            }
        }

        RapportFrameFeedResult Feed(
            const uint8_t* data,
            size_t size,
            std::vector<std::vector<uint8_t>>& frames)
        {
            if (!m_Valid || (!data && size != 0))
            {
                return RapportFrameFeedResult::InvalidArgument;
            }
            const size_t limit = static_cast<size_t>(m_MaximumBody) + RapportFrameHeaderSize;
            if (size > limit || m_Buffer.size() > limit - size)
            {
                Reset();
                return RapportFrameFeedResult::BufferLimitExceeded;
            }
            try
            {
                if (size != 0) { m_Buffer.insert(m_Buffer.end(), data, data + size); }
                size_t offset = 0;
                while (m_Buffer.size() - offset >= RapportFrameHeaderSize)
                {
                    uint8_t tag = 0;
                    uint32_t bodyLength = 0;
                    if (!DecodeRapportFrameHeader(
                        m_Buffer.data() + offset, RapportFrameHeaderSize, tag, bodyLength) ||
                        bodyLength > m_MaximumBody)
                    {
                        Reset();
                        return RapportFrameFeedResult::MalformedHeader;
                    }
                    const size_t frameLength = RapportFrameHeaderSize + bodyLength;
                    if (m_Buffer.size() - offset < frameLength) { break; }
                    frames.emplace_back(
                        m_Buffer.begin() + static_cast<ptrdiff_t>(offset),
                        m_Buffer.begin() + static_cast<ptrdiff_t>(offset + frameLength));
                    offset += frameLength;
                }
                if (offset != 0)
                {
                    m_Buffer.erase(m_Buffer.begin(), m_Buffer.begin() + static_cast<ptrdiff_t>(offset));
                }
                return RapportFrameFeedResult::Accepted;
            }
            catch (...)
            {
                Reset();
                return RapportFrameFeedResult::AllocationFailure;
            }
        }

        size_t PendingBytes() const { return m_Buffer.size(); }
        void Reset() { m_Buffer.clear(); }

    private:
        uint32_t m_MaximumBody;
        bool m_Valid = true;
        std::vector<uint8_t> m_Buffer;
    };
}
