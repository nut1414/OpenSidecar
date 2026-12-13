#pragma once

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <new>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct NcmNtb16Limits
    {
        uint32_t MaxSize = 0;
        uint16_t Divisor = 0;
        uint16_t Remainder = 0;
        uint16_t Alignment = 0;
        uint16_t MaxDatagrams = 0; // Zero means use the local safety cap.
        uint16_t MaxFrame = 1514;
    };

    struct NcmNtb16DecodedBlock
    {
        uint16_t Sequence = 0;
        std::vector<std::vector<uint8_t>> Frames;
    };

    // Build bounded IN decode limits from the exact 28-byte class reply plus
    // values actually accepted by SET_NTB_INPUT_SIZE during NCM setup.
    inline bool ParseNcmNtb16InputLimits(
        const uint8_t* parameters,
        size_t size,
        uint32_t configuredInputSize,
        uint16_t configuredDatagrams,
        uint16_t maxFrame,
        NcmNtb16Limits& output)
    {
        output = {};
        if (!parameters || size != 28 || parameters[0] != 28 || parameters[1] != 0 ||
            (static_cast<uint16_t>(parameters[2] |
                (static_cast<uint16_t>(parameters[3]) << 8)) & 1) == 0 ||
            configuredInputSize < 32 || configuredInputSize > 0xFFFF || maxFrame < 14)
        {
            return false;
        }
        const uint32_t deviceInputSize = static_cast<uint32_t>(parameters[4]) |
            (static_cast<uint32_t>(parameters[5]) << 8) |
            (static_cast<uint32_t>(parameters[6]) << 16) |
            (static_cast<uint32_t>(parameters[7]) << 24);
        const uint16_t divisor = static_cast<uint16_t>(parameters[8] |
            (static_cast<uint16_t>(parameters[9]) << 8));
        const uint16_t remainder = static_cast<uint16_t>(parameters[10] |
            (static_cast<uint16_t>(parameters[11]) << 8));
        const uint16_t alignment = static_cast<uint16_t>(parameters[12] |
            (static_cast<uint16_t>(parameters[13]) << 8));
        if (deviceInputSize < configuredInputSize || divisor == 0 || remainder >= divisor ||
            alignment < 4 || (alignment & (alignment - 1)) != 0)
        {
            return false;
        }
        output.MaxSize = configuredInputSize;
        output.Divisor = divisor;
        output.Remainder = remainder;
        output.Alignment = alignment;
        output.MaxDatagrams = configuredDatagrams;
        output.MaxFrame = maxFrame;
        return true;
    }

    // Decode exactly one completed NTB16. A zero wBlockLength is accepted
    // only when the USB transport reports a successful short packet.
    inline bool DecodeNcmNtb16(
        const uint8_t* bytes,
        size_t size,
        const NcmNtb16Limits& limits,
        bool usbShortPacket,
        NcmNtb16DecodedBlock& output)
    {
        output = {};
        const size_t maxSize = std::min<size_t>(limits.MaxSize, 0xFFFFu);
        const uint16_t datagramCap = limits.MaxDatagrams == 0
            ? 256 : std::min<uint16_t>(limits.MaxDatagrams, 256);
        if (!bytes || size < 32 || size > maxSize || maxSize < 32 ||
            limits.Divisor == 0 || limits.Remainder >= limits.Divisor ||
            limits.Alignment < 4 || (limits.Alignment & (limits.Alignment - 1)) != 0 ||
            limits.MaxFrame < 14)
        {
            return false;
        }
        auto le16 = [bytes](size_t offset) -> uint16_t {
            return static_cast<uint16_t>(bytes[offset] |
                (static_cast<uint16_t>(bytes[offset + 1]) << 8));
        };
        if (bytes[0] != 'N' || bytes[1] != 'C' || bytes[2] != 'M' || bytes[3] != 'H' ||
            le16(4) != 12)
        {
            return false;
        }
        const uint16_t sequence = le16(6);
        const uint16_t blockLength = le16(8);
        if (blockLength == 0)
        {
            if (!usbShortPacket || size >= maxSize) { return false; }
        }
        else if (blockLength != size)
        {
            return false;
        }

        std::vector<std::pair<size_t, size_t>> regions;
        std::vector<uint16_t> visited;
        std::vector<std::vector<uint8_t>> frames;
        try
        {
            regions.emplace_back(0, 12);
            uint16_t table = le16(10);
            while (table != 0)
            {
                if (visited.size() >= 32 ||
                    std::find(visited.begin(), visited.end(), table) != visited.end() ||
                    table < 12 || table % limits.Alignment != 0 ||
                    static_cast<size_t>(table) + 8 > size)
                {
                    return false;
                }
                visited.push_back(table);
                const size_t tableOffset = table;
                const uint16_t tableLength = le16(tableOffset + 4);
                if (bytes[tableOffset] != 'N' || bytes[tableOffset + 1] != 'C' ||
                    bytes[tableOffset + 2] != 'M' || bytes[tableOffset + 3] != '0' ||
                    tableLength < 16 || tableLength % 4 != 0 ||
                    tableOffset + tableLength > size)
                {
                    return false;
                }
                const uint16_t nextTable = le16(tableOffset + 6);
                regions.emplace_back(tableOffset, tableOffset + tableLength);
                bool terminated = false;
                const size_t tableEnd = tableOffset + tableLength;
                for (size_t entry = tableOffset + 8; entry + 4 <= tableEnd; entry += 4)
                {
                    const uint16_t start = le16(entry);
                    const uint16_t length = le16(entry + 2);
                    if (start == 0 || length == 0)
                    {
                        if (start != 0 || length != 0) { return false; }
                        terminated = true;
                        continue;
                    }
                    if (terminated || frames.size() >= datagramCap || start < 12 ||
                        static_cast<size_t>(start) + length > size ||
                        (static_cast<size_t>(start) + 14) % limits.Divisor != limits.Remainder ||
                        length < 14 || length > limits.MaxFrame)
                    {
                        return false;
                    }
                    regions.emplace_back(start, static_cast<size_t>(start) + length);
                    frames.emplace_back(bytes + start, bytes + start + length);
                }
                if (!terminated) { return false; }
                table = nextTable;
            }
            if (visited.empty() || frames.empty()) { return false; }
            std::sort(regions.begin(), regions.end());
            for (size_t i = 1; i < regions.size(); ++i)
            {
                if (regions[i - 1].second > regions[i].first) { return false; }
            }
        }
        catch (const std::bad_alloc&)
        {
            return false;
        }
        output.Sequence = sequence;
        output.Frames = std::move(frames);
        return true;
    }

    class NcmNtb16Receiver
    {
    public:
        explicit NcmNtb16Receiver(const NcmNtb16Limits& limits) : m_Limits(limits) {}

        bool Feed(
            const uint8_t* bytes,
            size_t size,
            bool usbShortPacket,
            std::vector<NcmNtb16DecodedBlock>& output)
        {
            output.clear();
            if (m_Failed || (!bytes && size != 0) || size > 1024u * 1024u)
            {
                m_Failed = true;
                return false;
            }
            std::vector<NcmNtb16DecodedBlock> completed;
            try
            {
                if (size) { m_Buffer.insert(m_Buffer.end(), bytes, bytes + size); }
                const size_t maxSize = std::min<size_t>(m_Limits.MaxSize, 0xFFFFu);
                // A single USB read may contain many small NTBs. Track a
                // cursor and compact once below; erasing every decoded block
                // from the front repeatedly shifts the remaining bytes and
                // makes a valid packed transfer quadratic to process.
                size_t consumed = 0;
                while (m_Buffer.size() - consumed >= 12)
                {
                    const uint8_t* current = m_Buffer.data() + consumed;
                    if (current[0] != 'N' || current[1] != 'C' ||
                        current[2] != 'M' || current[3] != 'H' ||
                        current[4] != 12 || current[5] != 0)
                    {
                        m_Failed = true;
                        break;
                    }
                    const uint16_t blockLength = static_cast<uint16_t>(current[8] |
                        (static_cast<uint16_t>(current[9]) << 8));
                    if (blockLength == 0)
                    {
                        if (!usbShortPacket) { break; }
                        NcmNtb16DecodedBlock block{};
                        if (!DecodeNcmNtb16(current, m_Buffer.size() - consumed,
                                m_Limits, true, block))
                        {
                            m_Failed = true;
                            break;
                        }
                        completed.push_back(std::move(block));
                        consumed = m_Buffer.size();
                        break;
                    }
                    if (blockLength < 32 || blockLength > maxSize)
                    {
                        m_Failed = true;
                        break;
                    }
                    if (m_Buffer.size() - consumed < blockLength)
                    {
                        if (usbShortPacket) { m_Failed = true; }
                        break;
                    }
                    NcmNtb16DecodedBlock block{};
                    if (!DecodeNcmNtb16(current, blockLength,
                            m_Limits, false, block))
                    {
                        m_Failed = true;
                        break;
                    }
                    completed.push_back(std::move(block));
                    consumed += blockLength;
                }
                const size_t pendingBytes = m_Buffer.size() - consumed;
                if (!m_Failed && usbShortPacket && pendingBytes != 0)
                {
                    m_Failed = true; // Short packet truncated a header or explicit NTB.
                }
                if (!m_Failed)
                {
                    if (pendingBytes > maxSize) m_Failed = true;
                    else if (consumed != 0)
                    {
                        m_Buffer.erase(m_Buffer.begin(), m_Buffer.begin() + consumed);
                    }
                }
            }
            catch (const std::bad_alloc&)
            {
                m_Failed = true;
            }
            if (m_Failed)
            {
                m_Buffer.clear();
                return false;
            }
            output = std::move(completed);
            return true;
        }

        void Reset()
        {
            m_Buffer.clear();
            m_Failed = false;
        }

        bool Failed() const { return m_Failed; }
        size_t PendingBytes() const { return m_Buffer.size(); }

    private:
        NcmNtb16Limits m_Limits;
        std::vector<uint8_t> m_Buffer;
        bool m_Failed = false;
    };

    // Encode one NCM 1.0 NTB16 containing CRC-free Ethernet datagrams.
    // Limits must come from the selected interface's validated OUT parameters.
    // This codec has no USB side effects and must not be mistaken for session admission.
    inline bool EncodeNcmNtb16(
        const std::vector<std::vector<uint8_t>>& frames,
        const NcmNtb16Limits& limits,
        uint16_t sequence,
        std::vector<uint8_t>& output)
    {
        output.clear();
        const uint32_t maxSize = std::min<uint32_t>(limits.MaxSize, 0xFFFFu);
        const uint16_t datagramCap = limits.MaxDatagrams == 0
            ? 256 : std::min<uint16_t>(limits.MaxDatagrams, 256);
        if (frames.empty() || frames.size() > datagramCap || maxSize < 32 ||
            limits.Divisor == 0 || limits.Remainder >= limits.Divisor ||
            limits.Alignment < 4 || (limits.Alignment & (limits.Alignment - 1)) != 0 ||
            limits.MaxFrame < 14)
        {
            return false;
        }

        const size_t tableOffset = (12u + limits.Alignment - 1u) &
            ~static_cast<size_t>(limits.Alignment - 1u);
        const size_t tableLength = 8u + 4u * (frames.size() + 1u);
        size_t end = tableOffset + tableLength;
        if (end > maxSize || tableOffset > 0xFFFF || tableLength > 0xFFFF)
        {
            return false;
        }

        std::vector<uint16_t> offsets;
        std::vector<uint16_t> lengths;
        try
        {
            offsets.reserve(frames.size());
            lengths.reserve(frames.size());
            for (const auto& frame : frames)
            {
                if (frame.size() < 14 || frame.size() > limits.MaxFrame || frame.size() > 0xFFFF)
                {
                    return false;
                }
                const size_t offsetWithinDivisor = (end + 14u) % limits.Divisor;
                const size_t padding = (limits.Remainder + limits.Divisor - offsetWithinDivisor) % limits.Divisor;
                const size_t start = end + padding;
                if (start > 0xFFFF || start + frame.size() > maxSize || start + frame.size() > 0xFFFF)
                {
                    return false;
                }
                offsets.push_back(static_cast<uint16_t>(start));
                lengths.push_back(static_cast<uint16_t>(frame.size()));
                end = start + frame.size();
            }

            output.assign(end, 0);
        }
        catch (const std::bad_alloc&)
        {
            output.clear();
            return false;
        }

        auto put16 = [&output](size_t offset, uint16_t value) {
            output[offset] = static_cast<uint8_t>(value);
            output[offset + 1] = static_cast<uint8_t>(value >> 8);
        };
        // NTH16
        output[0] = 'N'; output[1] = 'C'; output[2] = 'M'; output[3] = 'H';
        put16(4, 12); put16(6, sequence); put16(8, static_cast<uint16_t>(end));
        put16(10, static_cast<uint16_t>(tableOffset));
        // NDP16 without CRC; the zero-initialized final pair is its terminator.
        output[tableOffset] = 'N'; output[tableOffset + 1] = 'C';
        output[tableOffset + 2] = 'M'; output[tableOffset + 3] = '0';
        put16(tableOffset + 4, static_cast<uint16_t>(tableLength));
        put16(tableOffset + 6, 0);
        for (size_t i = 0; i < frames.size(); ++i)
        {
            const size_t entry = tableOffset + 8 + i * 4;
            put16(entry, offsets[i]); put16(entry + 2, lengths[i]);
            std::copy(frames[i].begin(), frames[i].end(), output.begin() + offsets[i]);
        }
        return true;
    }

    // Reassign the NTH16 sequence at the USB-function boundary. TCP/control
    // and RTP/media producers may each create NTBs independently, but the
    // active NCM interface has one sequence across every OUT transfer.
    inline bool RewriteNcmNtb16Sequence(uint8_t* bytes, size_t size,
        const NcmNtb16Limits& limits, uint16_t sequence)
    {
        NcmNtb16DecodedBlock validated{};
        if (!DecodeNcmNtb16(bytes, size, limits, false, validated)) return false;
        bytes[6] = static_cast<uint8_t>(sequence);
        bytes[7] = static_cast<uint8_t>(sequence >> 8);
        return true;
    }

    // Serialize independent producers through one interface-wide NTH16
    // sequence. The callback performs the actual bulk write; the counter only
    // advances when that write succeeds.
    class NcmNtb16OutputSequencer final
    {
    public:
        enum class Result { Written, InvalidBlock, WriteFailed };

        explicit NcmNtb16OutputSequencer(uint16_t firstSequence = 0) noexcept
            : m_NextSequence(firstSequence) {}

        template<class Writer>
        Result Write(uint8_t* bytes, size_t size, const NcmNtb16Limits& limits,
            Writer&& writer)
        {
            std::lock_guard<std::mutex> lock(m_Mutex);
            if (!RewriteNcmNtb16Sequence(bytes, size, limits, m_NextSequence))
                return Result::InvalidBlock;
            bool written = false;
            try { written = writer(bytes, size); }
            catch (...) { return Result::WriteFailed; }
            if (!written) return Result::WriteFailed;
            ++m_NextSequence;
            return Result::Written;
        }

        uint16_t NextSequence() const noexcept
        {
            std::lock_guard<std::mutex> lock(m_Mutex);
            return m_NextSequence;
        }

        void Reset(uint16_t firstSequence = 0) noexcept
        {
            std::lock_guard<std::mutex> lock(m_Mutex);
            m_NextSequence = firstSequence;
        }

    private:
        mutable std::mutex m_Mutex;
        uint16_t m_NextSequence = 0;
    };
}
