#include "H264RtpPacketizer.h"

#include <algorithm>
#include <cstdio>
#include <new>
#include <utility>

namespace OpenSidecar
{
    namespace
    {
        constexpr size_t RtpHeaderSize = 12;
        constexpr uint8_t FuAType = 28;

        struct NalRange
        {
            size_t Start;
            size_t End;
        };

        bool FindAnnexBPrefixes(
            const uint8_t* data,
            size_t size,
            std::vector<NalRange>& prefixes)
        {
            size_t position = 0;
            while (position < size)
            {
                size_t one = position + 2;
                while (one < size && data[one] != 1)
                {
                    ++one;
                }
                if (one >= size)
                {
                    break;
                }
                if (one < 2 || data[one - 1] != 0 || data[one - 2] != 0)
                {
                    position = one + 1;
                    continue;
                }

                size_t start = one - 2;
                while (start > position && data[start - 1] == 0)
                {
                    --start;
                }
                prefixes.push_back({ start, one + 1 });
                position = one + 1;
            }
            return !prefixes.empty();
        }

        bool ValidAccessUnit(
            const uint8_t* data,
            size_t size,
            const std::vector<NalRange>& prefixes)
        {
            for (size_t i = 0; i < prefixes.front().Start; ++i)
            {
                if (data[i] != 0)
                {
                    return false;
                }
            }
            for (size_t index = 0; index < prefixes.size(); ++index)
            {
                const size_t start = prefixes[index].End;
                const size_t end = index + 1 < prefixes.size()
                    ? prefixes[index + 1].Start
                    : size;
                if (start >= end) return false;
                const uint8_t nalType = data[start] & 0x1F;
                // Packetizer input is an Annex-B elementary stream. RTP
                // aggregation/fragmentation packet types (24..31) are wire
                // payloads, not NAL units, and must not be nested here.
                // Keep this in sync with the receiver's RFC 6184 type gate.
                if ((data[start] & 0x80) != 0 || nalType == 0 || nalType >= 24)
                {
                    return false;
                }
            }
            return true;
        }

        HRESULT AppendNalPayloads(
            const uint8_t* data,
            const NalRange& nal,
            size_t maxPayloadSize,
            std::vector<std::vector<uint8_t>>& payloads)
        {
            const size_t nalSize = nal.End - nal.Start;
            if (nalSize <= maxPayloadSize)
            {
                payloads.emplace_back(data + nal.Start, data + nal.End);
                return S_OK;
            }
            if (nalSize < 2 || maxPayloadSize <= 2)
            {
                return E_INVALIDARG;
            }

            const uint8_t header = data[nal.Start];
            const uint8_t fuIndicator = static_cast<uint8_t>((header & 0xE0) | FuAType);
            const uint8_t nalType = header & 0x1F;
            const size_t fragmentDataSize = maxPayloadSize - 2;
            const size_t sourceSize = nalSize - 1;
            size_t offset = 0;
            while (offset < sourceSize)
            {
                const size_t count = (std::min)(fragmentDataSize, sourceSize - offset);
                const bool first = offset == 0;
                const bool last = offset + count == sourceSize;
                const uint8_t fuHeader = static_cast<uint8_t>(
                    (first ? 0x80 : 0) | (last ? 0x40 : 0) | nalType);
                std::vector<uint8_t> payload;
                payload.reserve(count + 2);
                payload.push_back(fuIndicator);
                payload.push_back(fuHeader);
                payload.insert(
                    payload.end(),
                    data + nal.Start + 1 + offset,
                    data + nal.Start + 1 + offset + count);
                payloads.push_back(std::move(payload));
                offset += count;
            }
            return S_OK;
        }

        constexpr size_t AppleRtpExtensionSize = 8; // 4 header + 4 data bytes

        inline void HexToBytes(const char* hex, std::vector<uint8_t>& out)
        {
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return 0;
            };
            for (size_t i = 0; hex[i] && hex[i + 1]; i += 2)
                out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
        }

        // Build the AVConference 0x92 config packet carrying SPS/PPS as an
        // avc1/avcC VisualSampleEntry (out-of-band parameter sets), recovered
        // from a live Mac->iPad capture. Clones the captured avc1 template
        // (patching width/height) and substitutes an avcC record built from the
        // supplied SPS/PPS.
        inline void BuildAppleConfigPacket(
            const uint8_t* sps, size_t spsLen,
            const uint8_t* pps, size_t ppsLen,
            uint16_t width, uint16_t height,
            std::vector<uint8_t>& out)
        {
            // avc1 VisualSampleEntry template (before the avcC box), 82 bytes.
            static const char* kPrefixHex =
                "61766331000000000000ffff000000000000000000000200000002000aac020000480000004800000000"
                "0000000105482e32363400000000000000000000000000000000000000000000000000000018ffff";
            // colr + pasp boxes that follow the avcC box, 38 bytes.
            static const char* kSuffixHex =
                "00000012636f6c726e636c63000c000d0001000000107061737000000001"
                "0000000100000000";
            std::vector<uint8_t> prefix, suffix;
            HexToBytes(kPrefixHex, prefix);
            HexToBytes(kSuffixHex, suffix);
            if (prefix.size() >= 32 && width && height)
            {
                prefix[28] = static_cast<uint8_t>(width >> 8);
                prefix[29] = static_cast<uint8_t>(width);
                prefix[30] = static_cast<uint8_t>(height >> 8);
                prefix[31] = static_cast<uint8_t>(height);
            }
            // avcC record: ver1, profile/compat/level from SPS, 4-byte NAL len.
            std::vector<uint8_t> rec;
            rec.push_back(0x01);
            rec.push_back(spsLen >= 4 ? sps[1] : 0x64);
            rec.push_back(spsLen >= 4 ? sps[2] : 0x00);
            rec.push_back(spsLen >= 4 ? sps[3] : 0x34);
            rec.push_back(0xff);                 // lengthSizeMinusOne = 3
            rec.push_back(0xe1);                 // reserved(111) | numSPS=1
            rec.push_back(static_cast<uint8_t>(spsLen >> 8));
            rec.push_back(static_cast<uint8_t>(spsLen));
            rec.insert(rec.end(), sps, sps + spsLen);
            rec.push_back(0x01);                 // numPPS = 1
            rec.push_back(static_cast<uint8_t>(ppsLen >> 8));
            rec.push_back(static_cast<uint8_t>(ppsLen));
            rec.insert(rec.end(), pps, pps + ppsLen);
            // avcC box = [u32 size]['avcC'][record]
            const uint32_t boxSize = static_cast<uint32_t>(8 + rec.size());
            std::vector<uint8_t> avc1(prefix);
            avc1.push_back(static_cast<uint8_t>(boxSize >> 24));
            avc1.push_back(static_cast<uint8_t>(boxSize >> 16));
            avc1.push_back(static_cast<uint8_t>(boxSize >> 8));
            avc1.push_back(static_cast<uint8_t>(boxSize));
            avc1.push_back('a'); avc1.push_back('v'); avc1.push_back('c'); avc1.push_back('C');
            avc1.insert(avc1.end(), rec.begin(), rec.end());
            avc1.insert(avc1.end(), suffix.begin(), suffix.end());
            // 0x92 imgdesc header. The live Mac stream uses the fixed 4-byte
            // magic 0xA3C0E692 ("92 e6 c0 a3"); the iPad's ReadFrameSliceHeader
            // compares exactly those bytes (`cmpl $0xa3c0e692,(%rsi)`) before
            // treating the reconstructed chunk as an image description, so this
            // field must never carry a frame index.
            // In ISO BMFF, the 'avc1' box size includes its own 4-byte length field.
            const uint32_t len = static_cast<uint32_t>(4 + avc1.size());
            out.clear();
            out.push_back(0x92);
            out.push_back(0xe6);
            out.push_back(0xc0);
            out.push_back(0xa3);
            out.push_back(static_cast<uint8_t>(len >> 24));
            out.push_back(static_cast<uint8_t>(len >> 16));
            out.push_back(static_cast<uint8_t>(len >> 8));
            out.push_back(static_cast<uint8_t>(len));
            out.insert(out.end(), avc1.begin(), avc1.end());
        }

        HRESULT AppendRtpPackets(
            const H264RtpPacketizerConfig& config,
            uint32_t timestamp,
            uint16_t& sequence,
            uint32_t& rolloverCounter,
            bool& exhausted,
            uint16_t frameBlockIndex,
            const std::vector<std::vector<uint8_t>>& payloads,
            std::vector<H264RtpPacket>& packets)
        {
            if (exhausted && !payloads.empty())
            {
                return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
            }
            const bool emitExtension = config.EmitAppleRtpExtension;
            const size_t headerSize = RtpHeaderSize + (emitExtension ? AppleRtpExtensionSize : 0);
            // The media-packet count the iPad reads as videoPacketsExpected is
            // the number of RTP packets in this access unit.
            const uint16_t mediaPacketCount = static_cast<uint16_t>(payloads.size());
            packets.reserve(payloads.size());
            for (size_t index = 0; index < payloads.size(); ++index)
            {
                if (exhausted)
                {
                    return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
                }
                const bool marker = index + 1 == payloads.size();
                H264RtpPacket packet;
                packet.Sequence = sequence;
                packet.RolloverCounter = rolloverCounter;
                packet.PacketIndex = (static_cast<uint64_t>(rolloverCounter) << 16) | sequence;
                packet.Timestamp = timestamp;
                packet.Marker = marker;
                packet.Bytes.resize(headerSize + payloads[index].size());
                packet.Bytes[0] = emitExtension ? 0x90 : 0x80; // X bit set for the extension
                packet.Bytes[1] = static_cast<uint8_t>(config.PayloadType | (marker ? 0x80 : 0));
                packet.Bytes[2] = static_cast<uint8_t>(sequence >> 8);
                packet.Bytes[3] = static_cast<uint8_t>(sequence);
                packet.Bytes[4] = static_cast<uint8_t>(timestamp >> 24);
                packet.Bytes[5] = static_cast<uint8_t>(timestamp >> 16);
                packet.Bytes[6] = static_cast<uint8_t>(timestamp >> 8);
                packet.Bytes[7] = static_cast<uint8_t>(timestamp);
                packet.Bytes[8] = static_cast<uint8_t>(config.Ssrc >> 24);
                packet.Bytes[9] = static_cast<uint8_t>(config.Ssrc >> 16);
                packet.Bytes[10] = static_cast<uint8_t>(config.Ssrc >> 8);
                packet.Bytes[11] = static_cast<uint8_t>(config.Ssrc);
                if (emitExtension)
                {
                    // Apple AVConference RTP header extension:
                    // profile(16) | length=0x0001 word | mediaCount(16) | blockIndex(16)
                    packet.Bytes[12] = static_cast<uint8_t>(config.AppleRtpExtensionProfile >> 8);
                    packet.Bytes[13] = static_cast<uint8_t>(config.AppleRtpExtensionProfile);
                    packet.Bytes[14] = 0x00;
                    packet.Bytes[15] = 0x01;
                    packet.Bytes[16] = static_cast<uint8_t>(mediaPacketCount >> 8);
                    packet.Bytes[17] = static_cast<uint8_t>(mediaPacketCount);
                    packet.Bytes[18] = static_cast<uint8_t>(frameBlockIndex >> 8);
                    packet.Bytes[19] = static_cast<uint8_t>(frameBlockIndex);
                }
                std::copy(
                    payloads[index].begin(), payloads[index].end(),
                    packet.Bytes.begin() + headerSize);
                packets.push_back(std::move(packet));

                if (sequence == 0xFFFF)
                {
                    sequence = 0;
                    if (rolloverCounter == 0xFFFFFFFF)
                    {
                        exhausted = true;
                    }
                    else
                    {
                        ++rolloverCounter;
                    }
                }
                else
                {
                    ++sequence;
                }
            }
            return S_OK;
        }
    }

    H264RtpPacketizer::H264RtpPacketizer(const H264RtpPacketizerConfig& config)
        : m_Config(config),
          m_NextSequence(config.InitialSequence),
          m_NextRolloverCounter(config.InitialRolloverCounter),
          m_NextFrameBlockIndex(config.InitialFrameBlockIndex)
    {
    }

    HRESULT H264RtpPacketizer::PacketizeAccessUnit(
        const uint8_t* annexB,
        size_t size,
        uint32_t timestamp90Khz,
        std::vector<H264RtpPacket>& packets)
    {
        packets.clear();
        const size_t extensionSize = m_Config.EmitAppleRtpExtension ? AppleRtpExtensionSize : 0;
        if (!annexB || size == 0 || m_Config.PayloadType > 0x7F ||
            m_Config.MaxPacketSize < RtpHeaderSize + extensionSize + 3)
        {
            return E_INVALIDARG;
        }

        try
        {
            const size_t maxPayloadSize = m_Config.MaxPacketSize - RtpHeaderSize - extensionSize;
            // Each group is one logical frame: its RTP-extension media count is
            // the group's packet count and it is assigned its own block index.
            std::vector<std::vector<std::vector<uint8_t>>> groups;
            // Per-group RTP timestamp offset: the imgdesc group sits one tick
            // below the access unit it describes so the receiver assembles it
            // separately instead of appending it to the AVCC sample.
            std::vector<uint32_t> groupTimestampOffsets;
            if (m_Config.RawAccessUnitFragmentation)
            {
                std::vector<NalRange> prefixes;
                if (!FindAnnexBPrefixes(annexB, size, prefixes) ||
                    !ValidAccessUnit(annexB, size, prefixes))
                {
                    return E_INVALIDARG;
                }
                std::vector<NalRange> nals;
                for (size_t index = 0; index < prefixes.size(); ++index)
                {
                    const size_t nalStart = prefixes[index].End;
                    const size_t nalEnd = index + 1 < prefixes.size()
                        ? prefixes[index + 1].Start : size;
                    if (nalStart >= nalEnd) { return E_INVALIDARG; }
                    nals.push_back({ nalStart, nalEnd });
                }
                if (m_Config.EmitAppleMediaHeader)
                {
                    // Out-of-band parameter sets: SPS (type 7) + PPS (type 8) are
                    // sent as a 0x92 avc1/avcC config packet; the 0x3d frame
                    // packets carry only a slice RBSP (that slice's NAL header
                    // stripped). The slice NAL type (IDR = 5) rides in the FU
                    // header, so the receiver can rebuild the NAL header.
                    const NalRange* sps = nullptr;
                    const NalRange* pps = nullptr;
                    std::vector<NalRange> slices;
                    for (const NalRange& nal : nals)
                    {
                        const uint8_t t = static_cast<uint8_t>(annexB[nal.Start] & 0x1F);
                        if (t == 7) { sps = &nal; continue; }
                        if (t == 8) { pps = &nal; continue; }
                        // VCL NAL types 1..5. Each one is an independent slice and
                        // must stay its own NAL unit: the Windows H.264 MFT emits
                        // several slices per access unit even when slice control is
                        // not applied, and concatenating their RBSPs into a single
                        // FU-B chain produces a syntactically invalid slice that the
                        // iPad's decoder rejects with kVTVideoDecoderBadDataErr
                        // (-12909).
                        if (t >= 1 && t <= 5) { slices.push_back(nal); }
                    }
                    uint16_t fidx = m_NextFrameBlockIndex;
                    // One packet group per access unit, exactly like the live Mac
                    // stream: the 0x92 imgdesc payload is the *first* packet of the
                    // IDR's group, so it shares the RTP timestamp, block index and
                    // media-packet count with the slices. The iPad merges packets by
                    // timestamp, so a separate imgdesc group makes
                    // videoPacketsExpected (1) disagree with the packets actually
                    // collected for that timestamp ("no end of frame ... missingMedia
                    // PacketsCount=-3") and the image description is never stored.
                    std::vector<uint8_t> cfgPayload;
                    if (sps && pps)
                    {
                        // Emit the imgdesc only when the parameter sets change.
                        // The live Mac reference sends it once at startup; our
                        // encoder repeats SPS/PPS on every IDR, and a fresh
                        // imgdesc per keyframe makes the receiver rebuild its
                        // decoder, so the first P frame after each IDR then
                        // references a picture the new session never saw and is
                        // rejected with kVTVideoDecoderBadDataErr.
                        const uint8_t* spsBytes = annexB + sps->Start;
                        const size_t spsLen = sps->End - sps->Start;
                        const uint8_t* ppsBytes = annexB + pps->Start;
                        const size_t ppsLen = pps->End - pps->Start;
                        const bool changed =
                            m_HaveEmittedConfig != true ||
                            m_LastSps.size() != spsLen ||
                            m_LastPps.size() != ppsLen ||
                            !std::equal(m_LastSps.begin(), m_LastSps.end(), spsBytes) ||
                            !std::equal(m_LastPps.begin(), m_LastPps.end(), ppsBytes);
                        if (changed)
                        {
                            BuildAppleConfigPacket(
                                spsBytes, spsLen, ppsBytes, ppsLen,
                                m_Config.AppleVideoWidth, m_Config.AppleVideoHeight,
                                cfgPayload);
                            if (cfgPayload.size() > maxPayloadSize) { return E_INVALIDARG; }
                            m_LastSps.assign(spsBytes, spsBytes + spsLen);
                            m_LastPps.assign(ppsBytes, ppsBytes + ppsLen);
                            m_HaveEmittedConfig = true;
                        }
                    }
                    // RFC 6184 FU-B header, exactly as captured on the wire:
                    //   [0x3d = FU indicator (NRI 1, type 29)][FU header][DON BE16]
                    // The FU header is S(0x80) | E(0x40) | R(0x20) | NAL type(0x1f).
                    // There is NO extra sub-header: the slice RBSP follows the
                    // 4-byte FU-B header directly (verified against the live
                    // Mac->iPad DTrace plaintext). Start/end mark the slice, so a
                    // multi-slice access unit emits one S..E chain per slice, all
                    // sharing this access unit's timestamp, block index and media
                    // count.
                    constexpr size_t mediaHeaderSize = 4;
                    const size_t chunkSize = (maxPayloadSize > mediaHeaderSize + 1)
                        ? (maxPayloadSize - mediaHeaderSize) : 1;
                    std::vector<std::vector<uint8_t>> slicePayloads;
                    for (const NalRange& slice : slices)
                    {
                        const uint8_t nalType =
                            static_cast<uint8_t>(annexB[slice.Start] & 0x1F);
                        const size_t rbspStart = slice.Start + 1;
                        const size_t rbspSize =
                            (slice.End > rbspStart) ? (slice.End - rbspStart) : 0;
                        const size_t nchunks = rbspSize
                            ? (rbspSize + chunkSize - 1) / chunkSize : 1;
                        for (size_t ci = 0; ci < nchunks; ++ci)
                        {
                            const bool sof = (ci == 0);
                            const bool eof = (ci + 1 == nchunks);
                            std::vector<uint8_t> pl;
                            pl.push_back(0x3d);
                            pl.push_back(static_cast<uint8_t>(
                                (sof ? 0x80 : 0) | (eof ? 0x40 : 0) | nalType));
                            pl.push_back(static_cast<uint8_t>(fidx >> 8));
                            pl.push_back(static_cast<uint8_t>(fidx));
                            const size_t off = ci * chunkSize;
                            const size_t n = (off < rbspSize)
                                ? (std::min)(chunkSize, rbspSize - off) : 0;
                            pl.insert(pl.end(),
                                annexB + rbspStart + off,
                                annexB + rbspStart + off + n);
                            slicePayloads.push_back(std::move(pl));
                        }
                    }
                    if (!cfgPayload.empty())
                    {
                        // The image description travels in its OWN group, one RTP
                        // timestamp below the access unit it describes. The
                        // receiver parses it when that group completes
                        // (ReadFrameSliceHeader returns IMGDESC, width/height and
                        // the avcC get stored) and then fails to assemble a frame
                        // out of it, which is harmless. Keeping it out of the
                        // slice group matters: the assembled access unit is handed
                        // to VideoToolbox as AVCC, and an imgdesc chunk sitting in
                        // front of the slice would make the first "NAL" start with
                        // 0x92 (forbidden_zero_bit set), i.e.
                        // kVTVideoDecoderBadDataErr (-12909).
                        groups.push_back({ std::move(cfgPayload) });
                        groupTimestampOffsets.push_back(0xFFFFFFFFu); // ts - 1
                        ++m_ConfigGroupsEmitted;
                    }
                    groups.push_back(std::move(slicePayloads));
                    groupTimestampOffsets.push_back(0u);
                }
                else
                {
                    // AVCC / length-prefixed framing (single group).
                    std::vector<uint8_t> reconstructed;
                    for (const NalRange& nal : nals)
                    {
                        const size_t nalSize = nal.End - nal.Start;
                        if (nalSize > 0xFFFFFFFFull) { return E_INVALIDARG; }
                        reconstructed.push_back(static_cast<uint8_t>(nalSize >> 24));
                        reconstructed.push_back(static_cast<uint8_t>(nalSize >> 16));
                        reconstructed.push_back(static_cast<uint8_t>(nalSize >> 8));
                        reconstructed.push_back(static_cast<uint8_t>(nalSize));
                        reconstructed.insert(reconstructed.end(),
                            annexB + nal.Start, annexB + nal.End);
                    }
                    std::vector<std::vector<uint8_t>> payloads;
                    for (size_t offset = 0; offset < reconstructed.size(); offset += maxPayloadSize)
                    {
                        const size_t count = (std::min)(maxPayloadSize, reconstructed.size() - offset);
                        payloads.emplace_back(
                            reconstructed.begin() + offset, reconstructed.begin() + offset + count);
                    }
                    groups.push_back(std::move(payloads));
                    groupTimestampOffsets.push_back(0u);
                }
            }
            else
            {
                std::vector<NalRange> prefixes;
                if (!FindAnnexBPrefixes(annexB, size, prefixes) ||
                    !ValidAccessUnit(annexB, size, prefixes))
                {
                    return E_INVALIDARG;
                }
                std::vector<std::vector<uint8_t>> payloads;
                for (size_t index = 0; index < prefixes.size(); ++index)
                {
                    NalRange nal{
                        prefixes[index].End,
                        index + 1 < prefixes.size() ? prefixes[index + 1].Start : size,
                    };
                    const HRESULT hr = AppendNalPayloads(annexB, nal, maxPayloadSize, payloads);
                    if (FAILED(hr))
                    {
                        return hr;
                    }
                }
                groups.push_back(std::move(payloads));
                groupTimestampOffsets.push_back(0u);
            }

            uint16_t nextSequence = m_NextSequence;
            uint32_t nextRolloverCounter = m_NextRolloverCounter;
            bool exhausted = m_Exhausted;
            uint16_t frameIdx = m_NextFrameBlockIndex;
            std::vector<H264RtpPacket> result;
            for (size_t groupIndex = 0; groupIndex < groups.size(); ++groupIndex)
            {
                auto& group = groups[groupIndex];
                const uint32_t groupTimestamp = timestamp90Khz + groupTimestampOffsets[groupIndex];
                // Sanitized group-structure diagnostic (see
                // H264RtpPacketizerConfig::EmitGroupDiagnostics). Byte-1 of a
                // 0x3d payload is the FU-B header (S/E/R/type); a 0x92 payload
                // starts with the imgdesc magic 92 e6 c0 a3. No frame content is
                // printed, only the leading header bytes and the payload size.
                if (m_Config.EmitGroupDiagnostics)
                {
                    std::printf(
                        "{\"avc_group\":true,\"ts\":%u,\"block_index\":%u,"
                        "\"media_count\":%zu,\"payloads\":[",
                        groupTimestamp, static_cast<unsigned>(frameIdx),
                        group.size());
                    const size_t shown =
                        (std::min)(group.size(), static_cast<size_t>(8));
                    for (size_t pi = 0; pi < shown; ++pi)
                    {
                        const std::vector<uint8_t>& payload = group[pi];
                        const size_t hdrBytes =
                            (std::min)(payload.size(), static_cast<size_t>(4));
                        std::printf("%s{\"size\":%zu,\"hdr\":\"", pi ? "," : "",
                            payload.size());
                        for (size_t bi = 0; bi < hdrBytes; ++bi)
                        {
                            std::printf("%02x", payload[bi]);
                        }
                        std::printf("\"}");
                    }
                    if (group.size() > shown)
                    {
                        std::printf(",{\"omitted\":%zu}", group.size() - shown);
                    }
                    std::printf("]}\n");
                }
                const HRESULT hr = AppendRtpPackets(
                    m_Config, groupTimestamp, nextSequence, nextRolloverCounter,
                    exhausted, frameIdx, group, result);
                if (FAILED(hr))
                {
                    return hr;
                }
                // One block index per group/frame (wraps at 16 bits like the wire).
                if (m_Config.EmitAppleRtpExtension) { ++frameIdx; }
            }

            m_NextSequence = nextSequence;
            m_NextRolloverCounter = nextRolloverCounter;
            m_Exhausted = exhausted;
            m_NextFrameBlockIndex = frameIdx;
            packets.swap(result);
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            packets.clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            packets.clear();
            return E_FAIL;
        }
    }
}
