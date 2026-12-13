#pragma once

#include "H264RtpPacketizer.h"
#include "MediaPacing.h"
#include "NcmIpv6UdpRtp.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    using NcmNtbWriteCallback = bool(CALLBACK*)(
        const uint8_t* NtbBytes, size_t NtbSize, DWORD& Win32Error, void* Context);

    // Bridges one encrypted RTP datagram to the existing NCM bulk-write owner.
    // Link addresses, ports, MTU and NCM limits remain caller-sourced; this
    // class performs no discovery, negotiation, or device access on its own.
    class NcmIpv6UdpRtpNtbSink final
    {
    public:
        NcmIpv6UdpRtpNtbSink(const NcmIpv6UdpRtpConfig& config,
            uint16_t initialNtbSequence, NcmNtbWriteCallback writer, void* context)
            : m_Config(config), m_NextSequence(initialNtbSequence),
              m_Writer(writer), m_Context(context)
        {
            // Default 1 preserves the historical one-NTB-per-packet behavior
            // (unit tests pin it). The hardware runner sets
            // OPENSIDECAR_RTP_BATCH=16; the bulk IOCTL per packet is the
            // dominant frame cost at 2732x2048.
            unsigned long batch = 1;
            wchar_t batchText[16]{};
            if (GetEnvironmentVariableW(L"OPENSIDECAR_RTP_BATCH", batchText,
                    static_cast<DWORD>(std::size(batchText))) > 0)
            {
                const unsigned long requested = wcstoul(batchText, nullptr, 10);
                if (requested >= 1 && requested <= 64) batch = requested;
            }
            m_BatchLimit = static_cast<size_t>(batch);
            if (config.Ncm.MaxDatagrams && m_BatchLimit > config.Ncm.MaxDatagrams)
                m_BatchLimit = config.Ncm.MaxDatagrams;
            if (m_BatchLimit < 1) m_BatchLimit = 1;
            m_ByteLimit = config.Ncm.MaxSize ? config.Ncm.MaxSize : 12000;
            m_ByteLimit = m_ByteLimit > 128 ? m_ByteLimit - 128 : m_ByteLimit;
            // Optional inter-NTB pacing. The iPad's NCM/UDP path drops a whole
            // NTB when a large frame arrives back-to-back; a short gap lets the
            // receive stack drain between USB transfers.
            unsigned long paceMs = 0;
            wchar_t paceText[16]{};
            if (GetEnvironmentVariableW(L"OPENSIDECAR_RTP_PACE_MS", paceText,
                    static_cast<DWORD>(std::size(paceText))) > 0)
            {
                const unsigned long requested = wcstoul(paceText, nullptr, 10);
                if (requested >= 1 && requested <= 20) paceMs = requested;
            }
            m_PaceMs = paceMs;
        }

        bool Failed() const noexcept { return m_Failed; }
        DWORD LastWriteError() const noexcept { return m_LastWriteError; }
        uint16_t NextNtbSequence() const noexcept { return m_NextSequence; }
        uint64_t PacketsWritten() const noexcept { return m_PacketsWritten; }
        uint64_t RtcpPacketsWritten() const noexcept { return m_RtcpPacketsWritten; }

        struct BatchTiming
        {
            unsigned writes = 0;
            unsigned waits = 0;
            double writeMs = 0;
            double waitMs = 0;
            double maxWriteMs = 0;
            double maxWaitMs = 0;
        };

        // Called by the sending thread at each telemetry interval.
        BatchTiming TakeBatchTiming() noexcept
        {
            const auto result = m_Timing;
            m_Timing = {};
            return result;
        }

        HRESULT Flush()
        {
            if (m_Failed) return E_FAIL;
            if (m_PendingFrames.empty()) return S_OK;
            const size_t frameCount = m_PendingFrames.size();
            std::vector<uint8_t> ntb;
            if (!EncodeNcmNtb16(m_PendingFrames, m_Config.Ncm,
                    m_NextSequence, ntb) || ntb.empty())
            {
                m_Failed = true;
                m_PendingFrames.clear();
                m_PendingBytes = 0;
                return E_INVALIDARG;
            }
            DWORD error = ERROR_SUCCESS;
            using Clock = std::chrono::steady_clock;
            const auto writeStart = Clock::now();
            if (!m_Writer(ntb.data(), ntb.size(), error, m_Context))
            {
                m_Failed = true;
                m_LastWriteError = error;
                m_PendingFrames.clear();
                m_PendingBytes = 0;
                return error ? HRESULT_FROM_WIN32(error) : E_FAIL;
            }
            const double writeMs = std::chrono::duration<double, std::milli>(
                Clock::now() - writeStart).count();
            ++m_Timing.writes;
            m_Timing.writeMs += writeMs;
            m_Timing.maxWriteMs = (std::max)(m_Timing.maxWriteMs, writeMs);
            ++m_NextSequence;
            m_PacketsWritten += m_PendingFrames.size();
            m_PendingFrames.clear();
            m_PendingBytes = 0;
            if (m_PaceMs != 0 && frameCount >= 16)
            {
                const auto waitStart = Clock::now();
                WaitForMediaInterval(std::chrono::milliseconds(m_PaceMs));
                const double waitMs = std::chrono::duration<double, std::milli>(
                    Clock::now() - waitStart).count();
                ++m_Timing.waits;
                m_Timing.waitMs += waitMs;
                m_Timing.maxWaitMs = (std::max)(m_Timing.maxWaitMs, waitMs);
            }
            return S_OK;
        }

        static HRESULT CALLBACK WriteEncryptedPacket(const uint8_t* encryptedRtp,
            size_t encryptedRtpSize, const H264RtpPacket& clearMetadata, void* context)
        {
            // The suite-5 AES-CM transform preserves packet length, but SRTP
            // authentication appends a tag suffix (HMAC-SHA1 is at most 20
            // bytes). Accept an encrypted packet that equals the clear packet
            // size or exceeds it by a bounded auth-tag suffix; the 12-byte clear
            // RTP header must still match the packetizer metadata.
            constexpr size_t maxSrtpAuthTag = 20;
            auto* self = static_cast<NcmIpv6UdpRtpNtbSink*>(context);
            if (!self || self->m_Failed || !self->m_Writer || !encryptedRtp ||
                encryptedRtpSize < 12 || clearMetadata.Bytes.size() < 12 ||
                clearMetadata.Bytes.size() > encryptedRtpSize ||
                (encryptedRtpSize - clearMetadata.Bytes.size()) > maxSrtpAuthTag ||
                !std::equal(encryptedRtp, encryptedRtp + 12, clearMetadata.Bytes.begin()))
            {
                if (self) self->m_Failed = true;
                return E_INVALIDARG;
            }

            if (self->m_BatchLimit <= 1)
            {
                // Exact historical path: one NTB per packet.
                std::vector<uint8_t> ntb;
                if (!EncodeRtpDatagramAsNcmNtb16(encryptedRtp, encryptedRtpSize,
                        self->m_NextSequence, self->m_Config, ntb) || ntb.empty())
                {
                    self->m_Failed = true;
                    return E_INVALIDARG;
                }
                DWORD error = ERROR_SUCCESS;
                if (!self->m_Writer(ntb.data(), ntb.size(), error, self->m_Context))
                {
                    self->m_Failed = true;
                    self->m_LastWriteError = error;
                    return error ? HRESULT_FROM_WIN32(error) : E_FAIL;
                }
                ++self->m_NextSequence;
                ++self->m_PacketsWritten;
                return S_OK;
            }

            std::vector<uint8_t> frame;
            if (!BuildIpv6UdpEthernetFrame(self->m_Config.Network,
                    encryptedRtp, encryptedRtpSize, frame) || frame.empty())
            {
                self->m_Failed = true;
                return E_INVALIDARG;
            }
            if (!self->m_PendingFrames.empty() &&
                (self->m_PendingFrames.size() >= self->m_BatchLimit ||
                    self->m_PendingBytes + frame.size() > self->m_ByteLimit))
            {
                const HRESULT flushed = self->Flush();
                if (FAILED(flushed)) return flushed;
            }
            try { self->m_PendingFrames.push_back(std::move(frame)); }
            catch (...) { self->m_Failed = true; return E_OUTOFMEMORY; }
            self->m_PendingBytes += self->m_PendingFrames.back().size();
            // The marker is the last packet of a frame; flushing there keeps a
            // batch from delaying that frame's tail.
            if (clearMetadata.Marker) return self->Flush();
            return S_OK;
        }

        // Write one already-encrypted SRTCP datagram. The Sidecar AVConference
        // UDPNWPath flow is a single muxed socket pair (captured iPad log:
        // "OurEP ::.<rtpPort> ... PeerAddr ...:<our rtp port>", with no
        // RTCP port allocated), so RTCP is addressed to the negotiated peer
        // port itself and demultiplexed by RTCP payload type. The datagram
        // shares the RTP NTB sequence space but its 8-byte RTCP header does
        // not satisfy WriteEncryptedPacket's 12-byte RTP validation.
        bool WriteRtcpDatagram(const uint8_t* data, size_t size)
        {
            if (!data || size < 8) return false;
            if (m_Failed || !m_Writer) return false;
            // Never let buffered video overtake an RTCP report.
            if (FAILED(Flush())) return false;

            std::vector<uint8_t> ntb;
            if (!EncodeRtpDatagramAsNcmNtb16(
                    data, size, m_NextSequence, m_Config, ntb) || ntb.empty())
            {
                m_Failed = true;
                return false;
            }

            DWORD error = ERROR_SUCCESS;
            if (!m_Writer(ntb.data(), ntb.size(), error, m_Context))
            {
                m_Failed = true;
                m_LastWriteError = error;
                return false;
            }

            ++m_NextSequence;
            ++m_RtcpPacketsWritten;
            return true;
        }

    private:
        NcmIpv6UdpRtpConfig m_Config{};
        uint16_t m_NextSequence = 0;
        NcmNtbWriteCallback m_Writer = nullptr;
        void* m_Context = nullptr;
        uint64_t m_PacketsWritten = 0;
        uint64_t m_RtcpPacketsWritten = 0;
        DWORD m_LastWriteError = ERROR_SUCCESS;
        bool m_Failed = false;
        std::vector<std::vector<uint8_t>> m_PendingFrames;
        size_t m_PendingBytes = 0;
        size_t m_BatchLimit = 1;
        size_t m_ByteLimit = 12000;
        size_t m_PaceMs = 0;
        BatchTiming m_Timing{};
    };
}
