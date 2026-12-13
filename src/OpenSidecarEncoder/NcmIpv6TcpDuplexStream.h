#pragma once

#include "Ipv6TcpDuplexStream.h"
#include "NcmNtb16.h"

#include <utility>
#include <vector>

namespace OpenSidecar
{
    // NCM NTB16 adapter for a single full-duplex TCP flow. The owner writes
    // returned NTBs over bulk OUT and supplies complete bulk IN transfers.
    class NcmIpv6TcpDuplexStream final
    {
    public:
        NcmIpv6TcpDuplexStream(const Ipv6TcpEthernetConfig& config,
            uint32_t initialSequence, const NcmNtb16Limits& inputLimits,
            const NcmNtb16Limits& outputLimits, uint16_t firstOutputSequence = 0)
            : m_Stream(config, initialSequence), m_Receiver(inputLimits),
              m_OutputLimits(outputLimits), m_OutputSequence(firstOutputSequence) {}

        NcmIpv6TcpDuplexStream(const Ipv6TcpEthernetConfig& config,
            uint32_t initialSequence, NcmNtb16Receiver&& inputReceiver,
            const NcmNtb16Limits& outputLimits, uint16_t firstOutputSequence = 0)
            : m_Stream(config, initialSequence), m_Receiver(std::move(inputReceiver)),
              m_OutputLimits(outputLimits), m_OutputSequence(firstOutputSequence) {}

        NcmIpv6TcpDuplexStream(const Ipv6TcpDuplexStream::AcceptedFlow& flow,
            NcmNtb16Receiver&& inputReceiver, const NcmNtb16Limits& outputLimits,
            uint16_t firstOutputSequence = 0)
            : m_Stream(flow.Config, flow.SendNext), m_Receiver(std::move(inputReceiver)),
              m_OutputLimits(outputLimits), m_OutputSequence(firstOutputSequence)
        {
            (void)Ipv6TcpDuplexStream::CreateAccepted(flow, m_Stream);
        }

        static bool CreateAccepted(const Ipv6TcpDuplexStream::AcceptedFlow& flow,
            const NcmNtb16Limits& inputLimits, const NcmNtb16Limits& outputLimits,
            uint16_t firstOutputSequence, NcmIpv6TcpDuplexStream& output)
        {
            Ipv6TcpDuplexStream tcp(flow.Config, flow.SendNext);
            if (!Ipv6TcpDuplexStream::CreateAccepted(flow, tcp)) return false;
            output = NcmIpv6TcpDuplexStream(flow.Config, flow.SendNext,
                inputLimits, outputLimits, firstOutputSequence);
            output.m_Stream = std::move(tcp);
            return true;
        }

        static bool CreateAccepted(const Ipv6TcpDuplexStream::AcceptedFlow& flow,
            NcmNtb16Receiver&& inputReceiver, const NcmNtb16Limits& outputLimits,
            uint16_t firstOutputSequence, NcmIpv6TcpDuplexStream& output)
        {
            Ipv6TcpDuplexStream tcp(flow.Config, flow.SendNext);
            if (!Ipv6TcpDuplexStream::CreateAccepted(flow, tcp)) return false;
            output = NcmIpv6TcpDuplexStream(flow, std::move(inputReceiver),
                outputLimits, firstOutputSequence);
            output.m_Stream = std::move(tcp);
            return true;
        }

        Ipv6TcpDuplexStream::State CurrentState() const noexcept
        { return m_Stream.CurrentState(); }
        const Ipv6TcpEthernetConfig& NetworkConfig() const noexcept
        { return m_Stream.NetworkConfig(); }
        bool IsConnected() const noexcept { return m_Stream.IsConnected(); }
        bool CanAppend() const noexcept { return m_PendingFrames.empty() && m_Stream.CanAppend(); }
        bool IsPeerClosed() const noexcept { return m_Stream.PeerClosed(); }
        bool SynResetReceived() const noexcept { return m_Stream.SynResetReceived(); }
        size_t MatchingTcpSegments() const noexcept { return m_MatchingTcpSegments; }
        size_t ResetSegments() const noexcept { return m_ResetSegments; }
        size_t SynAckSegments() const noexcept { return m_SynAckSegments; }
        size_t UnrelatedFrames() const noexcept { return m_UnrelatedFrames; }
        NcmNtb16Receiver CloneInputReceiver() const { return m_Receiver; }

        bool Start(std::vector<uint8_t>& outputNtb)
        {
            std::vector<uint8_t> frame;
            if (!m_PendingFrames.empty() || !m_Stream.Start(frame)) return false;
            m_PendingFrames.push_back(std::move(frame));
            return EncodePending(outputNtb);
        }

        bool Append(const uint8_t* bytes, size_t size, std::vector<uint8_t>& outputNtb)
        {
            std::vector<std::vector<uint8_t>> frames;
            if (!m_PendingFrames.empty() || !m_Stream.Append(bytes, size, frames)) return false;
            for (auto& frame : frames) m_PendingFrames.push_back(std::move(frame));
            return m_PendingFrames.empty() || EncodePending(outputNtb);
        }

        bool AppendRequest(const uint8_t* bytes, size_t size, std::vector<uint8_t>& outputNtb)
        { return Append(bytes, size, outputNtb); }

        bool ReadCompleted(const uint8_t* bytes, size_t size, bool shortPacket,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_PendingFrames.empty()) return false;
            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!m_Receiver.Feed(bytes, size, shortPacket, blocks)) return false;
            for (const auto& block : blocks)
            {
                for (const auto& frame : block.Frames)
                {
                    Ipv6TcpSegment observed{};
                    if (ParseIpv6TcpEthernetFrame(m_Stream.NetworkConfig(), frame.data(), frame.size(), observed))
                    {
                        ++m_MatchingTcpSegments;
                        if (observed.Flags & Ipv6TcpRst) ++m_ResetSegments;
                        if (observed.Flags == (Ipv6TcpSyn | Ipv6TcpAck)) ++m_SynAckSegments;
                    }
                    else ++m_UnrelatedFrames;
                    std::vector<std::vector<uint8_t>> responses;
                    if (!m_Stream.Feed(frame.data(), frame.size(), responses))
                    {
                        if (m_Stream.CurrentState() == Ipv6TcpDuplexStream::State::Failed) return false;
                        continue;
                    }
                    for (auto& response : responses)
                        m_PendingFrames.push_back(std::move(response));
                }
            }
            return m_PendingFrames.empty() || EncodePending(outputNtb);
        }

        void OutputWriteCompleted()
        {
            for (const auto& frame : m_PendingFrames)
            {
                if (m_PendingRetry) m_Stream.RetryFrameSent(frame);
                else (void)m_Stream.FrameSent(frame);
            }
            m_PendingFrames.clear();
            m_PendingRetry = false;
        }

        bool PrepareRetransmission(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_PendingFrames.empty()) return false;
            std::vector<uint8_t> frame;
            if (!m_Stream.PrepareRetransmission(frame)) return false;
            m_PendingFrames.push_back(std::move(frame));
            m_PendingRetry = true;
            return EncodePending(outputNtb);
        }

        void DrainReceived(std::vector<uint8_t>& bytes) { m_Stream.DrainReceived(bytes); }
        void DrainResponse(std::vector<uint8_t>& bytes) { m_Stream.DrainReceived(bytes); }
        bool PeerClosed() const noexcept { return m_Stream.PeerClosed(); }
        uint16_t NextNtbSequence() const noexcept { return m_OutputSequence; }

    private:
        bool EncodePending(std::vector<uint8_t>& outputNtb)
        {
            if (!EncodeNcmNtb16(m_PendingFrames, m_OutputLimits,
                    m_OutputSequence++, outputNtb))
            {
                m_PendingFrames.clear();
                return false;
            }
            return true;
        }

        Ipv6TcpDuplexStream m_Stream;
        NcmNtb16Receiver m_Receiver;
        NcmNtb16Limits m_OutputLimits;
        uint16_t m_OutputSequence = 0;
        std::vector<std::vector<uint8_t>> m_PendingFrames;
        bool m_PendingRetry = false;
        size_t m_MatchingTcpSegments = 0;
        size_t m_ResetSegments = 0;
        size_t m_SynAckSegments = 0;
        size_t m_UnrelatedFrames = 0;
    };
}
