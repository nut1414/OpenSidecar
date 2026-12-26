#pragma once

#include "Ipv6TcpRequestStream.h"
#include "NcmIpv6NeighborReply.h"
#include "NcmNtb16.h"

#include <cstdint>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    // Adapts the one-shot IPv6/TCP byte stream to complete NCM NTB16 transfers.
    // The owner still performs the actual USB bulk reads and writes.
    class NcmIpv6TcpRequestStream
    {
    public:
        NcmIpv6TcpRequestStream(const Ipv6TcpEthernetConfig& tcp,
            uint32_t initialSequence, const std::vector<uint8_t>& request,
            const NcmNtb16Limits& inputLimits, const NcmNtb16Limits& outputLimits,
            uint16_t firstOutputSequence = 0)
            : m_Stream(tcp, initialSequence, request), m_Receiver(inputLimits),
              m_OutputLimits(outputLimits), m_OutputSequence(firstOutputSequence) {}

        Ipv6TcpRequestStream::State CurrentState() const { return m_Stream.CurrentState(); }
        bool IsConnected() const noexcept
        { return m_Stream.CurrentState() == Ipv6TcpRequestStream::State::WaitingResponse; }
        bool IsPeerClosed() const noexcept
        { return m_Stream.CurrentState() == Ipv6TcpRequestStream::State::PeerClosed; }
        bool ResetReceived() const noexcept { return m_Stream.ResetReceived(); }
        bool RequestAcknowledged() const noexcept { return m_Stream.RequestAcknowledged(); }
        void EnableNeighborReplies() noexcept { m_AnswerNeighbors = IsConnected(); }
        bool SynRetriesExhausted() const noexcept
        { return m_Stream.CurrentState() == Ipv6TcpRequestStream::State::SynSent &&
            m_Stream.RetryCount() >= 4; }
        const std::vector<uint8_t>& Response() const { return m_Stream.Response(); }
        size_t AcknowledgedRequestBytes() const { return m_Stream.AcknowledgedRequestBytes(); }
        NcmNtb16Receiver CloneInputReceiver() const { return m_Receiver; }

        void DrainResponse(std::vector<uint8_t>& output) { m_Stream.DrainResponse(output); }

        bool AppendRequest(const uint8_t* bytes, size_t size, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_PendingFrames.empty()) return false;
            std::vector<std::vector<uint8_t>> frames;
            if (!m_Stream.AppendRequest(bytes, size, frames)) return false;
            for (auto& frame : frames) m_PendingFrames.push_back(std::move(frame));
            return m_PendingFrames.empty() || EncodePending(outputNtb);
        }

        bool Start(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_PendingFrames.empty()) return false;
            std::vector<uint8_t> tcpFrame;
            if (!m_Stream.Start(tcpFrame)) return false;
            m_PendingFrames.push_back(tcpFrame);
            return EncodePending(outputNtb);
        }

        // Call only after the corresponding bulk OUT completed successfully.
        void OutputWriteCompleted()
        {
            for (const auto& frame : m_PendingFrames)
            {
                if (m_PendingRetry) m_Stream.RetryFrameSent(frame);
                else m_Stream.FrameSent(frame);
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
            m_PendingFrames.push_back(frame);
            m_PendingRetry = true;
            return EncodePending(outputNtb);
        }

        // Feed one USB bulk IN completion; explicit-length NTBs may be split or
        // coalesced by the receiver. The produced NTB, if any, is for bulk OUT.
        bool ReadCompleted(const uint8_t* bytes, size_t size, bool usbShortPacket,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_PendingFrames.empty()) return false;
            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!m_Receiver.Feed(bytes, size, usbShortPacket, blocks)) return false;
            std::vector<uint8_t> neighborReply;
            for (const auto& block : blocks)
            {
                for (const auto& ethernetFrame : block.Frames)
                {
                    if (m_AnswerNeighbors && neighborReply.empty() &&
                        BuildNcmIpv6NeighborReply(m_Stream.Endpoint(), ethernetFrame.data(),
                            ethernetFrame.size(), neighborReply)) continue;
                    std::vector<std::vector<uint8_t>> frames;
                    if (!m_Stream.Feed(ethernetFrame.data(), ethernetFrame.size(), frames)) continue;
                    for (auto& frame : frames) m_PendingFrames.push_back(std::move(frame));
                }
            }
            if (!neighborReply.empty() && !IsPeerClosed() &&
                CurrentState() != Ipv6TcpRequestStream::State::Failed)
            {
                // Coalesce at most one reply per transfer. If the negotiated
                // block cannot fit both, the TCP acknowledgement takes priority.
                m_PendingFrames.push_back(std::move(neighborReply));
                if (EncodeNcmNtb16(m_PendingFrames, m_OutputLimits, m_OutputSequence, outputNtb))
                {
                    ++m_OutputSequence;
                    return true;
                }
                m_PendingFrames.pop_back();
                if (m_PendingFrames.empty()) return false;
            }
            return m_PendingFrames.empty() || EncodePending(outputNtb);
        }

    private:
        bool EncodePending(std::vector<uint8_t>& outputNtb)
        {
            if (!EncodeNcmNtb16(m_PendingFrames, m_OutputLimits, m_OutputSequence++, outputNtb))
            {
                m_PendingFrames.clear();
                m_PendingRetry = false;
                return false;
            }
            return true;
        }

        Ipv6TcpRequestStream m_Stream;
        NcmNtb16Receiver m_Receiver;
        NcmNtb16Limits m_OutputLimits;
        uint16_t m_OutputSequence;
        std::vector<std::vector<uint8_t>> m_PendingFrames;
        bool m_PendingRetry = false;
        bool m_AnswerNeighbors = false;
    };
}
