#pragma once

#include "Ipv6TcpPassiveOpen.h"
#include "NcmIpv6TcpDuplexStream.h"

#include <utility>
#include <optional>
#include <vector>

namespace OpenSidecar
{
    // NCM adapter for one explicitly configured passive TCP endpoint. After
    // the three-way handshake, TakeAcceptedStream transfers the exact NCM
    // reassembler into the duplex stream so the TCP flow continues in place.
    class NcmIpv6TcpPassiveOpen final
    {
    public:
        NcmIpv6TcpPassiveOpen(const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress, uint16_t localPort,
            uint32_t initialSequence, const NcmNtb16Limits& inputLimits,
            const NcmNtb16Limits& outputLimits, uint16_t firstOutputSequence = 0)
            : m_Open(localMac, localAddress, localPort, initialSequence),
              m_Receiver(inputLimits), m_OutputLimits(outputLimits),
              m_OutputSequence(firstOutputSequence) {}

        Ipv6TcpPassiveOpen::State CurrentState() const noexcept
        { return m_Open.CurrentState(); }
        const std::array<uint8_t, 6>& LocalMac() const noexcept { return m_Open.LocalMac(); }
        const std::array<uint8_t, 16>& LocalAddress() const noexcept { return m_Open.LocalAddress(); }
        uint16_t LocalPort() const noexcept { return m_Open.LocalPort(); }
        uint16_t NextOutputSequence() const noexcept { return m_OutputSequence; }

        bool ReadCompleted(const uint8_t* bytes, size_t size, bool shortPacket,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_OutputPending || m_Transferred) return false;
            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!m_Receiver.Feed(bytes, size, shortPacket, blocks)) return false;
            std::vector<std::vector<uint8_t>> responses;
            for (const auto& block : blocks)
            {
                for (const auto& frame : block.Frames)
                {
                    std::vector<uint8_t> response;
                    const auto before = m_Open.CurrentState();
                    if (!m_Open.Feed(frame.data(), frame.size(), response)) continue;
                    if (!response.empty())
                    {
                        if (responses.size() >= 16) return false;
                        responses.push_back(std::move(response));
                        if (before == Ipv6TcpPassiveOpen::State::Listening)
                            m_InitialSynAckPending = true;
                    }
                }
            }
            if (responses.empty()) return true;
            if (!EncodeNcmNtb16(responses, m_OutputLimits, m_OutputSequence++, outputNtb))
            {
                outputNtb.clear();
                return false;
            }
            m_OutputPending = true;
            return true;
        }

        // Call after the returned NCM block completes bulk OUT successfully.
        bool OutputWriteCompleted() noexcept
        {
            if (!m_OutputPending) return false;
            m_OutputPending = false;
            if (m_InitialSynAckPending)
            {
                m_InitialSynAckPending = false;
                return m_Open.OutputWriteCompleted();
            }
            return true;
        }

        bool TakeAcceptedStream(NcmIpv6TcpDuplexStream& stream)
        {
            if (m_OutputPending || m_Transferred) return false;
            Ipv6TcpDuplexStream::AcceptedFlow flow{};
            if (!m_Open.TakeAcceptedFlow(flow)) return false;
            stream = NcmIpv6TcpDuplexStream(flow,
                std::move(m_Receiver), m_OutputLimits, m_OutputSequence);
            m_Transferred = true;
            return true;
        }

        bool TakeAcceptedStream(std::optional<NcmIpv6TcpDuplexStream>& stream)
        {
            if (stream || m_OutputPending || m_Transferred) return false;
            Ipv6TcpDuplexStream::AcceptedFlow flow{};
            if (!m_Open.TakeAcceptedFlow(flow)) return false;
            stream.emplace(flow, std::move(m_Receiver), m_OutputLimits, m_OutputSequence);
            m_Transferred = true;
            return true;
        }

    private:
        Ipv6TcpPassiveOpen m_Open;
        NcmNtb16Receiver m_Receiver;
        NcmNtb16Limits m_OutputLimits{};
        uint16_t m_OutputSequence = 0;
        bool m_OutputPending = false;
        bool m_InitialSynAckPending = false;
        bool m_Transferred = false;
    };
}
