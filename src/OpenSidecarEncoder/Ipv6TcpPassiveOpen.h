#pragma once

#include "Ipv6TcpDuplexStream.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    // A bounded single-flow TCP passive open for an explicitly configured
    // local IPv6 endpoint. The caller still owns NCM framing and service
    // advertisement. Only a complete SYN/SYN-ACK/ACK exchange is accepted.
    class Ipv6TcpPassiveOpen final
    {
    public:
        enum class State { Listening, SynAckPrepared, SynAckSent, Established, Failed };

        Ipv6TcpPassiveOpen(const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress, uint16_t localPort,
            uint32_t initialSequence)
            : m_LocalMac(localMac), m_LocalAddress(localAddress),
              m_LocalPort(localPort), m_InitialSequence(initialSequence)
        {
            const bool hasMac = std::any_of(m_LocalMac.begin(), m_LocalMac.end(),
                [](uint8_t value) { return value != 0; });
            const bool hasAddress = std::any_of(m_LocalAddress.begin(), m_LocalAddress.end(),
                [](uint8_t value) { return value != 0; });
            if (!localPort || !hasMac || !hasAddress || (m_LocalMac[0] & 1))
                m_State = State::Failed;
        }

        State CurrentState() const noexcept { return m_State; }
        const std::array<uint8_t, 6>& LocalMac() const noexcept { return m_LocalMac; }
        const std::array<uint8_t, 16>& LocalAddress() const noexcept { return m_LocalAddress; }
        uint16_t LocalPort() const noexcept { return m_LocalPort; }
        uint16_t PeerWindow() const noexcept { return m_PeerWindow; }
        uint16_t PeerMss() const noexcept { return m_PeerMss; }

        // Consumes one peer Ethernet frame. On an initial SYN or a matching
        // duplicate SYN, returns the SYN-ACK that the caller must write.
        bool Feed(const uint8_t* frame, size_t frameSize,
            std::vector<uint8_t>& responseFrame)
        {
            responseFrame.clear();
            if (m_State == State::Failed || m_State == State::Established || !frame)
                return false;

            if (m_State == State::Listening)
            {
                Ipv6TcpSegment syn{};
                Ipv6TcpEthernetConfig config{};
                if (!ParseListenerSyn(frame, frameSize, syn, config)) return false;
                m_Config = config;
                m_PeerInitialSequence = syn.Sequence;
                m_PeerWindow = syn.Window;
                m_PeerMss = std::min<uint16_t>(ParseMss(syn.Options),
                    static_cast<uint16_t>(Ipv6TcpMaximumSegment - Ipv6TcpMinimumHeader));
                if (m_PeerMss < 64) return Fail();
                if (!BuildSynAck(responseFrame)) return Fail();
                m_State = State::SynAckPrepared;
                return true;
            }

            Ipv6TcpSegment segment{};
            if (!ParseIpv6TcpEthernetFrame(m_Config, frame, frameSize, segment)) return false;
            if (segment.Flags == (Ipv6TcpSyn) &&
                segment.Sequence == m_PeerInitialSequence && m_State == State::SynAckSent)
                return BuildSynAck(responseFrame);
            if (m_State != State::SynAckSent || segment.Flags != Ipv6TcpAck ||
                !segment.Payload.empty() ||
                segment.Sequence != m_PeerInitialSequence + 1u ||
                segment.Acknowledgment != m_InitialSequence + 1u)
                return false;

            m_PeerWindow = segment.Window;
            m_State = State::Established;
            m_Accepted.Config = m_Config;
            m_Accepted.SendNext = m_InitialSequence + 1u;
            m_Accepted.ReceiveNext = m_PeerInitialSequence + 1u;
            m_Accepted.PeerWindow = segment.Window;
            m_Accepted.PeerMss = m_PeerMss;
            return true;
        }

        // Call only after the SYN-ACK was successfully written to bulk OUT.
        bool OutputWriteCompleted() noexcept
        {
            if (m_State != State::SynAckPrepared) return false;
            m_State = State::SynAckSent;
            return true;
        }

        bool TakeAcceptedFlow(Ipv6TcpDuplexStream::AcceptedFlow& flow) const noexcept
        {
            flow = {};
            if (m_State != State::Established) return false;
            flow = m_Accepted;
            return true;
        }

    private:
        static uint16_t ParseMss(const std::vector<uint8_t>& options)
        {
            size_t pos = 0;
            while (pos < options.size())
            {
                const uint8_t kind = options[pos];
                if (kind == 0) break;
                if (kind == 1) { ++pos; continue; }
                if (pos + 1 >= options.size() || options[pos + 1] < 2 ||
                    options[pos + 1] > options.size() - pos) return 0;
                const size_t length = options[pos + 1];
                if (kind == 2)
                {
                    if (length != 4) return 0;
                    return static_cast<uint16_t>((options[pos + 2] << 8) | options[pos + 3]);
                }
                pos += length;
            }
            return 1200;
        }

        bool ParseListenerSyn(const uint8_t* frame, size_t frameSize,
            Ipv6TcpSegment& segment, Ipv6TcpEthernetConfig& config) const
        {
            segment = {};
            config = {};
            if (frameSize < 14 + 40 + Ipv6TcpMinimumHeader ||
                frame[12] != 0x86 || frame[13] != 0xDD || frame[14] >> 4 != 6 ||
                frame[20] != 6 ||
                !std::equal(m_LocalMac.begin(), m_LocalMac.end(), frame) ||
                !std::equal(m_LocalAddress.begin(), m_LocalAddress.end(), frame + 38))
                return false;
            const size_t ipPayloadLength = (static_cast<size_t>(frame[18]) << 8) | frame[19];
            const size_t tcpLength = ipPayloadLength;
            if (tcpLength < Ipv6TcpMinimumHeader || tcpLength > Ipv6TcpMaximumSegment ||
                frameSize < 54 + tcpLength) return false;
            const uint8_t* tcp = frame + 54;
            const size_t headerLength = static_cast<size_t>(tcp[12] >> 4) * 4;
            std::array<uint8_t, 16> peerAddress{}, localDestination{};
            std::copy(frame + 22, frame + 38, peerAddress.begin());
            std::copy(frame + 38, frame + 54, localDestination.begin());
            if ((tcp[12] & 0x0F) || headerLength < Ipv6TcpMinimumHeader ||
                headerLength > tcpLength || tcpLength != headerLength ||
                static_cast<uint16_t>((tcp[2] << 8) | tcp[3]) != m_LocalPort ||
                static_cast<uint16_t>((tcp[0] << 8) | tcp[1]) == 0 ||
                tcp[13] != Ipv6TcpSyn || localDestination != m_LocalAddress ||
                Ipv6TcpChecksum(peerAddress, localDestination, tcp, tcpLength) != 0)
                return false;

            std::copy(frame + 6, frame + 12, config.DestinationMac.begin());
            config.SourceMac = m_LocalMac;
            config.DestinationAddress = peerAddress;
            config.SourceAddress = m_LocalAddress;
            config.SourcePort = m_LocalPort;
            config.DestinationPort = static_cast<uint16_t>((tcp[0] << 8) | tcp[1]);
            segment.SourcePort = config.DestinationPort;
            segment.DestinationPort = m_LocalPort;
            segment.Sequence = (static_cast<uint32_t>(tcp[4]) << 24) |
                (static_cast<uint32_t>(tcp[5]) << 16) |
                (static_cast<uint32_t>(tcp[6]) << 8) | tcp[7];
            segment.Flags = tcp[13];
            segment.Window = static_cast<uint16_t>((tcp[14] << 8) | tcp[15]);
            try { segment.Options.assign(tcp + 20, tcp + headerLength); }
            catch (...) { return false; }
            return true;
        }

        bool BuildSynAck(std::vector<uint8_t>& frame) const
        {
            const uint8_t options[] = { 2, 4, 0x04, 0xB0 };
            return BuildIpv6TcpEthernetFrame(m_Config, m_InitialSequence,
                m_PeerInitialSequence + 1u, Ipv6TcpSyn | Ipv6TcpAck, 4096,
                options, sizeof(options), nullptr, 0, frame);
        }

        bool Fail() noexcept { m_State = State::Failed; return false; }

        std::array<uint8_t, 6> m_LocalMac{};
        std::array<uint8_t, 16> m_LocalAddress{};
        uint16_t m_LocalPort = 0;
        uint32_t m_InitialSequence = 0;
        uint32_t m_PeerInitialSequence = 0;
        uint16_t m_PeerWindow = 0;
        uint16_t m_PeerMss = 0;
        Ipv6TcpEthernetConfig m_Config{};
        Ipv6TcpDuplexStream::AcceptedFlow m_Accepted{};
        State m_State = State::Listening;
    };
}
