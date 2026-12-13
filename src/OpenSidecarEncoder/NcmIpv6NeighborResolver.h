#pragma once

#include "Ipv6Icmpv6Ethernet.h"
#include "NcmNtb16.h"

namespace OpenSidecar
{
    struct NcmIpv6NeighborConfig
    {
        NcmNtb16Limits Ncm{};
        std::array<uint8_t, 6> LocalMac{};
        std::array<uint8_t, 16> LocalAddress{};
        uint16_t FirstNtbSequence = 0;
    };

    // Resolves one already observed link-local IPv6 candidate on the raw NCM
    // Ethernet link. A result is a layer-2 route hint, never peer identity.
    class NcmIpv6NeighborResolver final
    {
    public:
        explicit NcmIpv6NeighborResolver(const NcmIpv6NeighborConfig& config)
            : m_Config(config), m_Sequence(config.FirstNtbSequence) {}

        bool Start(const std::array<uint8_t, 16>& peerAddress, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_Started || !IsUnicastEthernetAddress(m_Config.LocalMac) ||
                !IsIpv6LinkLocal64Address(m_Config.LocalAddress) ||
                IsUnspecifiedIpv6Address(m_Config.LocalAddress) ||
                !IsIpv6LinkLocalAddress(peerAddress) ||
                IsUnspecifiedIpv6Address(peerAddress) || peerAddress[0] == 0xFF ||
                peerAddress == m_Config.LocalAddress) return false;
            m_PeerAddress = peerAddress;
            const auto destination = Ipv6SolicitedNodeAddress(peerAddress);
            const std::array<uint8_t, 6> destinationMac = { 0x33, 0x33, destination[12],
                destination[13], destination[14], destination[15] };
            uint8_t ns[32]{};
            ns[0] = 135;
            std::copy(peerAddress.begin(), peerAddress.end(), ns + 8);
            ns[24] = 1; ns[25] = 1;
            std::copy(m_Config.LocalMac.begin(), m_Config.LocalMac.end(), ns + 26);
            std::vector<uint8_t> frame;
            if (!BuildIpv6Icmpv6EthernetFrame(m_Config.LocalMac, destinationMac,
                    m_Config.LocalAddress, destination, 255, ns, sizeof(ns), frame)) return false;
            const std::vector<std::vector<uint8_t>> frames{ std::move(frame) };
            if (!EncodeNcmNtb16(frames, m_Config.Ncm, m_Sequence, outputNtb)) return false;
            ++m_Sequence;
            m_Started = true;
            return true;
        }

        bool PrepareRetransmission(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_Started) return false;
            const auto destination = Ipv6SolicitedNodeAddress(m_PeerAddress);
            const std::array<uint8_t, 6> destinationMac = { 0x33, 0x33, destination[12],
                destination[13], destination[14], destination[15] };
            uint8_t ns[32]{};
            ns[0] = 135;
            std::copy(m_PeerAddress.begin(), m_PeerAddress.end(), ns + 8);
            ns[24] = 1; ns[25] = 1;
            std::copy(m_Config.LocalMac.begin(), m_Config.LocalMac.end(), ns + 26);
            std::vector<uint8_t> frame;
            if (!BuildIpv6Icmpv6EthernetFrame(m_Config.LocalMac, destinationMac,
                    m_Config.LocalAddress, destination, 255, ns, sizeof(ns), frame)) return false;
            const std::vector<std::vector<uint8_t>> frames{ std::move(frame) };
            if (!EncodeNcmNtb16(frames, m_Config.Ncm, m_Sequence, outputNtb)) return false;
            ++m_Sequence;
            return true;
        }

        bool AcceptAdvertisement(const uint8_t* frame, size_t frameSize,
            std::array<uint8_t, 6>& peerMac) const
        {
            peerMac = {};
            if (!m_Started) return false;
            Ipv6Icmpv6EthernetPacket packet{};
            if (!ParseIpv6Icmpv6EthernetFrame(frame, frameSize, packet) ||
                packet.Payload[0] != 136 || packet.SourceAddress != m_PeerAddress ||
                packet.DestinationAddress != m_Config.LocalAddress ||
                packet.DestinationMac != m_Config.LocalMac) return false;
            const uint32_t flags = (static_cast<uint32_t>(packet.Payload[4]) << 24) |
                (static_cast<uint32_t>(packet.Payload[5]) << 16) |
                (static_cast<uint32_t>(packet.Payload[6]) << 8) | packet.Payload[7];
            if (!(flags & 0x40000000u)) return false; // Require solicited NA.
            if (!std::equal(m_PeerAddress.begin(), m_PeerAddress.end(), packet.Payload.begin() + 8))
                return false;
            std::array<uint8_t, 6> advertisedMac{};
            bool found = false;
            for (size_t offset = 24; offset < packet.Payload.size();)
            {
                const uint8_t type = packet.Payload[offset];
                const size_t optionSize = static_cast<size_t>(packet.Payload[offset + 1]) * 8;
                if (type == 2)
                {
                    if (found || optionSize != 8) return false;
                    std::copy(packet.Payload.begin() + offset + 2,
                        packet.Payload.begin() + offset + 8, advertisedMac.begin());
                    found = true;
                }
                offset += optionSize;
            }
            if (!found || !IsUnicastEthernetAddress(advertisedMac) ||
                advertisedMac != packet.SourceMac) return false;
            peerMac = advertisedMac;
            return true;
        }

    private:
        NcmIpv6NeighborConfig m_Config;
        std::array<uint8_t, 16> m_PeerAddress{};
        uint16_t m_Sequence;
        bool m_Started = false;
    };
}
