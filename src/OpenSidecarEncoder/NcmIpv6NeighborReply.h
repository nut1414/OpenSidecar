#pragma once

#include "Ipv6Icmpv6Ethernet.h"
#include "Ipv6TcpEthernet.h"

namespace OpenSidecar
{
    // The raw NCM interface has no Windows IP stack. After discovery, answer
    // reachability checks only for our own address on this established link.
    inline bool BuildNcmIpv6NeighborReply(const Ipv6TcpEthernetConfig& link,
        const uint8_t* frame, size_t size, std::vector<uint8_t>& reply)
    {
        reply.clear();
        Ipv6Icmpv6EthernetPacket request{};
        if (!IsIpv6LinkLocal64Address(link.SourceAddress) ||
            !IsIpv6LinkLocalAddress(link.DestinationAddress) ||
            link.SourceAddress == link.DestinationAddress ||
            !ParseIpv6Icmpv6EthernetFrame(frame, size, request) ||
            request.Payload[0] != 135 || request.SourceMac != link.DestinationMac ||
            request.SourceAddress != link.DestinationAddress ||
            !std::equal(link.SourceAddress.begin(), link.SourceAddress.end(),
                request.Payload.begin() + 8)) return false;

        const bool unicast = request.DestinationAddress == link.SourceAddress &&
            request.DestinationMac == link.SourceMac;
        // The ICMPv6 parser checks the solicited multicast MAC mapping,
        // hop limit, checksum, address options and their lengths.
        if (!unicast && request.DestinationAddress != Ipv6SolicitedNodeAddress(link.SourceAddress))
            return false;

        uint8_t advertisement[32]{};
        advertisement[0] = 136;
        advertisement[4] = 0x60; // Solicited, Override. We are not a router.
        std::copy(link.SourceAddress.begin(), link.SourceAddress.end(), advertisement + 8);
        advertisement[24] = 2; // Target link-layer address
        advertisement[25] = 1;
        std::copy(link.SourceMac.begin(), link.SourceMac.end(), advertisement + 26);
        return BuildIpv6Icmpv6EthernetFrame(link.SourceMac, link.DestinationMac,
            link.SourceAddress, link.DestinationAddress, 255, advertisement,
            sizeof(advertisement), reply);
    }
}
