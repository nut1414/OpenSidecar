#pragma once
#include <cstdio>
#include "NcmIpv6MdnsDiscovery.h"

namespace OpenSidecar
{
    inline bool TestNcmIpv6UnicastMdns()
    {
        const auto fail = [](const char* step) {
            std::fprintf(stderr, "Unicast mDNS failed at %s\n", step);
            return false;
        };
        NcmIpv6MdnsConfig config{};
        config.Ncm = { 4096, 4, 0, 4, 4, 1500 };
        config.Network.SourceMac = { 2, 1, 2, 3, 4, 5 };
        config.Network.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        config.Network.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        config.Network.DestinationAddress = config.Network.SourceAddress;
        config.Network.DestinationAddress[15] = 2;
        config.QuerySourcePort = 49153;
        config.QueryId = 0x5343;
        config.DirectPeerUnicast = true;
        NcmIpv6MdnsDiscovery discovery(config);
        std::vector<uint8_t> ntb;
        NcmNtb16DecodedBlock block{};
        Ipv6UdpEthernetPacket query{};
        if (!discovery.BuildQueryNtb(ntb)) return fail("build query");
        if (!DecodeNcmNtb16(ntb.data(), ntb.size(), config.Ncm, false, block) || block.Frames.size() != 1) return fail("decode query");
        if (!ParseIpv6UdpEthernetFrame(block.Frames[0].data(), block.Frames[0].size(), query)) return fail("parse query");
        if (query.DestinationAddress != config.Network.DestinationAddress ||
            query.DestinationMac != config.Network.DestinationMac ||
            query.SourcePort != 49153 || query.DestinationPort != 5353 || query.HopLimit != 255 ||
            query.Payload.size() < 12 || query.Payload[0] != 0x53 || query.Payload[1] != 0x43 ||
            query.Payload[4] != 0 || query.Payload[5] != 3) return fail("query fields");

        Ipv6UdpEthernetConfig response{};
        response.SourceMac = config.Network.DestinationMac;
        response.DestinationMac = config.Network.SourceMac;
        response.SourceAddress = config.Network.DestinationAddress;
        response.DestinationAddress = config.Network.SourceAddress;
        response.SourcePort = 5353; response.DestinationPort = 49153; response.HopLimit = 255;
        std::vector<uint8_t> dns(12, 0), frame;
        dns[0] = 0x53; dns[1] = 0x43; dns[2] = 0x84;
        std::vector<DnsSdEndpoint> endpoints;
        const auto accepted = [&]() {
            return BuildIpv6UdpEthernetFrame(response, dns.data(), dns.size(), frame) &&
                discovery.FeedFrame(frame.data(), frame.size(), endpoints);
        };
        if (!accepted() || !endpoints.empty()) return fail("valid response");
        response.SourceMac[5] ^= 1;
        if (accepted()) return fail("mismatched MAC");
        response.SourceMac = config.Network.DestinationMac;
        response.SourceAddress[15] ^= 1;
        if (accepted()) return fail("mismatched IPv6 peer");
        response.SourceAddress = config.Network.DestinationAddress;
        dns[1] ^= 1;
        if (accepted()) return fail("wrong DNS ID");
        dns[1] ^= 1;
        response.DestinationAddress[15] ^= 1;
        if (accepted()) return fail("wrong destination");

        // Write the test vectors explicitly. With MSVC 14.52, assigning {}
        // to a subarray of a copied aggregate can leave the old bytes intact.
        auto invalid = config;
        invalid.Network.DestinationMac.fill(0);
        if (invalid.Network.DestinationMac != std::array<uint8_t, 6>{}) return fail("MAC fixture");
        if (IsUnicastEthernetAddress(invalid.Network.DestinationMac)) return fail("zero MAC accepted");
        if (NcmIpv6MdnsDiscovery(invalid).BuildQueryNtb(ntb)) return fail("zero MAC query");
        invalid.Network.DestinationMac[5] = 1;
        if (!NcmIpv6MdnsDiscovery(invalid).BuildQueryNtb(ntb)) return fail("low unicast MAC");
        invalid.Network.DestinationMac[0] = 1;
        if (NcmIpv6MdnsDiscovery(invalid).BuildQueryNtb(ntb)) return fail("multicast MAC");
        auto unspecified = config;
        unspecified.Network.DestinationAddress.fill(0);
        if (unspecified.Network.DestinationAddress != std::array<uint8_t, 16>{}) return fail("IPv6 fixture");
        if (NcmIpv6MdnsDiscovery(unspecified).BuildQueryNtb(ntb)) return fail("zero IPv6 peer");
        config.DirectPeerUnicast = false;
        if (!NcmIpv6MdnsDiscovery(config).BuildQueryNtb(ntb) ||
            !DecodeNcmNtb16(ntb.data(), ntb.size(), config.Ncm, false, block) ||
            !ParseIpv6UdpEthernetFrame(block.Frames[0].data(), block.Frames[0].size(), query) ||
            query.DestinationAddress[0] != 0xFF || query.DestinationAddress[15] != 0xFB ||
            query.DestinationMac != std::array<uint8_t, 6>{ 0x33, 0x33, 0, 0, 0, 0xFB }) return fail("multicast fallback");
        return true;
    }
}
