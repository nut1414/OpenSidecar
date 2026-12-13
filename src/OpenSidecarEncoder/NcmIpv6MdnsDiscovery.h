#pragma once

#include "Ipv6UdpEthernet.h"
#include "Ipv6Icmpv6Ethernet.h"
#include "MdnsDnsSd.h"
#include "NcmNtb16.h"

namespace OpenSidecar
{
    struct NcmIpv6MdnsConfig
    {
        Ipv6UdpEthernetConfig Network{}; // Source link address and source MAC are caller supplied.
        NcmNtb16Limits Ncm{};
        uint16_t FirstNtbSequence = 0;
        bool RdLinkOnlyQuery = false;
        uint16_t QuerySourcePort = 5353;
        uint16_t QueryId = 0;
        bool DirectPeerUnicast = false;
    };

    // Narrow mDNS discovery helper for an already-open NCM link. It does not
    // perform USB I/O or authenticate the DNS-SD advertiser as the iPad.
    class NcmIpv6MdnsDiscovery
    {
    public:
        explicit NcmIpv6MdnsDiscovery(const NcmIpv6MdnsConfig& config)
            : m_Config(config), m_NtbSequence(config.FirstNtbSequence) {}

        bool BuildQueryNtb(std::vector<uint8_t>& ntb)
        {
            ntb.clear();
            std::vector<uint8_t> dns;
            if (!BuildSidecarMdnsQuery(dns, m_Config.RdLinkOnlyQuery)) return false;
            if (!m_Config.QuerySourcePort) return false;
            dns[0] = static_cast<uint8_t>(m_Config.QueryId >> 8);
            dns[1] = static_cast<uint8_t>(m_Config.QueryId);
            Ipv6UdpEthernetConfig network = m_Config.Network;
            if (m_Config.DirectPeerUnicast)
            {
                if (!IsIpv6LinkLocalAddress(network.DestinationAddress) ||
                    !IsUnicastEthernetAddress(network.DestinationMac)) return false;
            }
            else
            {
                network.DestinationAddress = { 0xFF, 0x02, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0xFB };
                network.DestinationMac = { 0x33, 0x33, 0, 0, 0, 0xFB };
            }
            network.SourcePort = m_Config.QuerySourcePort;
            network.DestinationPort = 5353;
            network.HopLimit = 255;
            std::vector<uint8_t> frame;
            if (!BuildIpv6UdpEthernetFrame(network, dns.data(), dns.size(), frame)) return false;
            const std::vector<std::vector<uint8_t>> frames{ std::move(frame) };
            if (!EncodeNcmNtb16(frames, m_Config.Ncm, m_NtbSequence, ntb)) return false;
            ++m_NtbSequence;
            return true;
        }

        // Feed validated Ethernet frames extracted from an input NTB. Returned
        // endpoints are candidates; callers must do TCP reachability and
        // authenticated Companion identity checks before trusting them.
        bool FeedFrame(const uint8_t* frame, size_t frameSize,
            std::vector<DnsSdEndpoint>& endpoints)
        {
            endpoints.clear();
            Ipv6UdpEthernetPacket packet{};
            if (!ParseIpv6UdpEthernetFrame(frame, frameSize, packet) ||
                packet.SourcePort != 5353 || packet.DestinationPort != m_Config.QuerySourcePort ||
                packet.HopLimit != 255) return false;
            if (m_Config.DirectPeerUnicast &&
                (packet.SourceAddress != m_Config.Network.DestinationAddress ||
                 packet.SourceMac != m_Config.Network.DestinationMac)) return false;
            if (m_Config.QuerySourcePort != 5353 &&
                (packet.DestinationAddress != m_Config.Network.SourceAddress ||
                 packet.Payload.size() < 12 ||
                 packet.Payload[0] != static_cast<uint8_t>(m_Config.QueryId >> 8) ||
                 packet.Payload[1] != static_cast<uint8_t>(m_Config.QueryId))) return false;
            bool isResponse = false;
            std::vector<DnsSdRecord> records;
            if (!ParseDnsSdMessage(packet.Payload.data(), packet.Payload.size(), isResponse, records) ||
                !isResponse) return false;
            std::vector<DnsSdEndpoint> companion;
            std::vector<DnsSdEndpoint> remoteDisplay;
            std::vector<DnsSdEndpoint> remoteDisplayLink;
            if (!CollectDnsSdEndpoints(records, "_companion-link._tcp.local.", companion) ||
                !CollectDnsSdEndpoints(records, "_remoted._tcp.local.", remoteDisplay) ||
                !CollectDnsSdEndpoints(records, "_rdlink._tcp.local.", remoteDisplayLink)) return false;
            try
            {
                endpoints.reserve(companion.size() + remoteDisplay.size() + remoteDisplayLink.size());
                for (auto& endpoint : companion) endpoints.push_back(std::move(endpoint));
                for (auto& endpoint : remoteDisplay) endpoints.push_back(std::move(endpoint));
                for (auto& endpoint : remoteDisplayLink) endpoints.push_back(std::move(endpoint));
            }
            catch (...)
            {
                endpoints.clear();
                return false;
            }
            if (IsIpv6LinkLocalAddress(packet.SourceAddress))
            {
                for (auto& endpoint : endpoints)
                {
                    endpoint.ResponseSourceAddress = packet.SourceAddress;
                    endpoint.ResponseSourceAddressLength = 16;
                }
            }
            return true;
        }

    private:
        NcmIpv6MdnsConfig m_Config;
        uint16_t m_NtbSequence;
    };
}
