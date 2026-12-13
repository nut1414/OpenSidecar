#pragma once

#include "Ipv6UdpEthernet.h"
#include "MdnsDnsSd.h"
#include "NcmNtb16.h"
#include "RapportCompanionLinkAdvertisement.h"

#include <algorithm>
#include <climits>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    namespace NcmCompanionLinkDnsDetail
    {
        inline void Append16(std::vector<uint8_t>& bytes, uint16_t value)
        {
            bytes.push_back(static_cast<uint8_t>(value >> 8));
            bytes.push_back(static_cast<uint8_t>(value));
        }

        inline void Append32(std::vector<uint8_t>& bytes, uint32_t value)
        {
            bytes.push_back(static_cast<uint8_t>(value >> 24));
            bytes.push_back(static_cast<uint8_t>(value >> 16));
            bytes.push_back(static_cast<uint8_t>(value >> 8));
            bytes.push_back(static_cast<uint8_t>(value));
        }

        inline bool AppendName(std::string_view name, std::vector<uint8_t>& bytes)
        {
            if (name.empty() || name.size() > 254 || name.front() == '.' || name.back() != '.')
                return false;
            size_t start = 0;
            while (start < name.size())
            {
                const size_t end = name.find('.', start);
                if (end == std::string_view::npos || end == start || end - start > 63)
                    return false;
                for (size_t i = start; i < end; ++i)
                {
                    const uint8_t c = static_cast<uint8_t>(name[i]);
                    if (c < 0x20 || c >= 0x7f || c == '\\') return false;
                }
                bytes.push_back(static_cast<uint8_t>(end - start));
                bytes.insert(bytes.end(), name.begin() + start, name.begin() + end);
                start = end + 1;
            }
            bytes.push_back(0);
            return true;
        }

        inline bool AppendRecord(std::string_view owner, uint16_t type,
            uint32_t ttl, const std::vector<uint8_t>& data,
            std::vector<uint8_t>& dns, uint16_t rrClass = 1)
        {
            if (data.size() > 65535 || !AppendName(owner, dns)) return false;
            Append16(dns, type);
            Append16(dns, rrClass);
            Append32(dns, ttl);
            Append16(dns, static_cast<uint16_t>(data.size()));
            dns.insert(dns.end(), data.begin(), data.end());
            return true;
        }

        inline bool DnsNameEqualsIgnoreCase(std::string_view a, std::string_view b) noexcept
        {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); ++i)
            {
                const unsigned char ca = static_cast<unsigned char>(a[i]);
                const unsigned char cb = static_cast<unsigned char>(b[i]);
                const unsigned char la = (ca >= 'A' && ca <= 'Z') ? static_cast<unsigned char>(ca + 32) : ca;
                const unsigned char lb = (cb >= 'A' && cb <= 'Z') ? static_cast<unsigned char>(cb + 32) : cb;
                if (la != lb) return false;
            }
            return true;
        }

        inline bool WideToUtf8(std::wstring_view value, std::string& output)
        {
            output.clear();
            if (value.empty() || value.size() > static_cast<size_t>(INT_MAX)) return false;
            const int inputSize = static_cast<int>(value.size());
            const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                value.data(), inputSize, nullptr, 0, nullptr, nullptr);
            if (needed <= 0 || needed > 255) return false;
            try { output.resize(static_cast<size_t>(needed)); }
            catch (...) { return false; }
            return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                value.data(), inputSize, output.data(), needed, nullptr, nullptr) == needed;
        }

        inline bool QueryRequestsCompanionService(const uint8_t* dns, size_t size,
            std::string_view expectedInstance, std::string_view expectedHost,
            bool& serviceEnumeration, bool& unicastResponse, uint16_t& queryId)
        {
            serviceEnumeration = false;
            unicastResponse = false;
            queryId = 0;
            if (!dns || size < 12) return false;
            queryId = Detail::DnsRead16(dns);
            bool isResponse = false;
            std::vector<DnsSdRecord> validatedRecords;
            if (!ParseDnsSdMessage(dns, size, isResponse, validatedRecords) || isResponse)
                return false;
            const uint16_t questions = Detail::DnsRead16(dns + 4);
            if (questions == 0 || questions > 128) return false;
            size_t offset = 12;
            bool found = false;
            for (uint16_t i = 0; i < questions; ++i)
            {
                std::string name;
                size_t consumed = 0;
                if (!Detail::ParseDnsName(dns, size, offset, name, consumed) ||
                    consumed > size - offset || size - offset - consumed < 4) return false;
                offset += consumed;
                const uint16_t type = Detail::DnsRead16(dns + offset);
                const uint16_t rawClass = Detail::DnsRead16(dns + offset + 2);
                const uint16_t klass = rawClass & 0x7fff;
                offset += 4;
                if (klass != 1 && klass != 255) continue;
                const bool qu = (rawClass & 0x8000) != 0;
                if (DnsNameEqualsIgnoreCase(name, "_services._dns-sd._udp.local.") &&
                    (type == 12 || type == 255))
                {
                    serviceEnumeration = true;
                    unicastResponse = unicastResponse || qu;
                    found = true;
                }
                else if (DnsNameEqualsIgnoreCase(name, "_companion-link._tcp.local.") &&
                    (type == 12 || type == 255))
                {
                    unicastResponse = unicastResponse || qu;
                    found = true;
                }
                else if (!expectedInstance.empty() &&
                    DnsNameEqualsIgnoreCase(name, expectedInstance) &&
                    (type == 33 || type == 16 || type == 255))
                {
                    unicastResponse = unicastResponse || qu;
                    found = true;
                }
                else if (!expectedHost.empty() &&
                    DnsNameEqualsIgnoreCase(name, expectedHost) &&
                    (type == 28 || type == 1 || type == 255))
                {
                    unicastResponse = unicastResponse || qu;
                    found = true;
                }
            }
            return found;
        }
    }

    // Builds a caller-profiled Companion Link DNS-SD response directly over
    // the raw NCM Ethernet link. The service identity values are never guessed
    // here; the caller must provide a validated advertisement and the exact
    // local link address and listener port.
    class NcmIpv6CompanionLinkAdvertiser final
    {
    public:
        NcmIpv6CompanionLinkAdvertiser(const Ipv6UdpEthernetConfig& network,
            const NcmNtb16Limits& ncm, uint16_t firstNtbSequence,
            std::string instanceLabel, std::string hostName, uint16_t port,
            const RapportCompanionLinkAdvertisement& advertisement)
            : m_Network(network), m_Ncm(ncm), m_NextSequence(firstNtbSequence),
              m_InstanceLabel(std::move(instanceLabel)), m_HostName(std::move(hostName)),
              m_Port(port), m_Advertisement(advertisement)
        {
            m_Valid = ValidateConfiguration();
        }

        bool IsValid() const noexcept { return m_Valid; }
        const std::array<uint8_t, 6>& LocalMac() const noexcept { return m_Network.SourceMac; }
        const std::array<uint8_t, 16>& LocalAddress() const noexcept { return m_Network.SourceAddress; }
        uint16_t Port() const noexcept { return m_Port; }
        bool UsesOutputLimits(const NcmNtb16Limits& limits) const noexcept
        {
            return m_Ncm.MaxSize == limits.MaxSize && m_Ncm.Divisor == limits.Divisor &&
                m_Ncm.Remainder == limits.Remainder && m_Ncm.Alignment == limits.Alignment &&
                m_Ncm.MaxDatagrams == limits.MaxDatagrams && m_Ncm.MaxFrame == limits.MaxFrame;
        }

        bool BuildAnnouncementNtb(std::vector<uint8_t>& responseNtb)
        {
            responseNtb.clear();
            if (!m_Valid) return false;
            return BuildPacketNtb(false, 0,
                std::array<uint8_t, 6>{ 0x33, 0x33, 0, 0, 0, 0xFB },
                std::array<uint8_t, 16>{ 0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB },
                5353, responseNtb);
        }

        bool TryBuildResponseNtb(const uint8_t* queryFrame, size_t queryFrameSize,
            bool& responseBuilt, std::vector<uint8_t>& responseNtb)
        {
            responseBuilt = false;
            responseNtb.clear();
            if (!m_Valid || !queryFrame) return false;
            Ipv6UdpEthernetPacket query{};
            if (!ParseIpv6UdpEthernetFrame(queryFrame, queryFrameSize, query) ||
                query.DestinationPort != 5353 || query.SourcePort == 0 || query.HopLimit != 255 ||
                !IsIpv6LinkLocalAddress(query.SourceAddress))
                return false;
            bool serviceEnumeration = false;
            bool unicastResponse = false;
            uint16_t queryId = 0;
            const std::string instance = m_InstanceLabel + "._companion-link._tcp.local.";
            if (!NcmCompanionLinkDnsDetail::QueryRequestsCompanionService(
                    query.Payload.data(), query.Payload.size(), instance, m_HostName,
                    serviceEnumeration, unicastResponse, queryId)) return true;

            const bool sendUnicast = unicastResponse || query.SourcePort != 5353;
            const auto destMac = sendUnicast ? query.SourceMac :
                std::array<uint8_t, 6>{ 0x33, 0x33, 0, 0, 0, 0xFB };
            const auto destAddr = sendUnicast ? query.SourceAddress :
                std::array<uint8_t, 16>{ 0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB };
            const uint16_t destPort = sendUnicast ? query.SourcePort : 5353;
            const uint16_t responseId = sendUnicast ? queryId : 0;
            if (!BuildPacketNtb(serviceEnumeration, responseId, destMac, destAddr, destPort, responseNtb))
                return false;
            responseBuilt = true;
            return true;
        }

        uint16_t NextNtbSequence() const noexcept { return m_NextSequence; }

    private:
        bool BuildPacketNtb(bool serviceEnumeration, uint16_t responseId,
            const std::array<uint8_t, 6>& destMac,
            const std::array<uint8_t, 16>& destAddress, uint16_t destPort,
            std::vector<uint8_t>& responseNtb)
        {
            std::vector<uint8_t> dns;
            if (!BuildResponse(serviceEnumeration, responseId, dns)) return false;
            Ipv6UdpEthernetConfig response = m_Network;
            response.DestinationMac = destMac;
            response.DestinationAddress = destAddress;
            response.SourcePort = 5353;
            response.DestinationPort = destPort;
            response.HopLimit = 255;
            std::vector<uint8_t> ethernet;
            if (!BuildIpv6UdpEthernetFrame(response, dns.data(), dns.size(), ethernet))
                return false;
            const std::vector<std::vector<uint8_t>> datagrams{ std::move(ethernet) };
            if (!EncodeNcmNtb16(datagrams, m_Ncm, m_NextSequence, responseNtb))
                return false;
            ++m_NextSequence;
            return true;
        }
        bool ValidateConfiguration()
        {
            if (!ValidateRapportCompanionLinkAdvertisement(m_Advertisement) ||
                m_InstanceLabel.empty() || m_InstanceLabel.size() > 63 || m_Port == 0 ||
                !IsUnicastEthernetAddress(m_Network.SourceMac) ||
                !IsNonzeroIpv6Address(m_Network.SourceAddress) ||
                m_Network.SourceAddress[0] != 0xFE || (m_Network.SourceAddress[1] & 0xC0) != 0x80 ||
                m_Ncm.MaxSize < 64 || m_Ncm.MaxSize > 0xFFFF || m_Ncm.Divisor == 0 ||
                m_Ncm.Alignment == 0) return false;
            for (const unsigned char c : m_InstanceLabel)
                if (c < 0x20 || c >= 0x7f || c == '.') return false;
            if (m_HostName.empty() || m_HostName.back() != '.') return false;
            return m_HostName.size() <= 254;
        }

        bool BuildResponse(bool serviceEnumeration, uint16_t responseId, std::vector<uint8_t>& dns) const
        {
            using namespace NcmCompanionLinkDnsDetail;
            dns.clear();
            const std::string service = "_companion-link._tcp.local.";
            const std::string instance = m_InstanceLabel + "." + service;
            try
            {
                dns.assign(12, 0);
                dns[0] = static_cast<uint8_t>(responseId >> 8);
                dns[1] = static_cast<uint8_t>(responseId);
                dns[2] = 0x84; // response, authoritative
                dns[7] = serviceEnumeration ? 1 : 4;
                const uint32_t ttl = 120;
                if (serviceEnumeration)
                {
                    std::vector<uint8_t> ptr;
                    if (!AppendName(service, ptr) ||
                        !AppendRecord("_services._dns-sd._udp.local.", 12, ttl, ptr, dns, 1))
                        return false;
                    return dns.size() <= 9000;
                }

                std::vector<uint8_t> ptr, srv, txt, aaaa;
                if (!AppendName(instance, ptr)) return false;
                Append16(srv, 0); // priority
                Append16(srv, 0); // weight
                Append16(srv, m_Port);
                if (!AppendName(m_HostName, srv)) return false;
                for (const auto& item : m_Advertisement.TxtItems)
                {
                    std::string key, value;
                    if (!WideToUtf8(item.first, key) || !WideToUtf8(item.second, value) ||
                        key.find('=') != std::string::npos || key.size() + 1 + value.size() > 255)
                        return false;
                    const size_t itemSize = key.size() + 1 + value.size();
                    txt.push_back(static_cast<uint8_t>(itemSize));
                    txt.insert(txt.end(), key.begin(), key.end());
                    txt.push_back('=');
                    txt.insert(txt.end(), value.begin(), value.end());
                }
                aaaa.assign(m_Network.SourceAddress.begin(), m_Network.SourceAddress.end());
                if (!AppendRecord(service, 12, ttl, ptr, dns, 1) ||
                    !AppendRecord(instance, 33, ttl, srv, dns, 0x8001) ||
                    !AppendRecord(instance, 16, ttl, txt, dns, 0x8001) ||
                    !AppendRecord(m_HostName, 28, ttl, aaaa, dns, 0x8001)) return false;
                return dns.size() <= 9000;
            }
            catch (...) { dns.clear(); return false; }
        }

        Ipv6UdpEthernetConfig m_Network;
        NcmNtb16Limits m_Ncm;
        uint16_t m_NextSequence;
        std::string m_InstanceLabel;
        std::string m_HostName;
        uint16_t m_Port;
        RapportCompanionLinkAdvertisement m_Advertisement;
        bool m_Valid = false;
    };
}
