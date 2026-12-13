#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct DnsSdTextValueShape
    {
        std::string Key;
        size_t ValueLength = 0;
    };

    struct DnsSdRecord
    {
        std::string Owner;
        uint16_t Type = 0;
        uint32_t Ttl = 0;
        std::string Target;
        uint16_t Port = 0;
        std::vector<std::string> TextKeys;
        std::vector<std::pair<std::string, std::string>> TextProperties;
        std::vector<DnsSdTextValueShape> TextValueShapes;
        std::array<uint8_t, 16> Address{};
        uint8_t AddressLength = 0;
    };

    struct DnsSdEndpoint
    {
        std::string Service;
        std::string Instance; // Keep in memory; do not log names from the device.
        std::string Target;
        uint16_t Port = 0;
        std::vector<std::string> TextKeys;
        std::vector<std::pair<std::string, std::string>> TextProperties;
        std::vector<DnsSdTextValueShape> TextValueShapes;
        std::vector<std::array<uint8_t, 16>> Addresses;
        std::vector<uint8_t> AddressLengths;
        // Link-local sender of the validated mDNS response. This is routing
        // evidence only, distinct from an SRV target's advertised AAAA records.
        std::array<uint8_t, 16> ResponseSourceAddress{};
        uint8_t ResponseSourceAddressLength = 0;
        uint32_t PtrTtl = 0;
        uint32_t SrvTtl = 0;
    };

    struct DnsSdTxtValueShapeSummary
    {
        size_t Count = 0;
        size_t MinimumLength = 0;
        size_t MaximumLength = 0;
    };

    inline DnsSdTxtValueShapeSummary SummarizeDnsSdTxtValueShape(
        const std::vector<DnsSdEndpoint>& endpoints, std::string_view key,
        std::string_view service = {})
    {
        DnsSdTxtValueShapeSummary summary{};
        for (const auto& endpoint : endpoints)
        {
            if (!service.empty() && endpoint.Service != service) continue;
            for (const auto& property : endpoint.TextValueShapes)
            {
                if (property.Key != key) continue;
                if (summary.Count == 0)
                    summary.MinimumLength = summary.MaximumLength = property.ValueLength;
                else
                {
                    summary.MinimumLength = (std::min)(summary.MinimumLength, property.ValueLength);
                    summary.MaximumLength = (std::max)(summary.MaximumLength, property.ValueLength);
                }
                ++summary.Count;
            }
        }
        return summary;
    }

    namespace Detail
    {
        inline uint16_t DnsRead16(const uint8_t* bytes)
        {
            return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
        }

        inline uint32_t DnsRead32(const uint8_t* bytes)
        {
            return (static_cast<uint32_t>(bytes[0]) << 24) |
                (static_cast<uint32_t>(bytes[1]) << 16) |
                (static_cast<uint32_t>(bytes[2]) << 8) | bytes[3];
        }

        inline bool ParseDnsName(const uint8_t* bytes, size_t size, size_t offset,
            std::string& name, size_t& consumed)
        {
            name.clear();
            consumed = 0;
            if (!bytes || offset >= size) return false;
            std::vector<size_t> visited;
            size_t position = offset;
            size_t expandedLength = 1;
            bool jumped = false;
            for (size_t steps = 0; steps < 128; ++steps)
            {
                if (position >= size ||
                    std::find(visited.begin(), visited.end(), position) != visited.end()) return false;
                visited.push_back(position);
                const uint8_t labelLength = bytes[position];
                if ((labelLength & 0xC0) == 0xC0)
                {
                    if (position + 1 >= size) return false;
                    if (!jumped)
                    {
                        consumed = position + 2 - offset;
                        jumped = true;
                    }
                    position = (static_cast<size_t>(labelLength & 0x3F) << 8) | bytes[position + 1];
                    continue;
                }
                if (labelLength & 0xC0) return false;
                ++position;
                if (labelLength == 0)
                {
                    if (!jumped) consumed = position - offset;
                    name.push_back('.');
                    return expandedLength <= 255;
                }
                if (position + labelLength > size) return false;
                expandedLength += static_cast<size_t>(labelLength) + 1;
                if (expandedLength > 255) return false;
                if (!name.empty()) name.push_back('.');
                for (size_t i = 0; i < labelLength; ++i)
                {
                    uint8_t c = bytes[position + i];
                    if (c == 0) return false;
                    if (c == '.' || c == '\\') name.push_back('\\');
                    if (c >= 'A' && c <= 'Z') c = static_cast<uint8_t>(c + ('a' - 'A'));
                    name.push_back(static_cast<char>(c));
                }
                position += labelLength;
            }
            return false;
        }
    }

    // Parse a bounded DNS response, retaining printable TXT key/value pairs in
    // memory for authenticated endpoint handoff validation. Callers must not
    // log identity-bearing TXT values. A failed parse clears all output.
    inline bool ParseDnsSdMessage(const uint8_t* bytes, size_t size,
        bool& isResponse, std::vector<DnsSdRecord>& records)
    {
        isResponse = false;
        records.clear();
        if (!bytes || size < 12 || size > 65535) return false;
        try
        {
            const uint16_t flags = Detail::DnsRead16(bytes + 2);
            const uint16_t questions = Detail::DnsRead16(bytes + 4);
            const uint32_t recordCount = static_cast<uint32_t>(Detail::DnsRead16(bytes + 6)) +
                Detail::DnsRead16(bytes + 8) + Detail::DnsRead16(bytes + 10);
            if ((flags & 0x780F) != 0 || (flags & 0x0200) != 0 || questions > 128 || recordCount > 512)
                return false;
            size_t offset = 12;
            for (uint16_t i = 0; i < questions; ++i)
            {
                std::string ignored;
                size_t nameSize = 0;
                if (!Detail::ParseDnsName(bytes, size, offset, ignored, nameSize) ||
                    nameSize > size - offset || size - offset - nameSize < 4) return false;
                offset += nameSize + 4;
            }

            for (uint32_t i = 0; i < recordCount; ++i)
            {
                DnsSdRecord record{};
                size_t nameSize = 0;
                if (!Detail::ParseDnsName(bytes, size, offset, record.Owner, nameSize) ||
                    nameSize > size - offset || size - offset - nameSize < 10) return false;
                offset += nameSize;
                record.Type = Detail::DnsRead16(bytes + offset);
                const uint16_t klass = Detail::DnsRead16(bytes + offset + 2);
                record.Ttl = Detail::DnsRead32(bytes + offset + 4);
                const uint16_t rdLength = Detail::DnsRead16(bytes + offset + 8);
                offset += 10;
                if (rdLength > size - offset) return false;
                const size_t end = offset + rdLength;
                if ((klass & 0x7FFF) == 1)
                {
                    if (record.Type == 12)
                    {
                        size_t targetSize = 0;
                        if (!Detail::ParseDnsName(bytes, size, offset, record.Target, targetSize) ||
                            targetSize != rdLength) return false;
                    }
                    else if (record.Type == 33)
                    {
                        if (rdLength < 7) return false;
                        record.Port = Detail::DnsRead16(bytes + offset + 4);
                        size_t targetSize = 0;
                        if (!Detail::ParseDnsName(bytes, size, offset + 6, record.Target, targetSize) ||
                            targetSize != rdLength - 6) return false;
                    }
                    else if (record.Type == 16)
                    {
                        size_t cursor = offset;
                        while (cursor < end)
                        {
                            const size_t textSize = bytes[cursor++];
                            if (textSize > end - cursor) return false;
                            size_t keyLength = 0;
                            while (keyLength < textSize && bytes[cursor + keyLength] != '=') ++keyLength;
                            bool printable = keyLength != 0;
                            for (size_t j = 0; j < keyLength; ++j)
                                printable = printable && bytes[cursor + j] >= 0x20 && bytes[cursor + j] < 0x7F;
                            if (printable)
                            {
                                record.TextKeys.emplace_back(reinterpret_cast<const char*>(bytes + cursor), keyLength);
                                record.TextValueShapes.push_back({
                                    std::string(reinterpret_cast<const char*>(bytes + cursor), keyLength),
                                    keyLength < textSize ? textSize - keyLength - 1 : 0 });
                                if (keyLength < textSize)
                                {
                                    bool valuePrintable = true;
                                    for (size_t j = keyLength + 1; j < textSize; ++j)
                                        valuePrintable = valuePrintable && bytes[cursor + j] >= 0x20 &&
                                            bytes[cursor + j] < 0x7F;
                                    if (valuePrintable)
                                        record.TextProperties.emplace_back(
                                            std::string(reinterpret_cast<const char*>(bytes + cursor), keyLength),
                                            std::string(reinterpret_cast<const char*>(bytes + cursor + keyLength + 1),
                                                textSize - keyLength - 1));
                                }
                            }
                            cursor += textSize;
                        }
                        std::sort(record.TextKeys.begin(), record.TextKeys.end());
                        record.TextKeys.erase(std::unique(record.TextKeys.begin(), record.TextKeys.end()),
                            record.TextKeys.end());
                    }
                    else if (record.Type == 1 || record.Type == 28)
                    {
                        const size_t expected = record.Type == 1 ? 4 : 16;
                        if (rdLength != expected) return false;
                        std::copy(bytes + offset, bytes + end, record.Address.begin());
                        record.AddressLength = static_cast<uint8_t>(expected);
                    }
                    else
                    {
                        offset = end;
                        continue;
                    }
                    records.push_back(std::move(record));
                }
                offset = end;
            }
            if (offset != size) { records.clear(); return false; }
            isResponse = (flags & 0x8000) != 0;
            return true;
        }
        catch (...)
        {
            records.clear();
            isResponse = false;
            return false;
        }
    }

    inline bool BuildSidecarMdnsQuery(std::vector<uint8_t>& bytes, bool rdLinkOnly = false)
    {
        bytes.clear();
        try
        {
            bytes.assign(12, 0);
            bytes[5] = rdLinkOnly ? 1 : 3;
            for (const std::string_view service : {
                    std::string_view("_companion-link._tcp.local."),
                    std::string_view("_remoted._tcp.local."),
                    std::string_view("_rdlink._tcp.local.") })
            {
                if (rdLinkOnly && service != "_rdlink._tcp.local.") continue;
                size_t begin = 0;
                while (begin < service.size())
                {
                    const size_t dot = service.find('.', begin);
                    if (dot == std::string_view::npos) return false;
                    const size_t labelSize = dot - begin;
                    if (labelSize > 63) return false;
                    bytes.push_back(static_cast<uint8_t>(labelSize));
                    bytes.insert(bytes.end(), service.begin() + static_cast<ptrdiff_t>(begin),
                        service.begin() + static_cast<ptrdiff_t>(dot));
                    begin = dot + 1;
                    if (begin == service.size()) { bytes.push_back(0); break; }
                }
                bytes.insert(bytes.end(), { 0, 12, 0, 1 }); // PTR, IN.
            }
            return bytes.size() <= 512;
        }
        catch (...)
        {
            bytes.clear();
            return false;
        }
    }

    // Join only safe DNS-SD metadata. Callers decide which service owners they
    // trust and must separately verify live reachability and Companion identity.
    inline bool CollectDnsSdEndpoints(const std::vector<DnsSdRecord>& records,
        std::string_view serviceOwner, std::vector<DnsSdEndpoint>& endpoints)
    {
        endpoints.clear();
        try
        {
            for (const auto& ptr : records)
            {
                if (ptr.Type != 12 || ptr.Owner != serviceOwner || ptr.Ttl == 0 || ptr.Target.empty()) continue;
                for (const auto& srv : records)
                {
                    if (srv.Type != 33 || srv.Owner != ptr.Target || srv.Ttl == 0 ||
                        srv.Port == 0 || srv.Target.empty()) continue;
                    DnsSdEndpoint candidate{};
                    candidate.Service.assign(serviceOwner);
                    candidate.Instance = ptr.Target;
                    candidate.Target = srv.Target;
                    candidate.Port = srv.Port;
                    candidate.PtrTtl = ptr.Ttl;
                    candidate.SrvTtl = srv.Ttl;
                    for (const auto& record : records)
                    {
                        if (record.Ttl == 0) continue;
                        if (record.Owner == srv.Target && record.AddressLength != 0)
                        {
                            candidate.Addresses.push_back(record.Address);
                            candidate.AddressLengths.push_back(record.AddressLength);
                        }
                        if (record.Owner == ptr.Target && record.Type == 16)
                        {
                            candidate.TextKeys.insert(candidate.TextKeys.end(),
                                record.TextKeys.begin(), record.TextKeys.end());
                            candidate.TextProperties.insert(candidate.TextProperties.end(),
                                record.TextProperties.begin(), record.TextProperties.end());
                            candidate.TextValueShapes.insert(candidate.TextValueShapes.end(),
                                record.TextValueShapes.begin(), record.TextValueShapes.end());
                        }
                    }
                    std::sort(candidate.TextKeys.begin(), candidate.TextKeys.end());
                    candidate.TextKeys.erase(std::unique(candidate.TextKeys.begin(), candidate.TextKeys.end()),
                        candidate.TextKeys.end());
                    if (endpoints.size() >= 32) { endpoints.clear(); return false; }
                    endpoints.push_back(std::move(candidate));
                }
            }
            return true;
        }
        catch (...)
        {
            endpoints.clear();
            return false;
        }
    }
}
