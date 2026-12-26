#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <string_view>
#include <vector>

namespace OpenSidecar
{
    inline bool ParseIpv6UnicastAddressLiteral(std::string_view text,
        std::array<uint8_t, 16>& address)
    {
        address = {};
        if (text.empty() || text.size() > 1024 || text.front() == '[' || text.back() == ']')
            return false;

        const size_t zonePosition = text.find('%');
        if (zonePosition != std::string_view::npos)
        {
            if (zonePosition == 0 || zonePosition + 1 == text.size() ||
                text.find('%', zonePosition + 1) != std::string_view::npos ||
                text.size() - zonePosition - 1 > 64) return false;
            for (char ch : text.substr(zonePosition + 1))
            {
                const bool valid = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
                if (!valid) return false;
            }
            text = text.substr(0, zonePosition);
        }

        const size_t compression = text.find("::");
        if (compression != std::string_view::npos &&
            text.find("::", compression + 2) != std::string_view::npos) return false;

        auto parseGroups = [](std::string_view part, std::array<uint16_t, 8>& groups,
            size_t& count) -> bool
        {
            count = 0;
            if (part.empty()) return true;
            size_t start = 0;
            while (start < part.size())
            {
                const size_t end = part.find(':', start);
                const size_t stop = end == std::string_view::npos ? part.size() : end;
                const size_t length = stop - start;
                if (length == 0 || length > 4 || count >= groups.size()) return false;
                uint16_t value = 0;
                for (size_t i = start; i < stop; ++i)
                {
                    const char ch = part[i];
                    uint8_t digit = 0;
                    if (ch >= '0' && ch <= '9') digit = static_cast<uint8_t>(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') digit = static_cast<uint8_t>(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') digit = static_cast<uint8_t>(ch - 'A' + 10);
                    else return false;
                    value = static_cast<uint16_t>((value << 4) | digit);
                }
                groups[count++] = value;
                if (end == std::string_view::npos) break;
                start = end + 1;
                if (start == part.size()) return false;
            }
            return true;
        };

        std::array<uint16_t, 8> left{}, right{};
        size_t leftCount = 0, rightCount = 0;
        if (compression == std::string_view::npos)
        {
            if (!parseGroups(text, left, leftCount) || leftCount != 8) return false;
        }
        else
        {
            if (!parseGroups(text.substr(0, compression), left, leftCount) ||
                !parseGroups(text.substr(compression + 2), right, rightCount) ||
                leftCount + rightCount >= 8) return false;
        }

        std::array<uint16_t, 8> groups{};
        for (size_t i = 0; i < leftCount; ++i) groups[i] = left[i];
        if (compression == std::string_view::npos)
        {
            groups = left;
        }
        else
        {
            for (size_t i = 0; i < rightCount; ++i)
                groups[groups.size() - rightCount + i] = right[i];
        }
        for (size_t i = 0; i < groups.size(); ++i)
        {
            address[i * 2] = static_cast<uint8_t>(groups[i] >> 8);
            address[i * 2 + 1] = static_cast<uint8_t>(groups[i]);
        }
        if (!std::any_of(address.begin(), address.end(), [](uint8_t value) { return value != 0; }) ||
            address[0] == 0xFF)
        {
            address = {};
            return false;
        }
        return true;
    }

    struct Ipv6UdpEthernetConfig
    {
        std::array<uint8_t, 6> SourceMac{};
        std::array<uint8_t, 6> DestinationMac{};
        std::array<uint8_t, 16> SourceAddress{};
        std::array<uint8_t, 16> DestinationAddress{};
        uint16_t SourcePort = 0;
        uint16_t DestinationPort = 0;
        uint8_t HopLimit = 64;
    };

    struct Ipv6UdpEthernetPacket
    {
        std::array<uint8_t, 6> SourceMac{};
        std::array<uint8_t, 6> DestinationMac{};
        std::array<uint8_t, 16> SourceAddress{};
        std::array<uint8_t, 16> DestinationAddress{};
        uint16_t SourcePort = 0;
        uint16_t DestinationPort = 0;
        uint8_t HopLimit = 0;
        std::vector<uint8_t> Payload;
    };

    inline uint16_t Ipv6UdpChecksum(
        const std::array<uint8_t, 16>& source,
        const std::array<uint8_t, 16>& destination,
        const uint8_t* udp,
        size_t udpLength)
    {
        uint64_t sum = 0;
        auto add = [&sum](const uint8_t* bytes, size_t length) {
            size_t i = 0;
            for (; i + 1 < length; i += 2)
            {
                sum += (static_cast<uint16_t>(bytes[i]) << 8) | bytes[i + 1];
            }
            if (i < length) { sum += static_cast<uint16_t>(bytes[i]) << 8; }
        };
        add(source.data(), source.size());
        add(destination.data(), destination.size());
        const uint32_t length32 = static_cast<uint32_t>(udpLength);
        const uint8_t pseudoTail[8] = {
            static_cast<uint8_t>(length32 >> 24), static_cast<uint8_t>(length32 >> 16),
            static_cast<uint8_t>(length32 >> 8), static_cast<uint8_t>(length32),
            0, 0, 0, 17,
        };
        add(pseudoTail, sizeof(pseudoTail));
        add(udp, udpLength);
        while (sum >> 16) { sum = (sum & 0xFFFFu) + (sum >> 16); }
        return static_cast<uint16_t>(~sum);
    }

    inline bool IsUnicastEthernetAddress(const std::array<uint8_t, 6>& address)
    {
        // Test exactly the six MAC bytes, including when this field is
        // immediately followed by a nonzero IPv6 address on ARM64.
        return !(address[0] & 1) &&
            (address[0] | address[1] | address[2] | address[3] | address[4] | address[5]) != 0;
    }

    inline bool IsNonzeroIpv6Address(const std::array<uint8_t, 16>& address)
    {
        return std::any_of(address.begin(), address.end(), [](uint8_t value) { return value != 0; });
    }

    inline bool IsIpv6MulticastMacMapping(const std::array<uint8_t, 6>& mac,
        const std::array<uint8_t, 16>& address)
    {
        return address[0] == 0xFF && mac[0] == 0x33 && mac[1] == 0x33 &&
            std::equal(address.end() - 4, address.end(), mac.end() - 4);
    }

    // Build one Ethernet/IPv6/UDP datagram from explicit, caller-verified link
    // parameters. No address discovery, session negotiation, or USB I/O occurs.
    inline bool BuildIpv6UdpEthernetFrame(
        const Ipv6UdpEthernetConfig& config,
        const uint8_t* payload,
        size_t payloadSize,
        std::vector<uint8_t>& output)
    {
        output.clear();
        const bool destinationMacValid = config.DestinationAddress[0] == 0xFF
            ? IsIpv6MulticastMacMapping(config.DestinationMac, config.DestinationAddress)
            : IsUnicastEthernetAddress(config.DestinationMac);
        if (!payload || payloadSize == 0 || payloadSize > 65535u - 8u ||
            config.SourcePort == 0 || config.DestinationPort == 0 || config.HopLimit == 0 ||
            !IsUnicastEthernetAddress(config.SourceMac) || !destinationMacValid ||
            !IsNonzeroIpv6Address(config.SourceAddress) || !IsNonzeroIpv6Address(config.DestinationAddress) ||
            config.SourceAddress[0] == 0xFF)
        {
            return false;
        }

        const size_t udpLength = 8 + payloadSize;
        const size_t ipv6Offset = 14;
        const size_t udpOffset = ipv6Offset + 40;
        try
        {
            output.assign(std::max<size_t>(60, udpOffset + udpLength), 0);
        }
        catch (const std::bad_alloc&)
        {
            output.clear();
            return false;
        }
        std::copy(config.DestinationMac.begin(), config.DestinationMac.end(), output.begin());
        std::copy(config.SourceMac.begin(), config.SourceMac.end(), output.begin() + 6);
        output[12] = 0x86; output[13] = 0xDD;
        output[ipv6Offset] = 0x60;
        output[ipv6Offset + 4] = static_cast<uint8_t>(udpLength >> 8);
        output[ipv6Offset + 5] = static_cast<uint8_t>(udpLength);
        output[ipv6Offset + 6] = 17;
        output[ipv6Offset + 7] = config.HopLimit;
        std::copy(config.SourceAddress.begin(), config.SourceAddress.end(), output.begin() + ipv6Offset + 8);
        std::copy(config.DestinationAddress.begin(), config.DestinationAddress.end(), output.begin() + ipv6Offset + 24);
        output[udpOffset] = static_cast<uint8_t>(config.SourcePort >> 8);
        output[udpOffset + 1] = static_cast<uint8_t>(config.SourcePort);
        output[udpOffset + 2] = static_cast<uint8_t>(config.DestinationPort >> 8);
        output[udpOffset + 3] = static_cast<uint8_t>(config.DestinationPort);
        output[udpOffset + 4] = static_cast<uint8_t>(udpLength >> 8);
        output[udpOffset + 5] = static_cast<uint8_t>(udpLength);
        std::copy(payload, payload + payloadSize, output.begin() + udpOffset + 8);
        uint16_t checksum = Ipv6UdpChecksum(
            config.SourceAddress, config.DestinationAddress, output.data() + udpOffset, udpLength);
        if (checksum == 0) { checksum = 0xFFFF; }
        output[udpOffset + 6] = static_cast<uint8_t>(checksum >> 8);
        output[udpOffset + 7] = static_cast<uint8_t>(checksum);
        return true;
    }

    // Parse one unfragmented IPv6/UDP Ethernet frame. The decoder rejects
    // extension headers and bad IPv6 UDP checksums; Ethernet padding is ignored.
    inline bool ParseIpv6UdpEthernetFrame(const uint8_t* frame, size_t frameSize,
        Ipv6UdpEthernetPacket& output)
    {
        output = {};
        if (!frame || frameSize < 14 + 40 + 8 || frame[12] != 0x86 || frame[13] != 0xDD ||
            frame[14] >> 4 != 6 || frame[20] != 17 || frame[21] == 0) return false;
        const size_t ipv6PayloadSize = (static_cast<size_t>(frame[18]) << 8) | frame[19];
        if (ipv6PayloadSize < 8 || frameSize < 14 + 40 + ipv6PayloadSize) return false;
        const uint8_t* udp = frame + 54;
        const uint16_t udpLength = static_cast<uint16_t>((static_cast<uint16_t>(udp[4]) << 8) | udp[5]);
        if (udpLength != ipv6PayloadSize || udpLength < 8 || (udp[6] == 0 && udp[7] == 0)) return false;
        std::copy(frame + 6, frame + 12, output.SourceMac.begin());
        std::copy(frame, frame + 6, output.DestinationMac.begin());
        std::copy(frame + 22, frame + 38, output.SourceAddress.begin());
        std::copy(frame + 38, frame + 54, output.DestinationAddress.begin());
        const bool destinationMacValid = output.DestinationAddress[0] == 0xFF
            ? IsIpv6MulticastMacMapping(output.DestinationMac, output.DestinationAddress)
            : IsUnicastEthernetAddress(output.DestinationMac);
        if (!IsUnicastEthernetAddress(output.SourceMac) || !destinationMacValid ||
            !IsNonzeroIpv6Address(output.SourceAddress) || !IsNonzeroIpv6Address(output.DestinationAddress) ||
            output.SourceAddress[0] == 0xFF ||
            ((static_cast<uint16_t>(udp[0]) << 8) | udp[1]) == 0 ||
            ((static_cast<uint16_t>(udp[2]) << 8) | udp[3]) == 0 ||
            Ipv6UdpChecksum(output.SourceAddress, output.DestinationAddress, udp, udpLength) != 0)
        {
            output = {};
            return false;
        }
        output.SourcePort = static_cast<uint16_t>((static_cast<uint16_t>(udp[0]) << 8) | udp[1]);
        output.DestinationPort = static_cast<uint16_t>((static_cast<uint16_t>(udp[2]) << 8) | udp[3]);
        output.HopLimit = frame[21];
        try { output.Payload.assign(udp + 8, udp + udpLength); }
        catch (...) { output = {}; return false; }
        return true;
    }
}
