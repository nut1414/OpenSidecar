#pragma once

#include "Ipv6UdpEthernet.h"

#include <cstring>

namespace OpenSidecar
{
    struct Ipv6Icmpv6EthernetPacket
    {
        std::array<uint8_t, 6> SourceMac{};
        std::array<uint8_t, 6> DestinationMac{};
        std::array<uint8_t, 16> SourceAddress{};
        std::array<uint8_t, 16> DestinationAddress{};
        uint8_t HopLimit = 0;
        std::vector<uint8_t> Payload;
    };

    inline uint16_t Ipv6Icmpv6Checksum(
        const std::array<uint8_t, 16>& source,
        const std::array<uint8_t, 16>& destination,
        const uint8_t* icmp, size_t icmpLength)
    {
        uint64_t sum = 0;
        auto add = [&sum](const uint8_t* bytes, size_t length) {
            size_t i = 0;
            for (; i + 1 < length; i += 2)
                sum += (static_cast<uint16_t>(bytes[i]) << 8) | bytes[i + 1];
            if (i < length) sum += static_cast<uint16_t>(bytes[i]) << 8;
        };
        add(source.data(), source.size());
        add(destination.data(), destination.size());
        const uint32_t length32 = static_cast<uint32_t>(icmpLength);
        const uint8_t pseudoTail[8] = {
            static_cast<uint8_t>(length32 >> 24), static_cast<uint8_t>(length32 >> 16),
            static_cast<uint8_t>(length32 >> 8), static_cast<uint8_t>(length32),
            0, 0, 0, 58,
        };
        add(pseudoTail, sizeof(pseudoTail));
        add(icmp, icmpLength);
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        return static_cast<uint16_t>(~sum);
    }

    inline bool IsUnspecifiedIpv6Address(const std::array<uint8_t, 16>& address)
    {
        return std::all_of(address.begin(), address.end(), [](uint8_t value) { return value == 0; });
    }

    inline bool IsIpv6LinkLocalAddress(const std::array<uint8_t, 16>& address)
    {
        return address[0] == 0xFE && (address[1] & 0xC0) == 0x80;
    }

    inline bool IsIpv6LinkLocal64Address(const std::array<uint8_t, 16>& address)
    {
        return IsIpv6LinkLocalAddress(address) &&
            std::all_of(address.begin() + 2, address.begin() + 8, [](uint8_t value) { return value == 0; });
    }

    inline std::array<uint8_t, 16> Ipv6SolicitedNodeAddress(const std::array<uint8_t, 16>& target)
    {
        std::array<uint8_t, 16> result{};
        result[0] = 0xFF; result[1] = 0x02; result[11] = 0x01; result[12] = 0xFF;
        std::copy(target.end() - 3, target.end(), result.end() - 3);
        return result;
    }

    inline bool BuildIpv6Icmpv6EthernetFrame(
        const std::array<uint8_t, 6>& sourceMac,
        const std::array<uint8_t, 6>& destinationMac,
        const std::array<uint8_t, 16>& sourceAddress,
        const std::array<uint8_t, 16>& destinationAddress,
        uint8_t hopLimit, const uint8_t* icmp, size_t icmpLength,
        std::vector<uint8_t>& output)
    {
        output.clear();
        const bool destinationMacValid = destinationAddress[0] == 0xFF
            ? IsIpv6MulticastMacMapping(destinationMac, destinationAddress)
            : IsUnicastEthernetAddress(destinationMac);
        if (!icmp || icmpLength < 4 || icmpLength > 65535 || hopLimit == 0 ||
            !IsUnicastEthernetAddress(sourceMac) || !destinationMacValid ||
            (!IsUnspecifiedIpv6Address(sourceAddress) && sourceAddress[0] == 0xFF) ||
            !IsNonzeroIpv6Address(destinationAddress) ||
            (icmp[0] >= 133 && icmp[0] <= 137 && hopLimit != 255)) return false;
        const size_t total = 14 + 40 + icmpLength;
        try { output.assign(std::max<size_t>(60, total), 0); }
        catch (...) { output.clear(); return false; }
        std::copy(destinationMac.begin(), destinationMac.end(), output.begin());
        std::copy(sourceMac.begin(), sourceMac.end(), output.begin() + 6);
        output[12] = 0x86; output[13] = 0xDD;
        output[14] = 0x60;
        output[18] = static_cast<uint8_t>(icmpLength >> 8);
        output[19] = static_cast<uint8_t>(icmpLength);
        output[20] = 58;
        output[21] = hopLimit;
        std::copy(sourceAddress.begin(), sourceAddress.end(), output.begin() + 22);
        std::copy(destinationAddress.begin(), destinationAddress.end(), output.begin() + 38);
        std::copy(icmp, icmp + icmpLength, output.begin() + 54);
        const uint16_t checksum = Ipv6Icmpv6Checksum(sourceAddress, destinationAddress,
            output.data() + 54, icmpLength);
        output[56] = static_cast<uint8_t>(checksum >> 8);
        output[57] = static_cast<uint8_t>(checksum);
        return true;
    }

    // Builds an RFC 4861 Router Advertisement (Type 134) matching macOS remoted
    // ncm_host behavior: Router Lifetime = 0 (non-default gateway so iPad does
    // not route internet traffic over USB), Option 1 Source Link-Layer Address,
    // and Option 3 Prefix Information (/64 ULA prefix with On-Link + Autonomous).
    inline bool BuildIpv6RouterAdvertisementEthernetFrame(
        const std::array<uint8_t, 6>& sourceMac,
        const std::array<uint8_t, 16>& sourceLinkLocalAddress,
        const std::array<uint8_t, 8>& ulaPrefix64,
        std::vector<uint8_t>& output,
        const std::array<uint8_t, 6>* unicastDestinationMac = nullptr,
        const std::array<uint8_t, 16>* unicastDestinationAddress = nullptr)
    {
        output.clear();
        if (!IsUnicastEthernetAddress(sourceMac) ||
            !IsIpv6LinkLocalAddress(sourceLinkLocalAddress) ||
            (ulaPrefix64[0] & 0xFEu) != 0xFCu)
            return false;

        std::array<uint8_t, 6> destMac{ 0x33, 0x33, 0x00, 0x00, 0x00, 0x01 };
        std::array<uint8_t, 16> destIp{ 0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
        if (unicastDestinationMac && unicastDestinationAddress &&
            IsUnicastEthernetAddress(*unicastDestinationMac) &&
            IsIpv6LinkLocalAddress(*unicastDestinationAddress))
        {
            destMac = *unicastDestinationMac;
            destIp = *unicastDestinationAddress;
        }

        std::array<uint8_t, 56> ra{};
        ra[0] = 134; // Router Advertisement
        ra[1] = 0;
        ra[4] = 64;  // Cur Hop Limit
        ra[5] = 0;   // Stateless SLAAC (M=0, O=0)
        // Router Lifetime = 0 (bytes 6..7) so iPad keeps Wi-Fi default route.
        // Option 1: Source Link-Layer Address (8 bytes)
        ra[16] = 1;
        ra[17] = 1;
        std::copy(sourceMac.begin(), sourceMac.end(), ra.begin() + 18);
        // Option 3: Prefix Information (32 bytes)
        ra[24] = 3;
        ra[25] = 4;
        ra[26] = 64;   // Prefix Length = 64
        ra[27] = 0xC0; // L=1 (on-link), A=1 (autonomous SLAAC)
        // Valid Lifetime = 3600s (0x00000E10), Preferred Lifetime = 1800s (0x00000708)
        ra[30] = 0x0E; ra[31] = 0x10;
        ra[34] = 0x07; ra[35] = 0x08;
        std::copy(ulaPrefix64.begin(), ulaPrefix64.end(), ra.begin() + 40);

        return BuildIpv6Icmpv6EthernetFrame(
            sourceMac, destMac, sourceLinkLocalAddress, destIp,
            255, ra.data(), ra.size(), output);
    }

    inline std::array<uint8_t, 8> DeriveNcmHostUlaPrefix64(
        const std::array<uint8_t, 16>& localLinkLocalAddress) noexcept
    {
        return {
            0xFD,
            localLinkLocalAddress[11],
            localLinkLocalAddress[12],
            localLinkLocalAddress[13],
            localLinkLocalAddress[14],
            localLinkLocalAddress[15],
            0x00,
            0x01
        };
    }

    // Strict fixed-header parser for the NDP messages used in IPv6 DAD.
    // Extension headers and malformed/zero-length options are rejected.
    inline bool ParseIpv6Icmpv6EthernetFrame(const uint8_t* frame, size_t frameSize,
        Ipv6Icmpv6EthernetPacket& output)
    {
        output = {};
        if (!frame || frameSize < 14 + 40 + 4 || frame[12] != 0x86 || frame[13] != 0xDD ||
            frame[14] >> 4 != 6 || frame[20] != 58 || frame[21] == 0) return false;
        const size_t payloadSize = (static_cast<size_t>(frame[18]) << 8) | frame[19];
        if (payloadSize < 4 || frameSize < 14 + 40 + payloadSize) return false;
        std::copy(frame + 6, frame + 12, output.SourceMac.begin());
        std::copy(frame, frame + 6, output.DestinationMac.begin());
        std::copy(frame + 22, frame + 38, output.SourceAddress.begin());
        std::copy(frame + 38, frame + 54, output.DestinationAddress.begin());
        const uint8_t* icmp = frame + 54;
        const uint8_t type = icmp[0];
        const bool destinationMacValid = output.DestinationAddress[0] == 0xFF
            ? IsIpv6MulticastMacMapping(output.DestinationMac, output.DestinationAddress)
            : IsUnicastEthernetAddress(output.DestinationMac);
        if (!IsUnicastEthernetAddress(output.SourceMac) || !destinationMacValid ||
            !IsNonzeroIpv6Address(output.DestinationAddress) ||
            (!IsUnspecifiedIpv6Address(output.SourceAddress) && output.SourceAddress[0] == 0xFF) ||
            Ipv6Icmpv6Checksum(output.SourceAddress, output.DestinationAddress, icmp, payloadSize) != 0)
        {
            output = {};
            return false;
        }
        if (type >= 133 && type <= 137)
        {
            if (frame[21] != 255 || icmp[1] != 0) { output = {}; return false; }
            const size_t minimum = type == 133 ? 8 : type == 134 ? 16 : 24;
            if (payloadSize < minimum) { output = {}; return false; }
            if (type == 135 || type == 136)
            {
                const uint32_t ndFlags = (static_cast<uint32_t>(icmp[4]) << 24) |
                    (static_cast<uint32_t>(icmp[5]) << 16) |
                    (static_cast<uint32_t>(icmp[6]) << 8) | icmp[7];
                if ((type == 135 && ndFlags != 0) || (type == 136 && (ndFlags & 0x1FFFFFFFu) != 0))
                { output = {}; return false; }
                std::array<uint8_t, 16> target{};
                std::copy(icmp + 8, icmp + 24, target.begin());
                if (!IsNonzeroIpv6Address(target) || target[0] == 0xFF) { output = {}; return false; }
                if (type == 135 && IsUnspecifiedIpv6Address(output.SourceAddress) &&
                    output.DestinationAddress != Ipv6SolicitedNodeAddress(target))
                { output = {}; return false; }
                if (type == 136 && IsUnspecifiedIpv6Address(output.SourceAddress))
                { output = {}; return false; }
                for (size_t offset = minimum; offset < payloadSize;)
                {
                    if (payloadSize - offset < 2 || icmp[offset + 1] == 0) { output = {}; return false; }
                    const size_t optionSize = static_cast<size_t>(icmp[offset + 1]) * 8;
                    if (optionSize > payloadSize - offset) { output = {}; return false; }
                    if (icmp[offset] == 1 || icmp[offset] == 2)
                    {
                        if (optionSize != 8 || (icmp[offset] == 1 &&
                            IsUnspecifiedIpv6Address(output.SourceAddress)))
                        { output = {}; return false; }
                        std::array<uint8_t, 6> optionMac{};
                        std::copy(icmp + offset + 2, icmp + offset + 8, optionMac.begin());
                        if (!IsUnicastEthernetAddress(optionMac) || optionMac != output.SourceMac)
                        { output = {}; return false; }
                    }
                    offset += optionSize;
                }
            }
        }
        output.HopLimit = frame[21];
        try { output.Payload.assign(icmp, icmp + payloadSize); }
        catch (...) { output = {}; return false; }
        return true;
    }
}
