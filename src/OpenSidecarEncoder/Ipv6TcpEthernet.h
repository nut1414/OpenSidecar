#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <vector>

namespace OpenSidecar
{
    constexpr size_t Ipv6TcpMaximumSegment = 1240;
    constexpr size_t Ipv6TcpMinimumHeader = 20;
    constexpr uint8_t Ipv6TcpSyn = 0x02;
    constexpr uint8_t Ipv6TcpRst = 0x04;
    constexpr uint8_t Ipv6TcpPsh = 0x08;
    constexpr uint8_t Ipv6TcpAck = 0x10;
    constexpr uint8_t Ipv6TcpFin = 0x01;

    struct Ipv6TcpEthernetConfig
    {
        std::array<uint8_t, 6> SourceMac{};
        std::array<uint8_t, 6> DestinationMac{};
        std::array<uint8_t, 16> SourceAddress{};
        std::array<uint8_t, 16> DestinationAddress{};
        uint16_t SourcePort = 0;
        uint16_t DestinationPort = 0;
        uint8_t HopLimit = 64;
    };

    struct Ipv6TcpSegment
    {
        uint16_t SourcePort = 0;
        uint16_t DestinationPort = 0;
        uint32_t Sequence = 0;
        uint32_t Acknowledgment = 0;
        uint8_t Flags = 0;
        uint16_t Window = 0;
        std::vector<uint8_t> Options;
        std::vector<uint8_t> Payload;
    };

    inline uint16_t Ipv6TcpChecksum(
        const std::array<uint8_t, 16>& source,
        const std::array<uint8_t, 16>& destination,
        const uint8_t* tcp,
        size_t tcpLength)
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
        const uint32_t length = static_cast<uint32_t>(tcpLength);
        const uint8_t tail[8] = { static_cast<uint8_t>(length >> 24),
            static_cast<uint8_t>(length >> 16), static_cast<uint8_t>(length >> 8),
            static_cast<uint8_t>(length), 0, 0, 0, 6 };
        add(tail, sizeof(tail));
        add(tcp, tcpLength);
        while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
        return static_cast<uint16_t>(~sum);
    }

    inline bool BuildIpv6TcpEthernetFrame(
        const Ipv6TcpEthernetConfig& config,
        uint32_t sequence,
        uint32_t acknowledgment,
        uint8_t flags,
        uint16_t window,
        const uint8_t* options,
        size_t optionsSize,
        const uint8_t* payload,
        size_t payloadSize,
        std::vector<uint8_t>& output)
    {
        output.clear();
        auto nonzero = [](const uint8_t* p, size_t n) {
            return std::any_of(p, p + n, [](uint8_t b) { return b != 0; });
        };
        if ((config.SourceMac[0] & 1) != 0 || (config.DestinationMac[0] & 1) != 0 ||
            !nonzero(config.SourceMac.data(), 6) || !nonzero(config.DestinationMac.data(), 6) ||
            !nonzero(config.SourceAddress.data(), 16) || !nonzero(config.DestinationAddress.data(), 16) ||
            !config.SourcePort || !config.DestinationPort || optionsSize > 40 || optionsSize % 4 ||
            (optionsSize && !options) || (payloadSize && !payload) ||
            Ipv6TcpMinimumHeader + optionsSize + payloadSize > Ipv6TcpMaximumSegment)
            return false;
        const size_t tcpSize = Ipv6TcpMinimumHeader + optionsSize + payloadSize;
        try { output.assign(14 + 40 + tcpSize, 0); }
        catch (const std::bad_alloc&) { return false; }
        std::copy(config.DestinationMac.begin(), config.DestinationMac.end(), output.begin());
        std::copy(config.SourceMac.begin(), config.SourceMac.end(), output.begin() + 6);
        output[12] = 0x86; output[13] = 0xDD;
        const size_t ip = 14, tcp = 54;
        output[ip] = 0x60;
        output[ip + 4] = static_cast<uint8_t>(tcpSize >> 8);
        output[ip + 5] = static_cast<uint8_t>(tcpSize);
        output[ip + 6] = 6; output[ip + 7] = config.HopLimit;
        std::copy(config.SourceAddress.begin(), config.SourceAddress.end(), output.begin() + ip + 8);
        std::copy(config.DestinationAddress.begin(), config.DestinationAddress.end(), output.begin() + ip + 24);
        auto put16 = [&output, tcp](size_t at, uint16_t v) { output[tcp + at] = static_cast<uint8_t>(v >> 8); output[tcp + at + 1] = static_cast<uint8_t>(v); };
        put16(0, config.SourcePort); put16(2, config.DestinationPort);
        output[tcp + 4] = static_cast<uint8_t>(sequence >> 24); output[tcp + 5] = static_cast<uint8_t>(sequence >> 16);
        output[tcp + 6] = static_cast<uint8_t>(sequence >> 8); output[tcp + 7] = static_cast<uint8_t>(sequence);
        output[tcp + 8] = static_cast<uint8_t>(acknowledgment >> 24); output[tcp + 9] = static_cast<uint8_t>(acknowledgment >> 16);
        output[tcp + 10] = static_cast<uint8_t>(acknowledgment >> 8); output[tcp + 11] = static_cast<uint8_t>(acknowledgment);
        output[tcp + 12] = static_cast<uint8_t>(((Ipv6TcpMinimumHeader + optionsSize) / 4) << 4);
        output[tcp + 13] = flags; put16(14, window);
        if (optionsSize) std::copy(options, options + optionsSize, output.begin() + tcp + 20);
        if (payloadSize) std::copy(payload, payload + payloadSize, output.begin() + tcp + 20 + optionsSize);
        const uint16_t checksum = Ipv6TcpChecksum(config.SourceAddress, config.DestinationAddress,
            output.data() + tcp, tcpSize);
        put16(16, checksum);
        return true;
    }

    // Validate a received unfragmented Ethernet/IPv6/TCP frame against the
    // pinned peer tuple. Extension headers and fragments are rejected.
    inline bool ParseIpv6TcpEthernetFrame(
        const Ipv6TcpEthernetConfig& expected,
        const uint8_t* frame,
        size_t frameSize,
        Ipv6TcpSegment& output)
    {
        output = {};
        if (!frame || frameSize < 14 + 40 + Ipv6TcpMinimumHeader ||
            frame[12] != 0x86 || frame[13] != 0xDD || frame[14] >> 4 != 6 ||
            frame[20] != 6 ||
            !std::equal(expected.DestinationMac.begin(), expected.DestinationMac.end(), frame + 6) ||
            !std::equal(expected.SourceMac.begin(), expected.SourceMac.end(), frame) ||
            !std::equal(expected.DestinationAddress.begin(), expected.DestinationAddress.end(), frame + 22) ||
            !std::equal(expected.SourceAddress.begin(), expected.SourceAddress.end(), frame + 38)) return false;
        const size_t length = (static_cast<size_t>(frame[18]) << 8) | frame[19];
        if (length < Ipv6TcpMinimumHeader || length > Ipv6TcpMaximumSegment || frameSize < 54 + length) return false;
        const uint8_t* tcp = frame + 54;
        const size_t header = static_cast<size_t>(tcp[12] >> 4) * 4;
        if ((tcp[12] & 0x0F) || header < Ipv6TcpMinimumHeader || header > length ||
            (static_cast<uint16_t>((tcp[0] << 8) | tcp[1]) != expected.DestinationPort) ||
            (static_cast<uint16_t>((tcp[2] << 8) | tcp[3]) != expected.SourcePort) ||
            Ipv6TcpChecksum(expected.DestinationAddress, expected.SourceAddress, tcp, length) != 0) return false;
        output.SourcePort = static_cast<uint16_t>((tcp[0] << 8) | tcp[1]);
        output.DestinationPort = static_cast<uint16_t>((tcp[2] << 8) | tcp[3]);
        output.Sequence = (static_cast<uint32_t>(tcp[4]) << 24) | (static_cast<uint32_t>(tcp[5]) << 16) | (static_cast<uint32_t>(tcp[6]) << 8) | tcp[7];
        output.Acknowledgment = (static_cast<uint32_t>(tcp[8]) << 24) | (static_cast<uint32_t>(tcp[9]) << 16) | (static_cast<uint32_t>(tcp[10]) << 8) | tcp[11];
        output.Flags = tcp[13]; output.Window = static_cast<uint16_t>((tcp[14] << 8) | tcp[15]);
        try { output.Options.assign(tcp + 20, tcp + header); output.Payload.assign(tcp + header, tcp + length); }
        catch (const std::bad_alloc&) { output = {}; return false; }
        return true;
    }
}
