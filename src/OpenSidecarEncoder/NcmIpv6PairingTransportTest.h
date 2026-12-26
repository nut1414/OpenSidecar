#pragma once

#include "NcmIpv6TcpRequestStream.h"

namespace OpenSidecar
{
    inline bool TestNcmIpv6PairingTransport()
    {
        // Independent, checksummed neighbor solicitations from fe80::2.
        const std::vector<uint8_t> unicast{
            2,0,0,0,0,1, 2,0,0,0,0,2, 0x86,0xdd, 0x60,0,0,0, 0,24,58,255,
            0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,2,
            0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
            135,0,0x7d,0x26,0,0,0,0, 0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
        const std::vector<uint8_t> multicast{
            0x33,0x33,0xff,0,0,1, 2,0,0,0,0,2, 0x86,0xdd, 0x60,0,0,0, 0,32,58,255,
            0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,2,
            0xff,2,0,0,0,0,0,0,0,0,0,1,0xff,0,0,1,
            135,0,0x7a,0x97,0,0,0,0, 0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
            1,1,2,0,0,0,0,2 };
        Ipv6TcpEthernetConfig host{};
        host.SourceMac = {2,0,0,0,0,1};
        host.DestinationMac = {2,0,0,0,0,2};
        host.SourceAddress = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        host.DestinationAddress = host.SourceAddress;
        host.DestinationAddress.back() = 2;
        host.SourcePort = 52000;
        host.DestinationPort = 50438;
        auto peer = host;
        std::swap(peer.SourceAddress, peer.DestinationAddress);
        std::swap(peer.SourceMac, peer.DestinationMac);
        std::swap(peer.SourcePort, peer.DestinationPort);
        std::vector<uint8_t> reply;
        for (const auto* frame : {&unicast, &multicast})
        {
            Ipv6Icmpv6EthernetPacket answer{};
            if (!BuildNcmIpv6NeighborReply(host, frame->data(), frame->size(), reply) ||
                !ParseIpv6Icmpv6EthernetFrame(reply.data(), reply.size(), answer) ||
                answer.SourceAddress != host.SourceAddress || answer.DestinationAddress != host.DestinationAddress ||
                answer.SourceMac != host.SourceMac || answer.DestinationMac != host.DestinationMac ||
                answer.Payload.size() != 32 || answer.Payload[0] != 136 || answer.Payload[4] != 0x60 ||
                !std::equal(host.SourceAddress.begin(), host.SourceAddress.end(), answer.Payload.begin() + 8) ||
                answer.Payload[24] != 2 || answer.Payload[25] != 1 ||
                !std::equal(host.SourceMac.begin(), host.SourceMac.end(), answer.Payload.begin() + 26)) return false;
            auto corrupt = *frame;
            corrupt[56] ^= 1;
            if (BuildNcmIpv6NeighborReply(host, corrupt.data(), corrupt.size(), reply) ||
                BuildNcmIpv6NeighborReply(peer, frame->data(), frame->size(), reply)) return false;
        }

        const NcmNtb16Limits limits{4096, 4, 0, 4, 8, 1514};
        // Establish a transport without credentials or pairing data. Cover
        // a coalesced solicitation and data under two OUT datagram limits.
        for (const bool oneDatagram : {false, true})
        {
            auto outLimits = limits;
            if (oneDatagram) outLimits.MaxDatagrams = 1;
            NcmIpv6TcpRequestStream stream(host, 100, {}, limits, outLimits);
            std::vector<uint8_t> in, out, tcp;
            auto receive = [&](const std::vector<std::vector<uint8_t>>& frames) {
                return EncodeNcmNtb16(frames, limits, 0, in) &&
                    stream.ReadCompleted(in.data(), in.size(), true, out);
            };
            auto segment = [&](uint32_t sequence, uint32_t ack, uint8_t flags,
                const uint8_t* data = nullptr, size_t length = 0) {
                return BuildIpv6TcpEthernetFrame(peer, sequence, ack, flags, 4096, nullptr, 0, data, length, tcp);
            };
            if (!stream.Start(out)) return false;
            stream.OutputWriteCompleted();
            if (!segment(200, 101, Ipv6TcpSyn | Ipv6TcpAck) || !receive({tcp}) || out.empty()) return false;
            stream.OutputWriteCompleted();
            if (!stream.IsConnected() || !receive({unicast}) || !out.empty()) return false;
            stream.EnableNeighborReplies();
            const uint8_t data[] = {1, 2};
            if (!stream.AppendRequest(data, sizeof(data), out) || out.empty()) return false;
            stream.OutputWriteCompleted();
            if (stream.RequestAcknowledged() || !receive({unicast, multicast}) || out.empty()) return false;
            NcmNtb16DecodedBlock block{};
            if (!DecodeNcmNtb16(out.data(), out.size(), outLimits, true, block) ||
                block.Frames.size() != 1 || block.Frames.front()[20] != 58) return false;
            stream.OutputWriteCompleted();
            if (!segment(201, 103, Ipv6TcpAck, data, sizeof(data)) || !receive({multicast, tcp}) ||
                !stream.RequestAcknowledged() || !DecodeNcmNtb16(out.data(), out.size(), outLimits, true, block) ||
                block.Frames.size() != (oneDatagram ? 1u : 2u) || block.Frames.front()[20] != 6) return false;
            stream.OutputWriteCompleted();
            if (!segment(202, 103, Ipv6TcpRst) || !receive({tcp}) || !stream.IsConnected()) return false;
            if (oneDatagram)
            {
                if (!segment(203, 103, Ipv6TcpRst) || !receive({tcp}) || !stream.ResetReceived() ||
                    stream.CurrentState() != Ipv6TcpRequestStream::State::Failed) return false;
            }
            else if (!segment(203, 103, Ipv6TcpFin | Ipv6TcpAck) || !receive({tcp}) ||
                !stream.IsPeerClosed() || stream.ResetReceived() || out.empty()) return false;
        }
        return true;
    }
}
