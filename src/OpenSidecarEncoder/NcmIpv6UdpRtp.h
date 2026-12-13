#pragma once

#include "Ipv6UdpEthernet.h"
#include "NcmNtb16.h"
#include <utility>

namespace OpenSidecar
{
    struct NcmIpv6UdpRtpConfig
    {
        Ipv6UdpEthernetConfig Network{};
        NcmNtb16Limits Ncm{};
    };

    // Compose one already-encrypted RTP datagram as one IPv6/UDP Ethernet
    // frame and one NCM16 NTB. All network/session parameters are explicit.
    // This helper does not touch an NCM bulk pipe or prove Apple accepted it.
    inline bool EncodeRtpDatagramAsNcmNtb16(
        const uint8_t* encryptedRtp,
        size_t encryptedRtpSize,
        uint16_t ntbSequence,
        const NcmIpv6UdpRtpConfig& config,
        std::vector<uint8_t>& ntb)
    {
        ntb.clear();
        std::vector<uint8_t> ethernetFrame;
        if (!BuildIpv6UdpEthernetFrame(
                config.Network, encryptedRtp, encryptedRtpSize, ethernetFrame))
        {
            return false;
        }
        const std::vector<std::vector<uint8_t>> frames{ std::move(ethernetFrame) };
        return EncodeNcmNtb16(frames, config.Ncm, ntbSequence, ntb);
    }
}
