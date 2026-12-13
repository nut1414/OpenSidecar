#pragma once

#include "NcmIpv6UdpRtp.h"
#include "Ipv6UdpEthernet.h"

namespace OpenSidecar
{
    struct NcmIpv6RtpRouteMonitorStats
    {
        uint64_t UsbTransfers = 0;
        uint64_t NcmBlocks = 0;
        uint64_t MatchingUdpDatagrams = 0;
        uint64_t RtpPackets = 0;
        // Bytes after the fixed 12-byte RTP base header. Sidecar encryption
        // may leave CSRC/extension/padding/payload opaque, so do not interpret
        // this count as plaintext media payload.
        uint64_t RtpBytesAfterBaseHeader = 0;
        uint64_t UnrelatedFrames = 0;
        uint64_t InvalidRtpPackets = 0;
        uint8_t PayloadType = 0;
        bool PayloadTypeObserved = false;
        bool PayloadTypeChanged = false;
    };

    // Observe only the reverse UDP/RTP route on an NCM link. Packet payloads
    // are never retained or decrypted; this is useful before the native
    // suite-5 session UUID has been correlated.
    class NcmIpv6RtpRouteMonitor final
    {
    public:
        NcmIpv6RtpRouteMonitor(const NcmIpv6UdpRtpConfig& localSenderRoute,
            const NcmNtb16Limits& inboundLimits)
            : m_Route(localSenderRoute), m_NcmReceiver(inboundLimits),
              m_InboundLimits(inboundLimits) {}

        HRESULT Initialize()
        {
            if (m_Initialized || !RouteIsUsable()) return E_INVALIDARG;
            m_Initialized = true;
            return S_OK;
        }

        HRESULT FeedUsbTransfer(const uint8_t* transfer, size_t transferSize,
            bool usbShortPacket)
        {
            if (!m_Initialized) return E_UNEXPECTED;
            if (!transfer || transferSize == 0) return E_INVALIDARG;

            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!m_NcmReceiver.Feed(transfer, transferSize, usbShortPacket, blocks))
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            ++m_Stats.UsbTransfers;

            const auto& expected = m_Route.Network;
            for (const auto& block : blocks)
            {
                ++m_Stats.NcmBlocks;
                for (const auto& frame : block.Frames)
                {
                    Ipv6UdpEthernetPacket packet{};
                    if (!ParseIpv6UdpEthernetFrame(frame.data(), frame.size(), packet) ||
                        packet.SourceMac != expected.DestinationMac ||
                        packet.DestinationMac != expected.SourceMac ||
                        packet.SourceAddress != expected.DestinationAddress ||
                        packet.DestinationAddress != expected.SourceAddress ||
                        packet.SourcePort != expected.DestinationPort ||
                        packet.DestinationPort != expected.SourcePort)
                    {
                        ++m_Stats.UnrelatedFrames;
                        continue;
                    }

                    ++m_Stats.MatchingUdpDatagrams;
                    const auto& rtp = packet.Payload;
                    // Only the fixed header is necessarily observable here;
                    // Suite-5 can encrypt extension details after its clear
                    // prefix. Count RTP v2 without rejecting opaque flags.
                    if (rtp.size() < 12 || (rtp[0] >> 6) != 2)
                    {
                        ++m_Stats.InvalidRtpPackets;
                        continue;
                    }
                    const uint8_t payloadType = static_cast<uint8_t>(rtp[1] & 0x7f);
                    if (!m_Stats.PayloadTypeObserved)
                    {
                        m_Stats.PayloadType = payloadType;
                        m_Stats.PayloadTypeObserved = true;
                    }
                    else if (m_Stats.PayloadType != payloadType)
                    {
                        m_Stats.PayloadTypeChanged = true;
                    }
                    ++m_Stats.RtpPackets;
                    m_Stats.RtpBytesAfterBaseHeader += rtp.size() - 12;
                }
            }
            return S_OK;
        }

        const NcmIpv6RtpRouteMonitorStats& Stats() const noexcept { return m_Stats; }

    private:
        bool RouteIsUsable() const
        {
            const auto& network = m_Route.Network;
            const auto& limits = m_InboundLimits;
            return network.SourcePort != 0 && network.DestinationPort != 0 &&
                IsUnicastEthernetAddress(network.SourceMac) &&
                IsUnicastEthernetAddress(network.DestinationMac) &&
                IsNonzeroIpv6Address(network.SourceAddress) &&
                IsNonzeroIpv6Address(network.DestinationAddress) &&
                network.SourceAddress[0] != 0xff && network.DestinationAddress[0] != 0xff &&
                limits.MaxSize >= 32 && limits.MaxSize <= 0xffff &&
                limits.Divisor != 0 && limits.Remainder < limits.Divisor &&
                limits.Alignment >= 4 && (limits.Alignment & (limits.Alignment - 1)) == 0 &&
                limits.MaxFrame >= 90;
        }

        NcmIpv6UdpRtpConfig m_Route;
        NcmNtb16Receiver m_NcmReceiver;
        NcmNtb16Limits m_InboundLimits;
        NcmIpv6RtpRouteMonitorStats m_Stats{};
        bool m_Initialized = false;
    };
}
