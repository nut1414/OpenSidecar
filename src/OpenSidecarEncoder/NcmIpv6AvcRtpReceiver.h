#pragma once

#include "NcmIpv6UdpRtp.h"
#include "SidecarAvcRtpReceiver.h"
#include "NcmBulkChannel.h"

namespace OpenSidecar
{
    struct NcmIpv6AvcAccessUnit
    {
        std::vector<uint8_t> AnnexB;
        uint32_t RtpTimestamp = 0;
    };

    struct NcmIpv6AvcRtpReceiverStats
    {
        uint64_t UsbTransfersAccepted = 0;
        uint64_t NcmBlocksAccepted = 0;
        uint64_t EthernetFramesAccepted = 0;
        uint64_t MediaPacketsRejected = 0;
        uint64_t AccessUnitsCompleted = 0;
        uint64_t UsbReadTimeouts = 0;
    };

    struct NcmIpv6AvcRtpReceiverConfig
    {
        NcmIpv6UdpRtpConfig LocalSenderRoute{};
        // The negotiated device-to-host NTB limits from GET_NTB_PARAMETERS
        // and SET_NTB_INPUT_SIZE; these differ from sender (bulk-OUT) limits.
        NcmNtb16Limits InboundNcmLimits{};
        uint8_t PayloadType = 96;
        uint32_t Ssrc = 0;
        uint32_t InitialRolloverCounter = 0;
        size_t MaxAccessUnitSize = 16 * 1024 * 1024;
    };

    // Joins USB bulk-IN NCM16 blocks to one authenticated Sidecar RTP route.
    // Route values describe the local sender direction; inbound frames must
    // exactly match that route in reverse, including Ethernet, IPv6 and UDP.
    class NcmIpv6AvcRtpReceiver
    {
    public:
        explicit NcmIpv6AvcRtpReceiver(const NcmIpv6AvcRtpReceiverConfig& Config);

        HRESULT Initialize(const uint8_t* MediaKeyContext, size_t MediaKeyContextSize);
        HRESULT InitializeForSidecarSession(
            const uint8_t* StreamKey,
            size_t StreamKeySize,
            const SidecarSessionId& SessionId);

        HRESULT FeedUsbTransfer(
            const uint8_t* Transfer,
            size_t TransferSize,
            bool UsbShortPacket,
            std::vector<NcmIpv6AvcAccessUnit>& CompletedAccessUnits);

        // Read one bounded bulk-IN operation from an already-open NCM channel.
        // S_FALSE means the ordinary read timeout elapsed.
        HRESULT ReadAndFeed(
            NcmBulkChannel& Channel,
            DWORD TimeoutMs,
            std::vector<NcmIpv6AvcAccessUnit>& CompletedAccessUnits);

        const NcmIpv6AvcRtpReceiverStats& Stats() const { return m_Stats; }
        void Reset();

    private:
        bool RouteIsUsable() const;

        NcmIpv6AvcRtpReceiverConfig m_Config;
        NcmNtb16Receiver m_NcmReceiver;
        SidecarAvcRtpReceiver m_RtpReceiver;
        NcmIpv6AvcRtpReceiverStats m_Stats;
        bool m_Initialized = false;
    };
}
