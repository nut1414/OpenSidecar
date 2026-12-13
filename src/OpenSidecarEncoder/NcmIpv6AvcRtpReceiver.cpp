#include "NcmIpv6AvcRtpReceiver.h"

namespace OpenSidecar
{
    NcmIpv6AvcRtpReceiver::NcmIpv6AvcRtpReceiver(
        const NcmIpv6AvcRtpReceiverConfig& config)
        : m_Config(config),
          m_NcmReceiver(config.InboundNcmLimits),
          m_RtpReceiver({
              config.PayloadType,
              config.Ssrc,
              config.InitialRolloverCounter,
              config.MaxAccessUnitSize })
    {
    }

    bool NcmIpv6AvcRtpReceiver::RouteIsUsable() const
    {
        const auto& network = m_Config.LocalSenderRoute.Network;
        return network.SourcePort != 0 && network.DestinationPort != 0 &&
            IsUnicastEthernetAddress(network.SourceMac) &&
            IsUnicastEthernetAddress(network.DestinationMac) &&
            IsNonzeroIpv6Address(network.SourceAddress) &&
            IsNonzeroIpv6Address(network.DestinationAddress) &&
            network.SourceAddress[0] != 0xFF && network.DestinationAddress[0] != 0xFF &&
            m_Config.PayloadType <= 0x7F &&
            m_Config.InboundNcmLimits.MaxSize >= 32 &&
            m_Config.InboundNcmLimits.MaxSize <= 0xFFFF &&
            m_Config.InboundNcmLimits.Divisor != 0 &&
            m_Config.InboundNcmLimits.Remainder < m_Config.InboundNcmLimits.Divisor &&
            m_Config.InboundNcmLimits.Alignment >= 4 &&
            (m_Config.InboundNcmLimits.Alignment &
                (m_Config.InboundNcmLimits.Alignment - 1)) == 0 &&
            m_Config.InboundNcmLimits.MaxFrame >= 90;
    }

    HRESULT NcmIpv6AvcRtpReceiver::Initialize(
        const uint8_t* mediaKeyContext,
        size_t mediaKeyContextSize)
    {
        if (m_Initialized || !RouteIsUsable()) return E_INVALIDARG;
        const HRESULT hr = m_RtpReceiver.Initialize(mediaKeyContext, mediaKeyContextSize);
        if (FAILED(hr)) return hr;
        m_Initialized = true;
        return S_OK;
    }

    HRESULT NcmIpv6AvcRtpReceiver::InitializeForSidecarSession(
        const uint8_t* streamKey,
        size_t streamKeySize,
        const SidecarSessionId& sessionId)
    {
        if (m_Initialized || !RouteIsUsable()) return E_INVALIDARG;
        const HRESULT hr = m_RtpReceiver.InitializeForSidecarSession(
            streamKey, streamKeySize, sessionId);
        if (FAILED(hr)) return hr;
        m_Initialized = true;
        return S_OK;
    }

    HRESULT NcmIpv6AvcRtpReceiver::FeedUsbTransfer(
        const uint8_t* transfer,
        size_t transferSize,
        bool usbShortPacket,
        std::vector<NcmIpv6AvcAccessUnit>& completedAccessUnits)
    {
        completedAccessUnits.clear();
        if (!m_Initialized) return E_UNEXPECTED;
        if (!transfer || transferSize == 0) return E_INVALIDARG;

        std::vector<NcmNtb16DecodedBlock> blocks;
        if (!m_NcmReceiver.Feed(transfer, transferSize, usbShortPacket, blocks))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const auto& expected = m_Config.LocalSenderRoute.Network;
        std::vector<NcmIpv6AvcAccessUnit> accessUnits;
        for (const auto& block : blocks)
        {
            ++m_Stats.NcmBlocksAccepted;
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
                    ++m_Stats.MediaPacketsRejected;
                    continue;
                }

                bool complete = false;
                std::vector<uint8_t> annexB;
                uint32_t rtpTimestamp = 0;
                const HRESULT hr = m_RtpReceiver.ProcessEncryptedRtpPacket(
                    packet.Payload.data(), packet.Payload.size(), complete, annexB,
                    &rtpTimestamp);
                if (FAILED(hr))
                {
                    ++m_Stats.MediaPacketsRejected;
                    continue;
                }
                ++m_Stats.EthernetFramesAccepted;
                if (complete)
                {
                    accessUnits.push_back({ std::move(annexB), rtpTimestamp });
                    ++m_Stats.AccessUnitsCompleted;
                }
            }
        }

        ++m_Stats.UsbTransfersAccepted;
        completedAccessUnits = std::move(accessUnits);
        return S_OK;
    }

    HRESULT NcmIpv6AvcRtpReceiver::ReadAndFeed(
        NcmBulkChannel& channel,
        DWORD timeoutMs,
        std::vector<NcmIpv6AvcAccessUnit>& completedAccessUnits)
    {
        completedAccessUnits.clear();
        if (!m_Initialized) return E_UNEXPECTED;
        if (!channel.IsOpen()) return HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE);

        const auto& actualLimits = channel.InputLimits();
        const auto& expectedLimits = m_Config.InboundNcmLimits;
        if (actualLimits.MaxSize != expectedLimits.MaxSize ||
            actualLimits.Divisor != expectedLimits.Divisor ||
            actualLimits.Remainder != expectedLimits.Remainder ||
            actualLimits.Alignment != expectedLimits.Alignment ||
            actualLimits.MaxDatagrams != expectedLimits.MaxDatagrams ||
            actualLimits.MaxFrame != expectedLimits.MaxFrame)
        {
            return E_INVALIDARG;
        }

        NcmBulkReadResult transfer{};
        DWORD error = ERROR_SUCCESS;
        if (!channel.ReadTransfer(timeoutMs, transfer, error))
            return HRESULT_FROM_WIN32(error ? error : ERROR_READ_FAULT);
        if (transfer.Status == NcmBulkReadResult::Outcome::TimedOut)
        {
            ++m_Stats.UsbReadTimeouts;
            return S_FALSE;
        }
        return FeedUsbTransfer(
            transfer.Bytes.data(), transfer.Bytes.size(),
            transfer.ShortPacket, completedAccessUnits);
    }

    void NcmIpv6AvcRtpReceiver::Reset()
    {
        m_NcmReceiver.Reset();
        m_RtpReceiver.Reset();
        m_Stats = {};
    }
}
