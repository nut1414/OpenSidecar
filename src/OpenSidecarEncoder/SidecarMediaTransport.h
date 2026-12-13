#pragma once

#include "Ipv6Icmpv6Ethernet.h"
#include "NcmIpv6UdpRtp.h"
#include "RapportOpackStreamStart.h"

#include <algorithm>
#include <array>

namespace OpenSidecar
{
    inline bool IsUsableUnicastMac(const std::array<uint8_t, 6>& address)
    {
        return (address[0] & 1) == 0 &&
            std::any_of(address.begin(), address.end(),
                [](uint8_t value) { return value != 0; });
    }

    // Join the peer endpoint returned by authenticated type-3 `_streamStart`
    // with addresses and NCM limits measured on the selected USB interface.
    // The response MAC is preferred; when absent, the caller must provide the
    // peer MAC observed on that same NCM link.
    inline HRESULT BuildSidecarMediaNcmConfig(
        const UdpNwPathStreamStartResponse& stream,
        uint16_t localPort,
        const std::array<uint8_t, 6>& localMac,
        const std::array<uint8_t, 16>& localAddress,
        const std::array<uint8_t, 6>& observedPeerMac,
        const NcmNtb16Limits& ncm,
        NcmIpv6UdpRtpConfig& output)
    {
        output = {};
        std::array<uint8_t, 16> parsedAddress{};
        if (localPort == 0 || stream.Port == 0 ||
            !ParseIpv6UnicastAddressLiteral(stream.Address, parsedAddress) ||
            parsedAddress != stream.AddressBytes ||
            !std::any_of(localAddress.begin(), localAddress.end(),
                [](uint8_t value) { return value != 0; }) ||
            localAddress[0] == 0xFF ||
            !IsUsableUnicastMac(localMac) ||
            ncm.MaxSize < 32 || ncm.MaxSize > 0xFFFF || ncm.Divisor == 0 ||
            ncm.Remainder >= ncm.Divisor || ncm.Alignment < 4 ||
            (ncm.Alignment & (ncm.Alignment - 1)) != 0 || ncm.MaxFrame < 90 ||
            (ncm.MaxDatagrams != 0 && ncm.MaxDatagrams > 256))
        {
            return E_INVALIDARG;
        }

        const auto& peerMac = stream.MacAddress ? *stream.MacAddress : observedPeerMac;
        if (!IsUsableUnicastMac(peerMac)) return E_INVALIDARG;

        output.Network.SourceMac = localMac;
        output.Network.DestinationMac = peerMac;
        output.Network.SourceAddress = localAddress;
        output.Network.DestinationAddress = stream.AddressBytes;
        output.Network.SourcePort = localPort;
        output.Network.DestinationPort = stream.Port;
        output.Ncm = ncm;
        return S_OK;
    }

    // Build the sender route when Windows is answering the iPad's type-3
    // `_streamStart`. In that direction the request's endpoint is the iPad's
    // local media endpoint, while the response's endpoint/key are Windows'
    // local values. If the request includes its address or MAC, require them
    // to match the authenticated TCP peer observed on this same NCM link; if
    // omitted, use only those measured peer values.
    inline HRESULT BuildSidecarMediaNcmConfigForRequest(
        const UdpNwPathStreamStartRequest& request,
        const std::array<uint8_t, 16>& observedPeerAddress,
        uint16_t localPort,
        const std::array<uint8_t, 6>& localMac,
        const std::array<uint8_t, 16>& localAddress,
        const std::array<uint8_t, 6>& observedPeerMac,
        const NcmNtb16Limits& ncm,
        NcmIpv6UdpRtpConfig& output)
    {
        output = {};
        if (localPort == 0 || request.PeerPort == 0 || request.StreamId.empty() ||
            !IsIpv6LinkLocalAddress(localAddress) || !IsUsableUnicastMac(localMac) ||
            ncm.MaxSize < 32 || ncm.MaxSize > 0xFFFF || ncm.Divisor == 0 ||
            ncm.Remainder >= ncm.Divisor || ncm.Alignment < 4 ||
            (ncm.Alignment & (ncm.Alignment - 1)) != 0 || ncm.MaxFrame < 90 ||
            (ncm.MaxDatagrams != 0 && ncm.MaxDatagrams > 256))
            return E_INVALIDARG;

        std::array<uint8_t, 16> peerAddress = observedPeerAddress;
        if (request.PeerAddress &&
            (!ParseIpv6UnicastAddressLiteral(*request.PeerAddress, peerAddress) ||
                peerAddress != observedPeerAddress))
            return E_INVALIDARG;
        if (!IsIpv6LinkLocalAddress(peerAddress)) return E_INVALIDARG;

        if (request.PeerMacAddress && *request.PeerMacAddress != observedPeerMac)
            return E_INVALIDARG;
        const auto& peerMac = request.PeerMacAddress ? *request.PeerMacAddress : observedPeerMac;
        if (!IsUsableUnicastMac(peerMac)) return E_INVALIDARG;

        output.Network.SourceMac = localMac;
        output.Network.DestinationMac = peerMac;
        output.Network.SourceAddress = localAddress;
        output.Network.DestinationAddress = peerAddress;
        output.Network.SourcePort = localPort;
        output.Network.DestinationPort = request.PeerPort;
        output.Ncm = ncm;
        return S_OK;
    }
}
