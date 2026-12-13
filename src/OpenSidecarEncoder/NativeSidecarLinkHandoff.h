#pragma once

#include "CompanionPairVerify.h"
#include "NativeNcmDiscoveryPump.h"
#include "NativeRdLinkDnsSdBrowser.h"
#include "NativeRapportRequestPump.h"
#include "SidecarMediaTransport.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace OpenSidecar
{
    inline bool IsValidNativeRdLinkAuthTag(std::wstring_view value) noexcept
    {
        return value.size() == 12 && std::all_of(value.begin(), value.end(), [](wchar_t c)
        {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
                (c >= L'A' && c <= L'F');
        });
    }

    template<class CompanionVerifySession, class RdLinkVerifySession>
    inline bool AreSameAuthenticatedCompanionPeerCore(
        const CompanionVerifySession& companion,
        const RdLinkVerifySession& rdLink) noexcept
    {
        const auto* companionId = companion.VerifiedPeerIdentifier();
        const auto* rdLinkId = rdLink.VerifiedPeerIdentifier();
        const auto* companionKey = companion.VerifiedPeerSigningKey();
        const auto* rdLinkKey = rdLink.VerifiedPeerSigningKey();
        return companion.AuthType() == 8 && rdLink.AuthType() == 8 &&
            companionId && rdLinkId && companionKey && rdLinkKey &&
            *companionId == *rdLinkId && *companionKey == *rdLinkKey;
    }

    inline bool AreSameAuthenticatedCompanionPeer(
        const CompanionPairVerifyClient& companion,
        const CompanionPairVerifyClient& rdLink) noexcept
    {
        return AreSameAuthenticatedCompanionPeerCore(companion, rdLink);
    }

    inline bool AreSameAuthenticatedCompanionPeer(
        const CompanionPairVerifyClient& companion,
        const CompanionPairVerifyServer& rdLink) noexcept
    {
        return AreSameAuthenticatedCompanionPeerCore(companion, rdLink);
    }

    inline bool AreSameAuthenticatedCompanionPeer(
        const CompanionPairVerifyServer& companion,
        const CompanionPairVerifyClient& rdLink) noexcept
    {
        return AreSameAuthenticatedCompanionPeerCore(companion, rdLink);
    }

    inline bool AreSameAuthenticatedCompanionPeer(
        const CompanionPairVerifyServer& companion,
        const CompanionPairVerifyServer& rdLink) noexcept
    {
        return AreSameAuthenticatedCompanionPeerCore(companion, rdLink);
    }

    // Correlates an authenticated Companion session with a separately
    // discovered RDLink endpoint. Both flows must complete Pair-Verify as the
    // same auth-type-8 peer; DNS-SD values alone never authenticate the peer.
    struct NativeSidecarLinkHandoff
    {
        uint32_t LocalCompanionSessionId = 0;
        uint32_t PeerCompanionSessionId = 0;
        uint64_t CombinedCompanionSessionId = 0;
        std::wstring RdLinkInstance;
        std::wstring RdLinkHost;
        std::wstring RdLinkAddress;
        uint16_t RdLinkPort = 0;
        ULONG RdLinkInterfaceIndex = 0;
        std::wstring RdLinkVersion;
        std::wstring RdLinkAuthTag;
    };

    // Authenticated RDLink route discovered over a direct NCM function. This
    // carries the USB-side L2/L3 tuple because a Windows network-interface
    // index is not meaningful for the raw NCM link.
    struct NativeNcmSidecarLinkHandoff
    {
        // This is the peer identity authenticated by Companion Pair-Verify.
        // It is not the Sidecar Relay destination UUID or the media UUID.
        std::vector<uint8_t> AuthenticatedPeerIdentifier;
        std::array<uint8_t, 32> AuthenticatedPeerSigningKeySha256{};
        uint32_t LocalCompanionSessionId = 0;
        uint32_t PeerCompanionSessionId = 0;
        uint64_t CombinedCompanionSessionId = 0;
        std::string RdLinkInstance;
        std::string RdLinkHost;
        std::array<uint8_t, 6> LocalMac{};
        std::array<uint8_t, 16> LocalAddress{};
        std::array<uint8_t, 6> PeerMac{};
        std::array<uint8_t, 16> PeerAddress{};
        uint16_t RdLinkPort = 0;
        std::string RdLinkVersion;
        std::string RdLinkAuthTag;
    };

    inline bool HasAuthenticatedPeerProvenance(
        const NativeNcmSidecarLinkHandoff& handoff) noexcept
    {
        return !handoff.AuthenticatedPeerIdentifier.empty() &&
            std::any_of(handoff.AuthenticatedPeerSigningKeySha256.begin(),
                handoff.AuthenticatedPeerSigningKeySha256.end(),
                [](uint8_t value) { return value != 0; });
    }

    // Bind a negotiated media endpoint to the route already established by
    // the same-peer Companion/RDLink handoff. The media UDP port is expected
    // to differ from the RDLink TCP port; its link-local address and optional
    // MAC must still identify the authenticated NCM peer.
    inline HRESULT BuildNativeNcmSidecarMediaConfig(
        const NativeNcmSidecarLinkHandoff& handoff,
        const UdpNwPathStreamStartResponse& stream,
        uint16_t localPort,
        const NcmNtb16Limits& ncm,
        NcmIpv6UdpRtpConfig& output)
    {
        output = {};
        std::array<uint8_t, 16> parsedAddress{};
        if (!HasAuthenticatedPeerProvenance(handoff) ||
            handoff.LocalCompanionSessionId == 0 ||
            handoff.PeerCompanionSessionId == 0 ||
            handoff.CombinedCompanionSessionId !=
                ((static_cast<uint64_t>(handoff.PeerCompanionSessionId) << 32) |
                    handoff.LocalCompanionSessionId) ||
            handoff.RdLinkPort == 0 || handoff.RdLinkInstance.empty() ||
            handoff.RdLinkHost.empty() || handoff.RdLinkVersion.empty() ||
            handoff.RdLinkAuthTag.size() != 12 ||
            !IsIpv6LinkLocalAddress(handoff.LocalAddress) ||
            !IsIpv6LinkLocalAddress(handoff.PeerAddress) ||
            !IsUsableUnicastMac(handoff.LocalMac) ||
            !IsUsableUnicastMac(handoff.PeerMac) ||
            !ParseIpv6UnicastAddressLiteral(stream.Address, parsedAddress) ||
            parsedAddress != stream.AddressBytes ||
            stream.AddressBytes != handoff.PeerAddress ||
            (stream.MacAddress && *stream.MacAddress != handoff.PeerMac))
        {
            return E_ACCESSDENIED;
        }
        return BuildSidecarMediaNcmConfig(stream, localPort,
            handoff.LocalMac, handoff.LocalAddress, handoff.PeerMac, ncm, output);
    }

    template<class CompanionVerifySession, class RdLinkVerifySession>
    inline HRESULT BuildNativeNcmSidecarLinkHandoff(
        const CompanionVerifySession& companionVerify,
        const RdLinkVerifySession& rdLinkVerify,
        uint32_t localCompanionSessionId,
        const NativeRapportRequestReport& sessionStart,
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint& rdLink,
        NativeNcmSidecarLinkHandoff& handoff)
    {
        handoff = {};
        if (!AreSameAuthenticatedCompanionPeerCore(companionVerify, rdLinkVerify) ||
            localCompanionSessionId == 0 ||
            sessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            sessionStart.Xid == 0 || sessionStart.PeerSessionId == 0 ||
            sessionStart.CombinedSessionId !=
                ((static_cast<uint64_t>(sessionStart.PeerSessionId) << 32) |
                    localCompanionSessionId) ||
            !discovery.RdLinkNeighborResolved || !discovery.RdLinkPort ||
            rdLink.Service != "_rdlink._tcp.local." || rdLink.Instance.empty() ||
            rdLink.Target.empty() || rdLink.Port != discovery.RdLinkPort ||
            std::count_if(discovery.Candidates.begin(), discovery.Candidates.end(),
                [&](const DnsSdEndpoint& candidate) {
                    return candidate.Service == "_rdlink._tcp.local.";
                }) != 1 ||
            std::none_of(discovery.Candidates.begin(), discovery.Candidates.end(),
                [&](const DnsSdEndpoint& candidate) { return &candidate == &rdLink; }))
        {
            return E_ACCESSDENIED;
        }
        const auto* verifiedPeerId = companionVerify.VerifiedPeerIdentifier();
        const auto* verifiedPeerKey = companionVerify.VerifiedPeerSigningKey();
        if (!verifiedPeerId || verifiedPeerId->empty() || !verifiedPeerKey)
            return E_ACCESSDENIED;

        const auto versionCount = std::count_if(rdLink.TextProperties.begin(),
            rdLink.TextProperties.end(), [](const auto& item) { return item.first == "rpVr"; });
        const auto authTagCount = std::count_if(rdLink.TextProperties.begin(),
            rdLink.TextProperties.end(), [](const auto& item) { return item.first == "rpAD"; });
        if (versionCount != 1 || authTagCount != 1) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const auto version = std::find_if(rdLink.TextProperties.begin(),
            rdLink.TextProperties.end(), [](const auto& item) { return item.first == "rpVr"; });
        const auto authTag = std::find_if(rdLink.TextProperties.begin(),
            rdLink.TextProperties.end(), [](const auto& item) { return item.first == "rpAD"; });
        if (version->second.empty() || version->second.size() > 64 ||
            !std::all_of(version->second.begin(), version->second.end(), [](unsigned char c) {
                return c >= 0x20 && c <= 0x7e;
            }) || authTag->second.size() != 12 ||
            !std::all_of(authTag->second.begin(), authTag->second.end(), [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                    (c >= 'A' && c <= 'F');
            }))
        {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }

        std::array<uint8_t, 16> routeAddress{};
        bool fromResponseSource = false;
        if (!SelectNcmIpv6LinkLocalTarget(rdLink, routeAddress, fromResponseSource) ||
            routeAddress != discovery.RdLinkPeerAddress ||
            !IsIpv6LinkLocalAddress(discovery.LocalAddress) ||
            !IsIpv6LinkLocalAddress(discovery.RdLinkPeerAddress) ||
            !std::any_of(discovery.LocalMac.begin(), discovery.LocalMac.end(),
                [](uint8_t value) { return value != 0; }) ||
            (discovery.LocalMac[0] & 1) != 0 ||
            !std::any_of(discovery.RdLinkPeerMac.begin(), discovery.RdLinkPeerMac.end(),
                [](uint8_t value) { return value != 0; }) ||
            (discovery.RdLinkPeerMac[0] & 1) != 0)
        {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }

        try
        {
            handoff.AuthenticatedPeerIdentifier = *verifiedPeerId;
            BCRYPT_ALG_HANDLE sha256 = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            DWORD objectSize = 0, resultSize = 0;
            if (BCryptOpenAlgorithmProvider(&sha256, BCRYPT_SHA256_ALGORITHM,
                    nullptr, 0) < 0 ||
                BCryptGetProperty(sha256, BCRYPT_OBJECT_LENGTH,
                    reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize),
                    &resultSize, 0) < 0 || objectSize == 0)
            {
                if (sha256) BCryptCloseAlgorithmProvider(sha256, 0);
                handoff = {};
                return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            }
            std::vector<uint8_t> hashObject(objectSize);
            NTSTATUS hashStatus = BCryptCreateHash(sha256, &hash, hashObject.data(),
                objectSize, nullptr, 0, 0);
            if (hashStatus >= 0)
                hashStatus = BCryptHashData(hash, const_cast<PUCHAR>(
                    reinterpret_cast<const UCHAR*>(verifiedPeerKey->data())),
                    static_cast<ULONG>(sizeof(*verifiedPeerKey)), 0);
            if (hashStatus >= 0)
                hashStatus = BCryptFinishHash(hash,
                    handoff.AuthenticatedPeerSigningKeySha256.data(),
                    static_cast<ULONG>(handoff.AuthenticatedPeerSigningKeySha256.size()), 0);
            if (hash) BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(sha256, 0);
            SecureZeroMemory(hashObject.data(), hashObject.size());
            if (hashStatus < 0)
            {
                handoff = {};
                return HRESULT_FROM_WIN32(ERROR_GEN_FAILURE);
            }
            handoff.LocalCompanionSessionId = localCompanionSessionId;
            handoff.PeerCompanionSessionId = sessionStart.PeerSessionId;
            handoff.CombinedCompanionSessionId = sessionStart.CombinedSessionId;
            handoff.RdLinkInstance = rdLink.Instance;
            handoff.RdLinkHost = rdLink.Target;
            handoff.LocalMac = discovery.LocalMac;
            handoff.LocalAddress = discovery.LocalAddress;
            handoff.PeerMac = discovery.RdLinkPeerMac;
            handoff.PeerAddress = routeAddress;
            handoff.RdLinkPort = rdLink.Port;
            handoff.RdLinkVersion = version->second;
            handoff.RdLinkAuthTag = authTag->second;
        }
        catch (...)
        {
            handoff = {};
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    template<class CompanionVerifySession, class RdLinkVerifySession>
    inline HRESULT BuildNativeSidecarLinkHandoff(
        const CompanionVerifySession& companionVerify,
        const RdLinkVerifySession& rdLinkVerify,
        uint32_t localCompanionSessionId,
        const NativeRapportRequestReport& sessionStart,
        const NativeRdLinkDnsSdEndpoint& rdLink,
        NativeSidecarLinkHandoff& handoff)
    {
        handoff = {};
        if (!AreSameAuthenticatedCompanionPeer(companionVerify, rdLinkVerify) ||
            localCompanionSessionId == 0 ||
            sessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            sessionStart.Xid == 0 || sessionStart.PeerSessionId == 0 ||
            sessionStart.CombinedSessionId !=
                ((static_cast<uint64_t>(sessionStart.PeerSessionId) << 32) | localCompanionSessionId) ||
            rdLink.instanceName.empty() ||
            rdLink.hostName.empty() || rdLink.port == 0 || !rdLink.interfaceIndex)
            return E_ACCESSDENIED;

        constexpr std::wstring_view rdLinkSuffix = L"._rdlink._tcp.local";
        if (rdLink.instanceName.size() <= rdLinkSuffix.size() ||
            rdLink.instanceName.compare(rdLink.instanceName.size() - rdLinkSuffix.size(),
                rdLinkSuffix.size(), rdLinkSuffix) != 0)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const auto versionCount = std::count_if(rdLink.properties.begin(), rdLink.properties.end(),
            [](const auto& item) { return item.first == L"rpVr"; });
        const auto authTagCount = std::count_if(rdLink.properties.begin(), rdLink.properties.end(),
            [](const auto& item) { return item.first == L"rpAD"; });
        if (versionCount != 1 || authTagCount != 1)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const auto version = std::find_if(rdLink.properties.begin(), rdLink.properties.end(),
            [](const auto& item) { return item.first == L"rpVr"; });
        const auto authTag = std::find_if(rdLink.properties.begin(), rdLink.properties.end(),
            [](const auto& item) { return item.first == L"rpAD"; });
        const auto address = std::find_if(rdLink.addresses.begin(), rdLink.addresses.end(),
            [](const std::wstring& value) { return IsNativeIpv6LinkLocalText(value); });
        if (version == rdLink.properties.end() || version->second.empty() ||
            authTag == rdLink.properties.end() || !IsValidNativeRdLinkAuthTag(authTag->second) ||
            address == rdLink.addresses.end()) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        try
        {
            handoff.LocalCompanionSessionId = localCompanionSessionId;
            handoff.PeerCompanionSessionId = sessionStart.PeerSessionId;
            handoff.CombinedCompanionSessionId = sessionStart.CombinedSessionId;
            handoff.RdLinkInstance = rdLink.instanceName;
            handoff.RdLinkHost = rdLink.hostName;
            handoff.RdLinkAddress = *address;
            handoff.RdLinkPort = rdLink.port;
            handoff.RdLinkInterfaceIndex = rdLink.interfaceIndex;
            handoff.RdLinkVersion = version->second;
            handoff.RdLinkAuthTag = authTag->second;
        }
        catch (...)
        {
            handoff = {};
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
}
