#pragma once

#include "NativeNcmTcpActiveOpen.h"
#include "NativeSidecarAdmissionBootstrap.h"
#include "NativeSidecarPersistentRoute.h"

#include <algorithm>
#include <array>
#include <bcrypt.h>
#include <cstdint>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    // Reuse a completed discovery/DAD identity for Companion admission instead
    // of calling RunAutomaticCompanionAdmission, which performs a second DAD
    // and creates a different local MAC/IPv6 tuple. Caller supplies six bytes
    // from BCryptGenRandom and may securely clear its own source buffer after.
    inline bool BuildNativeSidecarAdmissionBootstrapFromDiscovery(
        std::string_view computerName,
        const NativeNcmDiscoveryReport& discovery,
        const std::array<uint8_t, 6>& secureRandom,
        NativeSidecarAdmissionBootstrap& output) noexcept
    {
        if (discovery.Status != NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved ||
            !discovery.RdLinkNeighborResolved || discovery.RdLinkPort == 0 ||
            !IsIpv6LinkLocalAddress(discovery.LocalAddress) ||
            !IsUnicastEthernetAddress(discovery.LocalMac))
            return false;
        NativeSidecarAdmissionBootstrapInput input{};
        input.ComputerName = computerName;
        input.LocalMac = discovery.LocalMac;
        input.LocalAddress = discovery.LocalAddress;
        input.CurrentOutputNtbCount = discovery.OutputNtbCount;
        input.SecureRandom = secureRandom;
        return BuildNativeSidecarAdmissionBootstrap(input, output);
    }

    struct NativeSidecarDeviceRouteContinuationReport final
    {
        NativeSidecarDeviceRouteContinuationReport() = default;
        ~NativeSidecarDeviceRouteContinuationReport()
        {
            CloseRdLinkSession();
            SecureZeroMemory(PersistentRoute.Route.StreamStart.Response.StreamKey.data(),
                PersistentRoute.Route.StreamStart.Response.StreamKey.size());
        }
        NativeSidecarDeviceRouteContinuationReport(
            const NativeSidecarDeviceRouteContinuationReport&) = delete;
        NativeSidecarDeviceRouteContinuationReport& operator=(
            const NativeSidecarDeviceRouteContinuationReport&) = delete;
        NativeSidecarDeviceRouteContinuationReport(
            NativeSidecarDeviceRouteContinuationReport&& other) noexcept
            : RdLinkTcp(std::move(other.RdLinkTcp)),
              RdLinkSession(std::move(other.RdLinkSession)),
              PersistentRoute(std::move(other.PersistentRoute))
        {
            SecureZeroMemory(other.PersistentRoute.Route.StreamStart.Response.StreamKey.data(),
                other.PersistentRoute.Route.StreamStart.Response.StreamKey.size());
        }
        NativeSidecarDeviceRouteContinuationReport& operator=(
            NativeSidecarDeviceRouteContinuationReport&& other) noexcept
        {
            if (this != &other)
            {
                CloseRdLinkSession();
                SecureZeroMemory(PersistentRoute.Route.StreamStart.Response.StreamKey.data(),
                    PersistentRoute.Route.StreamStart.Response.StreamKey.size());
                RdLinkTcp = std::move(other.RdLinkTcp);
                RdLinkSession = std::move(other.RdLinkSession);
                PersistentRoute = std::move(other.PersistentRoute);
                SecureZeroMemory(other.PersistentRoute.Route.StreamStart.Response.StreamKey.data(),
                    other.PersistentRoute.Route.StreamStart.Response.StreamKey.size());
            }
            return *this;
        }

        NativeNcmTcpActiveOpenReport RdLinkTcp{};
        // The session stores a reference to RdLinkTcp.Stream and to the
        // caller-owned Pair-Verify client. The heap stream address remains
        // stable when this move-only report moves. Callers must keep that
        // client alive until this report is destroyed or the session is reset.
        std::unique_ptr<CompanionNcmDuplexPairVerify> RdLinkSession;
        NativeSidecarPersistentRouteReport PersistentRoute{};

        HRESULT CreateRdLinkPairVerifySession(CompanionPairVerifyClient& client) noexcept
        {
            if (!RdLinkTcp.Stream || RdLinkSession) return E_UNEXPECTED;
            try
            {
                RdLinkSession = std::make_unique<CompanionNcmDuplexPairVerify>(
                    client, *RdLinkTcp.Stream, true);
            }
            catch (...) { return E_OUTOFMEMORY; }
            return S_OK;
        }

        void CloseRdLinkSession() noexcept
        {
            if (RdLinkSession)
            {
                RdLinkSession->Cancel();
                RdLinkSession.reset();
            }
            RdLinkTcp.Stream.reset();
        }

        bool IsRouteReady() const noexcept
        {
            return RdLinkTcp.Status == NativeNcmTcpActiveOpenReport::Result::Connected &&
                PersistentRoute.IsRouteReady();
        }

        constexpr bool IsMediaReady() const noexcept { return false; }
    };

    inline bool BuildNativeSidecarRdLinkTcpEndpoint(
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint& selectedRdLink,
        const Ipv6UdpEthernetConfig& admittedNetwork,
        Ipv6TcpEthernetConfig& endpoint) noexcept
    {
        endpoint = {};
        if (discovery.Status != NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved ||
            !discovery.RdLinkNeighborResolved ||
            selectedRdLink.Service != "_rdlink._tcp.local." ||
            selectedRdLink.Port == 0 || selectedRdLink.Port != discovery.RdLinkPort ||
            discovery.Candidates.size() > 32 ||
            std::count_if(discovery.Candidates.begin(), discovery.Candidates.end(),
                [](const DnsSdEndpoint& candidate) {
                    return candidate.Service == "_rdlink._tcp.local.";
                }) != 1 ||
            std::none_of(discovery.Candidates.begin(), discovery.Candidates.end(),
                [&](const DnsSdEndpoint& candidate) { return &candidate == &selectedRdLink; }) ||
            admittedNetwork.SourceMac != discovery.LocalMac ||
            admittedNetwork.SourceAddress != discovery.LocalAddress ||
            !IsIpv6LinkLocalAddress(discovery.LocalAddress) ||
            !IsUnicastEthernetAddress(discovery.LocalMac) ||
            !IsIpv6LinkLocalAddress(discovery.RdLinkPeerAddress) ||
            !IsUnicastEthernetAddress(discovery.RdLinkPeerMac) ||
            discovery.RdLinkPeerAddress == discovery.LocalAddress ||
            discovery.RdLinkPeerMac == discovery.LocalMac)
            return false;

        std::array<uint8_t, 16> selectedAddress{};
        bool fromResponseSource = false;
        if (!SelectNcmIpv6LinkLocalTarget(selectedRdLink, selectedAddress,
                fromResponseSource) || selectedAddress != discovery.RdLinkPeerAddress)
            return false;
        (void)fromResponseSource;

        endpoint.SourceMac = discovery.LocalMac;
        endpoint.DestinationMac = discovery.RdLinkPeerMac;
        endpoint.SourceAddress = discovery.LocalAddress;
        endpoint.DestinationAddress = discovery.RdLinkPeerAddress;
        endpoint.DestinationPort = selectedRdLink.Port;
        return true;
    }

    // Continue from completed Companion control without changing the NCM
    // attachment or its local IPv6 identity. Discovery must have been run on
    // the same identity used for Companion admission. The Companion Pair-Verify
    // flow stays live while the RDLink TCP flow and Pair-Verify are established.
    // This ends after authenticated type-3 route negotiation; media is not
    // started and no stream UUID is inferred by this helper.
    template<class Channel>
    inline NativeSidecarDeviceRouteContinuationReport
    ContinueNativeSidecarDeviceRouteAfterControl(
        Channel& channel,
        NativeCompanionPairVerifyServerSession& companionSession,
        CompanionPairVerifyClient& rdLinkClient,
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint& selectedRdLink,
        const Ipv6UdpEthernetConfig& admittedNetwork,
        const NativeSidecarControlReport& control,
        const NativeSidecarRouteRequest& request,
        uint32_t localSessionId, DWORD budgetMs,
        bool bluetoothHighPriority = false, uint8_t frameTag = 0x0C,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarDeviceRouteContinuationReport report{};
        auto& companionFlow = companionSession.PairVerify;
        if (!channel.IsOpen() || !companionFlow.VerifiedPeerIdentifier() ||
            localSessionId == 0 ||
            budgetMs < 15000 || budgetMs > 300000 ||
            control.SessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            control.SystemInfo.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            control.SessionStart.Xid == 0 || control.SessionStart.PeerSessionId == 0 ||
            control.SessionStart.CombinedSessionId !=
                ((static_cast<uint64_t>(control.SessionStart.PeerSessionId) << 32) |
                    localSessionId))
        {
            report.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
            report.RdLinkTcp.Win32Error = ERROR_INVALID_STATE;
            report.PersistentRoute.Control = control;
            return report;
        }

        Ipv6TcpEthernetConfig endpoint{};
        if (!BuildNativeSidecarRdLinkTcpEndpoint(discovery, selectedRdLink,
                admittedNetwork, endpoint))
        {
            report.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
            report.RdLinkTcp.Win32Error = ERROR_INVALID_DATA;
            report.PersistentRoute.Control = control;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::Cancelled;
            report.RdLinkTcp.Win32Error = ERROR_CANCELLED;
            report.PersistentRoute.Control = control;
            return report;
        }

        uint8_t random[6]{};
        if (BCryptGenRandom(nullptr, random, static_cast<ULONG>(sizeof(random)),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            report.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
            report.RdLinkTcp.Win32Error = ERROR_GEN_FAILURE;
            report.PersistentRoute.Control = control;
            return report;
        }
        endpoint.SourcePort = static_cast<uint16_t>(49152u +
            ((((static_cast<uint16_t>(random[0]) << 8) | random[1])) % 16384u));
        const uint32_t initialSequence =
            (static_cast<uint32_t>(random[2]) << 24) |
            (static_cast<uint32_t>(random[3]) << 16) |
            (static_cast<uint32_t>(random[4]) << 8) | random[5];
        SecureZeroMemory(random, sizeof(random));

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        const ULONGLONG openNow = GetTickCount64();
        const ULONGLONG openRemaining = openNow >= deadline ? 0 : deadline - openNow;
        if (openRemaining < 5000)
        {
            report.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::TimedOut;
            report.RdLinkTcp.Win32Error = WAIT_TIMEOUT;
            report.PersistentRoute.Control = control;
            return report;
        }
        const DWORD openBudget = static_cast<DWORD>(std::min<ULONGLONG>(budgetMs,
            openRemaining));
        report.RdLinkTcp = RunNativeNcmTcpActiveOpen(channel, endpoint,
            initialSequence, openBudget,
            static_cast<uint16_t>(discovery.OutputNtbCount), companionFlow,
            cancelEvent);
        if (report.RdLinkTcp.Status != NativeNcmTcpActiveOpenReport::Result::Connected ||
            !report.RdLinkTcp.Stream)
        {
            report.PersistentRoute.Control = control;
            return report;
        }

        const HRESULT sessionCreate = report.CreateRdLinkPairVerifySession(rdLinkClient);
        if (FAILED(sessionCreate))
        {
            report.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
            report.RdLinkTcp.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
            report.PersistentRoute.Control = control;
            return report;
        }
        const ULONGLONG now = GetTickCount64();
        const DWORD remaining = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        report.PersistentRoute = ContinueNativeSidecarPersistentRouteStage(channel,
            companionFlow, *report.RdLinkSession, control, discovery, &selectedRdLink,
            request, channel.OutputLimits(), localSessionId, remaining,
            bluetoothHighPriority, frameTag, cancelEvent);
        if (!report.IsRouteReady()) report.CloseRdLinkSession();
        return report;
    }
}
