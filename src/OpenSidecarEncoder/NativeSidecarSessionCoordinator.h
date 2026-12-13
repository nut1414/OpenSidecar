#pragma once

#include "NativeSidecarLinkHandoff.h"
#include "NativeRapportRequestPump.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>

namespace OpenSidecar
{
    struct NativeSidecarRouteRequest
    {
        std::string StreamId;
        uint16_t LocalPort = 0;
        uint32_t StreamFlags = 0;
        uint32_t TrafficFlags = 0;
        bool SessionBluetoothHighPriority = false;
        std::optional<std::string> ServiceType;
    };

    // This coordinator stops at authenticated route negotiation. It does not
    // accept a media UUID and cannot report media/video readiness.
    struct NativeSidecarRouteReport
    {
        NativeRapportRequestReport SessionStart{};
        NativeRapportRequestReport SystemInfo{};
        HRESULT PeerIdentityResult = E_PENDING;
        HRESULT HandoffResult = E_PENDING;
        NativeNcmSidecarLinkHandoff Handoff{};
        NativeUdpNwPathStreamStartReport StreamStart{};
        HRESULT RouteResult = E_PENDING;
        NcmIpv6UdpRtpConfig Route{};
        bool StreamStartAttempted = false;

        bool IsRouteReady() const noexcept
        {
            return SessionStart.Status == NativeRapportRequestReport::Result::ResponseReceived &&
                SystemInfo.Status == NativeRapportRequestReport::Result::ResponseReceived &&
                SUCCEEDED(PeerIdentityResult) && SUCCEEDED(HandoffResult) &&
                StreamStart.IsComplete() &&
                SUCCEEDED(RouteResult) && Route.Network.SourcePort != 0 &&
                Route.Network.DestinationPort != 0;
        }

        constexpr bool IsMediaReady() const noexcept { return false; }
    };

    struct NativeSidecarControlReport
    {
        NativeRapportRequestReport SessionStart{};
        NativeRapportRequestReport SystemInfo{};
    };

    inline HRESULT ValidateNativeSidecarRouteCoordinatorPreflight(
        bool channelOpen, bool sameAuthenticatedPeer,
        uint32_t localSessionId, const NativeSidecarRouteRequest& request,
        const RapportOpackValue& systemInfo, DWORD budgetMs,
        uint8_t frameTag) noexcept
    {
        if (!sameAuthenticatedPeer) return E_ACCESSDENIED;
        if (!channelOpen || localSessionId == 0 ||
            request.StreamId.empty() || request.LocalPort == 0 ||
            request.StreamId.size() > 128 || systemInfo.Kind != RapportOpackValue::Type::Dictionary ||
            budgetMs < 15000 || budgetMs > 300000 ||
            (frameTag != 0x08 && frameTag != 0x0C))
            return E_INVALIDARG;
        return S_OK;
    }

    inline std::string FormatNativeSidecarIpv6(const std::array<uint8_t, 16>& address)
    {
        char text[40]{};
        const int written = std::snprintf(text, sizeof(text),
            "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
            static_cast<unsigned>(address[0]), static_cast<unsigned>(address[1]),
            static_cast<unsigned>(address[2]), static_cast<unsigned>(address[3]),
            static_cast<unsigned>(address[4]), static_cast<unsigned>(address[5]),
            static_cast<unsigned>(address[6]), static_cast<unsigned>(address[7]),
            static_cast<unsigned>(address[8]), static_cast<unsigned>(address[9]),
            static_cast<unsigned>(address[10]), static_cast<unsigned>(address[11]),
            static_cast<unsigned>(address[12]), static_cast<unsigned>(address[13]),
            static_cast<unsigned>(address[14]), static_cast<unsigned>(address[15]));
        return written > 0 && static_cast<size_t>(written) < sizeof(text)
            ? std::string(text, static_cast<size_t>(written)) : std::string{};
    }

    // Run the Companion-side control exchange independently so callers that
    // must establish RDLink afterward can still share the production sequence.
    // Peer equality is checked by ContinueNativeSidecarRouteCoordinator before
    // any RDLink route request is sent.
    template<class Channel, class CompanionSession>
    inline NativeSidecarControlReport RunNativeSidecarControlCoordinator(
        Channel& channel, CompanionSession& companionSession,
        const RapportOpackValue& systemInfo, uint32_t localSessionId,
        DWORD budgetMs, bool bluetoothHighPriority = false,
        bool sessionBluetoothHighPriority = false, uint8_t frameTag = 0x0C,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarControlReport report{};
        if (!channel.IsOpen() || localSessionId == 0 ||
            systemInfo.Kind != RapportOpackValue::Type::Dictionary ||
            budgetMs < 5000 || budgetMs > 300000 ||
            (frameTag != 0x08 && frameTag != 0x0C))
        {
            report.SessionStart.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.SessionStart.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        auto remaining = [&]() -> DWORD
        {
            const ULONGLONG now = GetTickCount64();
            return now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        };
        report.SessionStart = RunNativeRapportSessionStartRequest(channel,
            companionSession, MakeNativeSidecarRapportSessionStart(localSessionId,
                sessionBluetoothHighPriority), bluetoothHighPriority, frameTag,
            remaining(), cancelEvent);
        if (report.SessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived)
            return report;
        if (remaining() < 5000)
        {
            report.SystemInfo.Status = NativeRapportRequestReport::Result::TimedOut;
            report.SystemInfo.Win32Error = WAIT_TIMEOUT;
            return report;
        }
        report.SystemInfo = RunNativeRapportRequest(channel, companionSession,
            "_systemInfo", systemInfo, bluetoothHighPriority, frameTag, remaining(),
            cancelEvent);
        return report;
    }

    template<class Channel, class CompanionSession, class RdLinkSession>
    inline NativeSidecarRouteReport ContinueNativeSidecarRouteCoordinator(
        Channel& channel, CompanionSession& companionSession,
        RdLinkSession& rdLinkSession,
        const NativeSidecarControlReport& control,
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint& selectedRdLink,
        const NativeSidecarRouteRequest& request,
        const NcmNtb16Limits& ncmLimits, uint32_t localSessionId,
        DWORD budgetMs, bool bluetoothHighPriority = false,
        uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr)
    {
        NativeSidecarRouteReport report{};
        report.SessionStart = control.SessionStart;
        report.SystemInfo = control.SystemInfo;
        report.PeerIdentityResult = AreSameAuthenticatedCompanionPeerCore(
            companionSession, rdLinkSession) ? S_OK : E_ACCESSDENIED;
        const HRESULT preflight = !SUCCEEDED(report.PeerIdentityResult)
            ? E_ACCESSDENIED
            : (!channel.IsOpen() || localSessionId == 0 || request.StreamId.empty() ||
                request.LocalPort == 0 || request.StreamId.size() > 128 ||
                budgetMs > 300000 ||
                (frameTag != 0x08 && frameTag != 0x0C))
                ? E_INVALIDARG : S_OK;
        if (FAILED(preflight))
        {
            report.HandoffResult = preflight;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.StreamStart.Request.Status = NativeRapportRequestReport::Result::Cancelled;
            report.StreamStart.Request.Win32Error = ERROR_CANCELLED;
            report.RouteResult = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            return report;
        }
        if (control.SessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            control.SystemInfo.Status != NativeRapportRequestReport::Result::ResponseReceived)
        {
            report.HandoffResult = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
            return report;
        }
        if (budgetMs < 5000)
        {
            report.StreamStart.Request.Status = NativeRapportRequestReport::Result::TimedOut;
            report.StreamStart.Request.Win32Error = WAIT_TIMEOUT;
            report.RouteResult = HRESULT_FROM_WIN32(WAIT_TIMEOUT);
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        auto remaining = [&]() -> DWORD
        {
            const ULONGLONG now = GetTickCount64();
            return now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        };
        report.HandoffResult = BuildNativeNcmSidecarLinkHandoff(companionSession,
            rdLinkSession, localSessionId, control.SessionStart, discovery,
            selectedRdLink, report.Handoff);
        if (FAILED(report.HandoffResult)) return report;
        if (remaining() < 5000)
        {
            report.StreamStart.Request.Status = NativeRapportRequestReport::Result::TimedOut;
            report.StreamStart.Request.Win32Error = WAIT_TIMEOUT;
            return report;
        }
        const std::string localAddress = FormatNativeSidecarIpv6(report.Handoff.LocalAddress);
        if (localAddress.empty())
        {
            report.RouteResult = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            return report;
        }
        UdpNwPathStreamStart streamRequest{};
        streamRequest.StreamId = request.StreamId;
        streamRequest.LocalPort = request.LocalPort;
        streamRequest.StreamFlags = request.StreamFlags;
        streamRequest.TrafficFlags = request.TrafficFlags;
        streamRequest.LocalAddress = localAddress;
        streamRequest.LocalMacAddress = report.Handoff.LocalMac.data();
        streamRequest.LocalMacAddressSize = report.Handoff.LocalMac.size();
        if (request.ServiceType) streamRequest.ServiceType = *request.ServiceType;
        report.StreamStartAttempted = true;
        report.StreamStart = RunNativeUdpNwPathStreamStartAlongside(channel,
            companionSession, rdLinkSession, streamRequest, bluetoothHighPriority,
            frameTag, remaining(), cancelEvent);
        if (!report.StreamStart.IsComplete()) return report;
        report.RouteResult = BuildNativeNcmSidecarMediaConfig(report.Handoff,
            report.StreamStart.Response, request.LocalPort, ncmLimits, report.Route);
        return report;
    }

    // Compose the native authenticated control flow over existing protocol
    // pumps. Pair-Verify must already have completed on both flows; the
    // handoff rejects them unless both authenticate the same auth-8 peer.
    // The function requests the native SessionStart and system-info exchange,
    // negotiates type-3 over RDLink while servicing Companion, then validates
    // the returned route against the authenticated NCM peer tuple.
    template<class Channel, class CompanionSession, class RdLinkSession>
    inline NativeSidecarRouteReport RunNativeSidecarRouteCoordinator(
        Channel& channel,
        CompanionSession& companionSession,
        RdLinkSession& rdLinkSession,
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint& selectedRdLink,
        const NativeSidecarRouteRequest& request,
        const RapportOpackValue& systemInfo,
        const NcmNtb16Limits& ncmLimits,
        uint32_t localSessionId,
        DWORD budgetMs,
        bool bluetoothHighPriority = false,
        uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr)
    {
        NativeSidecarRouteReport report{};
        report.PeerIdentityResult = AreSameAuthenticatedCompanionPeerCore(
            companionSession, rdLinkSession) ? S_OK : E_ACCESSDENIED;
        const HRESULT preflight = ValidateNativeSidecarRouteCoordinatorPreflight(
            channel.IsOpen(), SUCCEEDED(report.PeerIdentityResult), localSessionId,
            request, systemInfo, budgetMs, frameTag);
        if (FAILED(preflight))
        {
            report.HandoffResult = preflight;
            report.SessionStart.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.SessionStart.Win32Error = preflight == E_ACCESSDENIED
                ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        const auto control = RunNativeSidecarControlCoordinator(channel,
            companionSession, systemInfo, localSessionId, budgetMs,
            bluetoothHighPriority, request.SessionBluetoothHighPriority, frameTag,
            cancelEvent);
        report.SessionStart = control.SessionStart;
        report.SystemInfo = control.SystemInfo;
        if (report.SessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            report.SystemInfo.Status != NativeRapportRequestReport::Result::ResponseReceived)
            return report;

        const ULONGLONG now = GetTickCount64();
        const DWORD routeBudget = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        return ContinueNativeSidecarRouteCoordinator(channel, companionSession,
            rdLinkSession, control, discovery, selectedRdLink, request, ncmLimits,
            localSessionId, routeBudget, bluetoothHighPriority, frameTag,
            cancelEvent);
    }
}
