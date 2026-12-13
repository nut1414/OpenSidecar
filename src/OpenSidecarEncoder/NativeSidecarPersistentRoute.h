#pragma once

#include "NativeCompanionPairVerifyPump.h"
#include "NativeSidecarSessionCoordinator.h"

namespace OpenSidecar
{
    // Complete the authenticated control and RDLink route stages for one
    // already-authenticated Companion session. The caller owns both TCP/NCM
    // sessions and supplies the RDLink TCP flow after its TCP handshake.
    // This helper never accepts or derives a media UUID and never reports
    // Sidecar admission or video readiness.
    struct NativeSidecarPersistentRouteReport
    {
        NativeSidecarControlReport Control{};
        NativeCompanionPairVerifyReport RdLinkPairVerify{};
        NativeSidecarRouteReport Route{};

        bool IsRouteReady() const noexcept
        {
            return RdLinkPairVerify.Status ==
                    NativeCompanionPairVerifyReport::Result::CompanionVerified &&
                Route.IsRouteReady();
        }

        constexpr bool IsMediaReady() const noexcept { return false; }
    };

    inline HRESULT ValidateNativeSidecarPersistentRoutePreflight(
        bool channelOpen, bool companionAuthenticated,
        uint32_t localSessionId, const NativeSidecarRouteRequest& request,
        const RapportOpackValue& systemInfo, DWORD budgetMs,
        uint8_t frameTag) noexcept
    {
        if (!companionAuthenticated) return E_ACCESSDENIED;
        if (!channelOpen || localSessionId == 0 || request.StreamId.empty() ||
            request.StreamId.size() > 128 || request.LocalPort == 0 ||
            systemInfo.Kind != RapportOpackValue::Type::Dictionary ||
            budgetMs < 15000 || budgetMs > 300000 ||
            (frameTag != 0x08 && frameTag != 0x0C))
            return E_INVALIDARG;
        return S_OK;
    }

    // Continue after the caller has completed SessionStart/_systemInfo. This
    // supports hosts that intentionally establish Companion control before
    // opening the RDLink TCP flow. The provided control transcript is reused;
    // this overload never repeats either Companion request.
    template<class Channel, class CompanionSession, class RdLinkSession>
    inline NativeSidecarPersistentRouteReport ContinueNativeSidecarPersistentRouteStage(
        Channel& channel, CompanionSession& companionSession,
        RdLinkSession& rdLinkSession,
        const NativeSidecarControlReport& control,
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint* selectedRdLink,
        const NativeSidecarRouteRequest& request,
        const NcmNtb16Limits& ncmLimits,
        uint32_t localSessionId, DWORD budgetMs,
        bool bluetoothHighPriority = false, uint8_t frameTag = 0x0C,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarPersistentRouteReport report{};
        report.Control = control;
        HRESULT preflight = S_OK;
        if (!companionSession.VerifiedPeerIdentifier()) preflight = E_ACCESSDENIED;
        else if (!channel.IsOpen() || localSessionId == 0 || request.StreamId.empty() ||
            request.StreamId.size() > 128 || request.LocalPort == 0 ||
            budgetMs < 5000 || budgetMs > 300000 ||
            (frameTag != 0x08 && frameTag != 0x0C))
            preflight = E_INVALIDARG;
        if (FAILED(preflight))
        {
            report.RdLinkPairVerify.Status =
                NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.RdLinkPairVerify.Win32Error = preflight == E_ACCESSDENIED
                ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER;
            return report;
        }
        if (control.SessionStart.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            control.SystemInfo.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            control.SessionStart.Xid == 0 || control.SessionStart.PeerSessionId == 0 ||
            control.SessionStart.CombinedSessionId !=
                ((static_cast<uint64_t>(control.SessionStart.PeerSessionId) << 32) |
                    localSessionId))
        {
            report.RdLinkPairVerify.Status =
                NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.RdLinkPairVerify.Win32Error = ERROR_INVALID_DATA;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.RdLinkPairVerify.Status =
                NativeCompanionPairVerifyReport::Result::Cancelled;
            report.RdLinkPairVerify.Win32Error = ERROR_CANCELLED;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        const auto remaining = [&]() -> DWORD
        {
            const ULONGLONG now = GetTickCount64();
            return now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        };
        DWORD left = remaining();
        if (left < 5000)
        {
            report.RdLinkPairVerify.Status =
                NativeCompanionPairVerifyReport::Result::TimedOut;
            report.RdLinkPairVerify.Win32Error = WAIT_TIMEOUT;
            return report;
        }

        std::vector<uint8_t> initialOutputNtb;
        if (!rdLinkSession.StartOnEstablishedTcp(initialOutputNtb) ||
            initialOutputNtb.empty())
        {
            report.RdLinkPairVerify.Status =
                NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.RdLinkPairVerify.Win32Error = ERROR_INVALID_DATA;
            return report;
        }
        report.RdLinkPairVerify = RunNativeCompanionPairVerifyAlongside(
            channel, companionSession, rdLinkSession, initialOutputNtb,
            std::min<DWORD>(left, 300000), cancelEvent);
        SecureZeroMemory(initialOutputNtb.data(), initialOutputNtb.size());
        if (report.RdLinkPairVerify.Status !=
            NativeCompanionPairVerifyReport::Result::CompanionVerified)
            return report;

        if (!selectedRdLink)
        {
            report.Route.PeerIdentityResult = E_ACCESSDENIED;
            report.Route.HandoffResult = E_ACCESSDENIED;
            return report;
        }

        left = remaining();
        if (left < 5000)
        {
            report.Route.StreamStart.Request.Status =
                NativeRapportRequestReport::Result::TimedOut;
            report.Route.StreamStart.Request.Win32Error = WAIT_TIMEOUT;
            return report;
        }
        report.Route = ContinueNativeSidecarRouteCoordinator(channel,
            companionSession, rdLinkSession, control, discovery, *selectedRdLink,
            request, ncmLimits, localSessionId, std::min<DWORD>(left, 300000),
            bluetoothHighPriority, frameTag, cancelEvent);
        return report;
    }

    template<class Channel, class CompanionSession, class RdLinkSession>
    inline NativeSidecarPersistentRouteReport RunNativeSidecarPersistentRouteStage(
        Channel& channel, CompanionSession& companionSession,
        RdLinkSession& rdLinkSession,
        const NativeNcmDiscoveryReport& discovery,
        const DnsSdEndpoint& selectedRdLink,
        const NativeSidecarRouteRequest& request,
        const RapportOpackValue& systemInfo,
        const NcmNtb16Limits& ncmLimits,
        uint32_t localSessionId, DWORD budgetMs,
        bool bluetoothHighPriority = false, uint8_t frameTag = 0x0C,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarPersistentRouteReport report{};
        const bool companionAuthenticated =
            companionSession.VerifiedPeerIdentifier() != nullptr;
        const HRESULT preflight = ValidateNativeSidecarPersistentRoutePreflight(
            channel.IsOpen(), companionAuthenticated, localSessionId, request,
            systemInfo, budgetMs, frameTag);
        if (FAILED(preflight))
        {
            report.Control.SessionStart.Status =
                NativeRapportRequestReport::Result::ProtocolFailure;
            report.Control.SessionStart.Win32Error = preflight == E_ACCESSDENIED
                ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Control.SessionStart.Status =
                NativeRapportRequestReport::Result::Cancelled;
            report.Control.SessionStart.Win32Error = ERROR_CANCELLED;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        const auto remaining = [&]() -> DWORD
        {
            const ULONGLONG now = GetTickCount64();
            return now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        };
        report.Control = RunNativeSidecarControlCoordinator(channel,
            companionSession, systemInfo, localSessionId, remaining(),
            bluetoothHighPriority, request.SessionBluetoothHighPriority,
            frameTag, cancelEvent);
        if (report.Control.SessionStart.Status !=
                NativeRapportRequestReport::Result::ResponseReceived ||
            report.Control.SystemInfo.Status !=
                NativeRapportRequestReport::Result::ResponseReceived)
            return report;

        // The continuation uses the same deadline and enforces each protocol
        // pump's existing five-second minimum independently.
        const DWORD left = remaining();
        if (left < 5000)
        {
            report.RdLinkPairVerify.Status =
                NativeCompanionPairVerifyReport::Result::TimedOut;
            report.RdLinkPairVerify.Win32Error = WAIT_TIMEOUT;
            return report;
        }
        return ContinueNativeSidecarPersistentRouteStage(channel,
            companionSession, rdLinkSession, report.Control, discovery,
            &selectedRdLink, request, ncmLimits, localSessionId, left,
            bluetoothHighPriority, frameTag, cancelEvent);
    }
}
