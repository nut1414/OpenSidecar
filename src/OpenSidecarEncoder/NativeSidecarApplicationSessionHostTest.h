#pragma once

#include "NativeSidecarApplicationSessionHost.h"

#include <atomic>
#include <vector>

namespace OpenSidecar
{
    namespace NativeSidecarApplicationSessionHostTest
    {
        struct FakeOps final
        {
            bool PreflightResult = true;
            bool RouteResult = true;
            NativeSidecarRelayTransportResult RelayResult{ true, true, ERROR_SUCCESS };
            bool DisplayResult = true;
            bool PumpCancels = true;
            bool PumpFails = false;
            HANDLE CancelEvent = nullptr;
            unsigned PreflightCalls = 0;
            unsigned RouteCalls = 0;
            unsigned RelayCalls = 0;
            unsigned DisplayCalls = 0;
            unsigned PumpCalls = 0;
            DWORD Failure = ERROR_SUCCESS;
            NativeSidecarRouteRequest ObservedRoute{};

            bool Preflight(const WinUsbNcmInterfacePair&,
                const NativeSidecarApplicationSessionOptions&, HANDLE, DWORD& error)
            {
                ++PreflightCalls;
                error = PreflightResult ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
                return PreflightResult;
            }
            bool CopyWorkerProgress(
                NativeSidecarApplicationSessionSnapshot&) const noexcept
            { return false; }
            template<class ProgressCallback>
            bool EstablishRoute(const NativeSidecarRouteRequest& request, HANDLE,
                DWORD& error, ProgressCallback&&)
            {
                ++RouteCalls;
                ObservedRoute = request;
                error = RouteResult ? ERROR_SUCCESS : ERROR_NOT_FOUND;
                return RouteResult;
            }
            NativeSidecarRelayTransportResult OpenRelay(HANDLE)
            {
                ++RelayCalls;
                return RelayResult;
            }
            bool RequestDisplayService(HANDLE, DWORD& error)
            {
                ++DisplayCalls;
                error = DisplayResult ? ERROR_SUCCESS : ERROR_INVALID_DATA;
                return DisplayResult;
            }
            NativeNcmEstablishedSessionPumpReport::Result Pump(HANDLE, DWORD& error)
            {
                ++PumpCalls;
                if (PumpCancels && CancelEvent) SetEvent(CancelEvent);
                if (PumpFails)
                {
                    error = ERROR_CONNECTION_ABORTED;
                    return NativeNcmEstablishedSessionPumpReport::Result::IoFailure;
                }
                error = ERROR_CANCELLED;
                return NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
            }
        };

        inline NativeSidecarApplicationSessionOptions ValidOptions()
        {
            NativeSidecarApplicationSessionOptions options{};
            options.CredentialTargetPath = L"credential-target.json";
            options.ProfilePath = L"host-profile.json";
            options.SelfInfoPath = L"self-info.json";
            options.CredentialFile = L"credential.dpapi";
            NativeSidecarRouteRequest route{};
            route.StreamId = "caller-supplied-stream-id";
            route.StreamFlags = 0;
            route.TrafficFlags = 0;
            options.RouteRequest = route;
            return options;
        }

        inline bool RunTests()
        {
            NativeSidecarApplicationSessionSnapshot attachment{};
            attachment.AttachmentGeneration = 7;
            if (!IsCurrentNativeSidecarApplicationSessionAttachment(attachment, true, 7) ||
                IsCurrentNativeSidecarApplicationSessionAttachment(attachment, false, 7) ||
                IsCurrentNativeSidecarApplicationSessionAttachment(attachment, true, 8) ||
                IsCurrentNativeSidecarApplicationSessionAttachment(attachment, true, 0))
                return false;

            // Generation 1 was consumed by an earlier start failure. The
            // session callback must receive the device host's next value (2),
            // rather than synthesizing its own sequence and recording 1.
            HANDLE callbackEntered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!callbackEntered) return false;
            NativeSidecarAttachmentSupervisor supervisor;
            std::atomic<uint64_t> callbackGeneration{ 0 };
            const HRESULT arrival = supervisor.OnArrival(L"skipped-generation", 2,
                [&](NativeSidecarAttachmentSupervisor::Generation generation,
                    HANDLE cancelEvent)
                {
                    callbackGeneration.store(generation, std::memory_order_release);
                    SetEvent(callbackEntered);
                    WaitForSingleObject(cancelEvent, INFINITE);
                    return ERROR_CANCELLED;
                });
            const bool callbackRan = SUCCEEDED(arrival) &&
                WaitForSingleObject(callbackEntered, 5000) == WAIT_OBJECT_0;
            NativeSidecarApplicationSessionSnapshot skippedGeneration{};
            skippedGeneration.AttachmentGeneration =
                callbackGeneration.load(std::memory_order_acquire);
            const bool authoritativeGeneration = callbackRan &&
                skippedGeneration.AttachmentGeneration == 2 &&
                IsCurrentNativeSidecarApplicationSessionAttachment(
                    skippedGeneration, true, 2);
            if (SUCCEEDED(arrival)) (void)supervisor.OnRemoval(L"skipped-generation", 2);
            supervisor.StopAll();
            CloseHandle(callbackEntered);
            if (!authoritativeGeneration) return false;

            auto options = ValidOptions();
            if (!IsValidNativeSidecarApplicationSessionOptions(options)) return false;
            for (unsigned missing = 0; missing < 5; ++missing)
            {
                auto invalid = options;
                switch (missing)
                {
                case 0: invalid.CredentialTargetPath.clear(); break;
                case 1: invalid.ProfilePath.clear(); break;
                case 2: invalid.SelfInfoPath.clear(); break;
                case 3: invalid.CredentialFile.clear(); break;
                case 4: invalid.RouteRequest.reset(); break;
                }
                if (IsValidNativeSidecarApplicationSessionOptions(invalid)) return false;
            }
            auto missingStream = options;
            missingStream.RouteRequest->StreamId.clear();
            if (IsValidNativeSidecarApplicationSessionOptions(missingStream)) return false;
            auto badService = options;
            badService.RouteRequest->ServiceType = std::string{};
            if (IsValidNativeSidecarApplicationSessionOptions(badService)) return false;

            NativeSidecarApplicationSessionHost host;
            if (host.Start(missingStream) != HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER)) return false;
            NativeSidecarApplicationSessionHost::Status hostStatus{};
            host.Query(hostStatus);
            if (hostStatus.Running || !hostStatus.Sessions.empty()) return false;

            HANDLE cancel = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!cancel) return false;
            FakeOps ops{};
            ops.CancelEvent = cancel;
            NativeSidecarApplicationSessionSnapshot initial{};
            initial.AttachmentGeneration = 7;
            std::vector<NativeSidecarApplicationSessionSnapshot> updates;
            auto publish = [&](const NativeSidecarApplicationSessionSnapshot& value)
            { updates.push_back(value); };
            WinUsbNcmInterfacePair pair{};
            const DWORD result = RunNativeSidecarApplicationSessionAttachment(
                ops, pair, options, initial, publish, cancel);
            CloseHandle(cancel);

            if (result != ERROR_NOT_READY || ops.PreflightCalls != 1 ||
                ops.RouteCalls != 1 || ops.RelayCalls != 0 || ops.DisplayCalls != 0 ||
                ops.PumpCalls != 0 || ops.ObservedRoute.StreamId != options.RouteRequest->StreamId ||
                updates.size() < 3 ||
                updates.back().State != NativeSidecarApplicationSessionState::AwaitingSenderIdentityEvidence ||
                updates.back().NextGate != NativeSidecarApplicationSessionGate::RelaySenderIdentityNotObserved ||
                updates.back().RelayOpenRequestSent || updates.back().DisplayServiceAccepted ||
                updates.back().SidecarAdmitted || updates.back().MediaReady)
                return false;
            for (const auto& update : updates)
            {
                if (update.SidecarAdmitted || update.MediaReady) return false;
            }
            return true;
        }
    }
}
