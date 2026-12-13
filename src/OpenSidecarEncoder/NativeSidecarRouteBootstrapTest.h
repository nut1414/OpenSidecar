#pragma once

#include "NativeSidecarRouteBootstrap.h"

#include <string>
#include <vector>

namespace OpenSidecar
{
    namespace NativeSidecarRouteBootstrapTest
    {
        enum class FailureStage { None, Discovery, Admission, Control, Route };

        struct FakeRouteResult final
        {
            bool Ready = false;
            bool IsRouteReady() const noexcept { return Ready; }
        };

        struct FakeWorker final
        {
            FailureStage Failure = FailureStage::None;
            const wchar_t* CancelAfter = nullptr;
            HANDLE CancelEvent = nullptr;
            std::vector<std::wstring> Calls;
            NativeSidecarDeviceWorker::Report Report{};
            NativeNcmDiscoveryReport Discovery{};
            FakeRouteResult Route{};
            NativeSidecarRouteRequest RoutedRequest{};
            uint32_t RouteSessionId = 0;
            uint32_t ControlSessionId = 0;
            DWORD DiscoveryBudget = 0;
            DWORD AdmissionBudget = 0;
            DWORD ControlBudget = 0;
            DWORD RouteBudget = 0;
            uint8_t ControlFrameTag = 0;
            uint8_t RouteFrameTag = 0;
            bool ControlBluetoothHighPriority = true;
            bool ControlSessionBluetoothHighPriority = true;
            bool RouteBluetoothHighPriority = true;

            void Mark(bool succeeded, DWORD error = ERROR_SUCCESS)
            {
                Report.Succeeded = succeeded;
                Report.Win32Error = error;
                Report.Result = succeeded ? S_OK : HRESULT_FROM_WIN32(error);
            }

            void MaybeCancel(const wchar_t* stage)
            {
                if (CancelEvent && CancelAfter && wcscmp(CancelAfter, stage) == 0)
                    SetEvent(CancelEvent);
            }

            const NativeNcmDiscoveryReport& RunRdLinkDiscovery(
                DWORD budget, HANDLE cancelEvent)
            {
                Calls.emplace_back(L"discovery");
                DiscoveryBudget = budget;
                CancelEvent = cancelEvent;
                if (Failure == FailureStage::Discovery)
                {
                    Discovery.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    Discovery.Win32Error = ERROR_READ_FAULT;
                    Mark(false, ERROR_READ_FAULT);
                }
                else
                {
                    Discovery.Status = NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved;
                    Mark(true);
                }
                MaybeCancel(L"discovery");
                return Discovery;
            }

            const NativeSidecarDeviceWorker::Report& RunCompanionAdmissionFromDiscovery(
                DWORD budget, HANDLE cancelEvent)
            {
                Calls.emplace_back(L"admission");
                AdmissionBudget = budget;
                CancelEvent = cancelEvent;
                Mark(Failure != FailureStage::Admission,
                    Failure == FailureStage::Admission ? ERROR_ACCESS_DENIED : ERROR_SUCCESS);
                MaybeCancel(L"admission");
                return Report;
            }

            const NativeSidecarDeviceWorker::Report& RunRapportControl(
                uint32_t sessionId, DWORD budget, bool bluetoothHighPriority,
                bool sessionBluetoothHighPriority, uint8_t frameTag, HANDLE cancelEvent)
            {
                Calls.emplace_back(L"control");
                ControlSessionId = sessionId;
                ControlBudget = budget;
                ControlBluetoothHighPriority = bluetoothHighPriority;
                ControlSessionBluetoothHighPriority = sessionBluetoothHighPriority;
                ControlFrameTag = frameTag;
                CancelEvent = cancelEvent;
                Mark(Failure != FailureStage::Control,
                    Failure == FailureStage::Control ? ERROR_TIMEOUT : ERROR_SUCCESS);
                MaybeCancel(L"control");
                return Report;
            }

            const FakeRouteResult& RunAuthenticatedRoute(
                const NativeSidecarRouteRequest& request, uint32_t sessionId,
                DWORD budget, bool bluetoothHighPriority, uint8_t frameTag,
                HANDLE cancelEvent)
            {
                Calls.emplace_back(L"route");
                RoutedRequest = request;
                RouteSessionId = sessionId;
                RouteBudget = budget;
                RouteBluetoothHighPriority = bluetoothHighPriority;
                RouteFrameTag = frameTag;
                CancelEvent = cancelEvent;
                Route.Ready = Failure != FailureStage::Route;
                Mark(Route.Ready, Route.Ready ? ERROR_SUCCESS : ERROR_INVALID_DATA);
                MaybeCancel(L"route");
                return Route;
            }

            const NativeSidecarDeviceWorker::Report& CurrentReport() const noexcept
            { return Report; }
        };

        inline bool RunTests()
        {
            HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!event) return false;
            const auto closeEvent = [&]() { CloseHandle(event); };

            NativeSidecarRouteRequest request{};
            request.StreamId = "observed-stream-id";
            request.StreamFlags = 0x12345678;
            request.TrafficFlags = 0x87654321;
            request.ServiceType = "com.apple.sidecar";

            bool randomCalled = false;
            FakeWorker success{};
            const auto result = RunNativeSidecarRouteBootstrap(success, request, event,
                [&](std::array<uint8_t, 2>& bytes)
                {
                    randomCalled = true;
                    bytes = { 0x2A, 0xFF };
                    return true;
                });
            const bool successExpected = result.RouteReady &&
                result.SetupError == ERROR_SUCCESS && randomCalled &&
                success.Calls == std::vector<std::wstring>{ L"discovery", L"admission", L"control", L"route" } &&
                success.DiscoveryBudget == 5000 && success.AdmissionBudget == 120000 &&
                success.ControlBudget == 30000 && success.RouteBudget == 30000 &&
                success.ControlSessionId == 1 && success.RouteSessionId == 1 &&
                !success.ControlBluetoothHighPriority &&
                !success.ControlSessionBluetoothHighPriority &&
                !success.RouteBluetoothHighPriority && success.ControlFrameTag == 0x0C &&
                success.RouteFrameTag == 0x0C &&
                success.RoutedRequest.StreamId == request.StreamId &&
                success.RoutedRequest.StreamFlags == request.StreamFlags &&
                success.RoutedRequest.TrafficFlags == request.TrafficFlags &&
                success.RoutedRequest.ServiceType == request.ServiceType &&
                success.RoutedRequest.LocalPort == 60159;
            if (!successExpected) { closeEvent(); return false; }

            struct FailureCase final
            {
                FailureStage Stage;
                std::vector<std::wstring> ExpectedCalls;
            };
            const FailureCase failures[] = {
                { FailureStage::Discovery, { L"discovery" } },
                { FailureStage::Admission, { L"discovery", L"admission" } },
                { FailureStage::Control, { L"discovery", L"admission", L"control" } },
                { FailureStage::Route, { L"discovery", L"admission", L"control", L"route" } }
            };
            for (const auto& failure : failures)
            {
                ResetEvent(event);
                FakeWorker worker{};
                worker.Failure = failure.Stage;
                bool fillerCalled = false;
                const auto failed = RunNativeSidecarRouteBootstrap(worker, request, event,
                    [&](std::array<uint8_t, 2>& bytes)
                    {
                        fillerCalled = true;
                        bytes = { 0, 1 };
                        return true;
                    });
                const bool expectedRandom = failure.Stage == FailureStage::Route;
                if (failed.RouteReady || failed.SetupError != ERROR_SUCCESS ||
                    worker.Calls != failure.ExpectedCalls || fillerCalled != expectedRandom)
                { closeEvent(); return false; }
            }

            ResetEvent(event);
            SetEvent(event);
            FakeWorker preCancelled{};
            bool preCancelledRandomCalled = false;
            const auto preCancelledResult = RunNativeSidecarRouteBootstrap(
                preCancelled, request, event,
                [&](std::array<uint8_t, 2>&) { preCancelledRandomCalled = true; return true; });
            if (preCancelledResult.RouteReady || preCancelledResult.SetupError != ERROR_CANCELLED ||
                !preCancelled.Calls.empty() || preCancelledRandomCalled)
            { closeEvent(); return false; }

            ResetEvent(event);
            FakeWorker cancelledAfterAdmission{};
            cancelledAfterAdmission.CancelEvent = event;
            cancelledAfterAdmission.CancelAfter = L"admission";
            bool cancelledRandomCalled = false;
            const auto cancelledResult = RunNativeSidecarRouteBootstrap(
                cancelledAfterAdmission, request, event,
                [&](std::array<uint8_t, 2>&) { cancelledRandomCalled = true; return true; });
            const bool cancellationExpected = !cancelledResult.RouteReady &&
                cancelledResult.SetupError == ERROR_CANCELLED &&
                cancelledAfterAdmission.Calls == std::vector<std::wstring>{
                    L"discovery", L"admission" } && !cancelledRandomCalled;
            if (!cancellationExpected) { closeEvent(); return false; }

            // Cancellation can arrive after the worker produced a ready route.
            // Consumers must not enter Relay diagnostics from that stale result.
            ResetEvent(event);
            FakeWorker cancelledAfterRoute{};
            cancelledAfterRoute.CancelAfter = L"route";
            const auto lateCancellation = RunNativeSidecarRouteBootstrap(
                cancelledAfterRoute, request, event,
                [](std::array<uint8_t, 2>& bytes) { bytes = { 1, 2 }; return true; });
            const bool lateCancellationExpected = cancelledAfterRoute.Route.Ready &&
                !lateCancellation.RouteReady && lateCancellation.SetupError == ERROR_CANCELLED &&
                cancelledAfterRoute.Calls == std::vector<std::wstring>{
                    L"discovery", L"admission", L"control", L"route" };
            closeEvent();
            return lateCancellationExpected;
        }
    }
}
