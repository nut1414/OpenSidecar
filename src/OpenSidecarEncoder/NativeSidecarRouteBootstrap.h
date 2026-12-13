#pragma once

#include "NativeSidecarDeviceWorker.h"

#include <array>

namespace OpenSidecar
{
    enum class NativeSidecarRouteBootstrapStep : uint8_t
    {
        None,
        RdLinkDiscovery,
        CompanionAdmission,
        RapportControl,
        AuthenticatedRoute
    };

    struct NativeSidecarRouteBootstrapProgress final
    {
        NativeSidecarRouteBootstrapStep Step =
            NativeSidecarRouteBootstrapStep::None;
        bool InProgress = false;
        bool Succeeded = false;
        DWORD Win32Error = ERROR_SUCCESS;
    };

    inline const wchar_t* NativeSidecarRouteBootstrapStepName(
        NativeSidecarRouteBootstrapStep step) noexcept
    {
        switch (step)
        {
        case NativeSidecarRouteBootstrapStep::None: return L"None";
        case NativeSidecarRouteBootstrapStep::RdLinkDiscovery: return L"RdLinkDiscovery";
        case NativeSidecarRouteBootstrapStep::CompanionAdmission: return L"CompanionAdmission";
        case NativeSidecarRouteBootstrapStep::RapportControl: return L"RapportControl";
        case NativeSidecarRouteBootstrapStep::AuthenticatedRoute: return L"AuthenticatedRoute";
        default: return L"Unknown";
        }
    }

    struct NativeSidecarRouteBootstrapReport final
    {
        bool RouteReady = false;
        // Local setup/cancellation errors are kept separate from the worker's
        // stage error so callers can preserve their existing retry policy.
        DWORD SetupError = ERROR_SUCCESS;
    };

    // Run the already-established authenticated route bootstrap. The random
    // filler overload is a hardware-free test seam; production uses the
    // system-preferred BCrypt RNG below.
    template<class Worker, class RandomFiller, class ProgressCallback>
    inline NativeSidecarRouteBootstrapReport RunNativeSidecarRouteBootstrapCore(
        Worker& worker, NativeSidecarRouteRequest request,
        HANDLE cancelEvent, RandomFiller&& fillRandomPortBytes,
        ProgressCallback&& progressCallback)
    {
        NativeSidecarRouteBootstrapReport result{};
        auto progress = [&](NativeSidecarRouteBootstrapStep step, bool inProgress,
            bool succeeded, DWORD error) noexcept
        {
            try { progressCallback({ step, inProgress, succeeded, error }); }
            catch (...) {}
        };
        auto cancelled = [&]() noexcept
        {
            if (!IsNativeSidecarCancellationRequested(cancelEvent)) return false;
            result.RouteReady = false;
            result.SetupError = ERROR_CANCELLED;
            return true;
        };

        if (cancelled()) return result;
        progress(NativeSidecarRouteBootstrapStep::RdLinkDiscovery,
            true, false, ERROR_SUCCESS);
        const auto& discovery = worker.RunRdLinkDiscovery(5000, cancelEvent);
        const bool discoverySucceeded =
            discovery.Status == NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved &&
            worker.CurrentReport().Succeeded;
        progress(NativeSidecarRouteBootstrapStep::RdLinkDiscovery, false,
            discoverySucceeded, worker.CurrentReport().Win32Error);
        if (cancelled()) return result;
        if (!discoverySucceeded)
            return result;

        if (cancelled()) return result;
        progress(NativeSidecarRouteBootstrapStep::CompanionAdmission,
            true, false, ERROR_SUCCESS);
        const auto& admission = worker.RunCompanionAdmissionFromDiscovery(120000, cancelEvent);
        progress(NativeSidecarRouteBootstrapStep::CompanionAdmission, false,
            admission.Succeeded, worker.CurrentReport().Win32Error);
        if (cancelled()) return result;
        if (!admission.Succeeded) return result;

        const uint32_t sessionId = NextNativeRapportSessionId(0);
        if (cancelled()) return result;
        progress(NativeSidecarRouteBootstrapStep::RapportControl,
            true, false, ERROR_SUCCESS);
        const auto& control = worker.RunRapportControl(
            sessionId, 30000, false, false, 0x0C, cancelEvent);
        progress(NativeSidecarRouteBootstrapStep::RapportControl, false,
            control.Succeeded, worker.CurrentReport().Win32Error);
        if (cancelled()) return result;
        if (!control.Succeeded) return result;

        std::array<uint8_t, 2> randomPort{};
        if (!fillRandomPortBytes(randomPort))
        {
            SecureZeroMemory(randomPort.data(), randomPort.size());
            result.SetupError = ERROR_GEN_FAILURE;
            progress(NativeSidecarRouteBootstrapStep::AuthenticatedRoute,
                false, false, result.SetupError);
            return result;
        }
        request.LocalPort = static_cast<uint16_t>(49152u +
            ((((uint16_t(randomPort[0]) << 8) | randomPort[1])) & 0x3FFFu));
        SecureZeroMemory(randomPort.data(), randomPort.size());

        if (cancelled()) return result;
        progress(NativeSidecarRouteBootstrapStep::AuthenticatedRoute,
            true, false, ERROR_SUCCESS);
        const auto& route = worker.RunAuthenticatedRoute(
            request, sessionId, 30000, false, 0x0C, cancelEvent);
        result.RouteReady = route.IsRouteReady();
        progress(NativeSidecarRouteBootstrapStep::AuthenticatedRoute, false,
            result.RouteReady, worker.CurrentReport().Win32Error);
        if (cancelled()) return result;
        return result;
    }

    struct NativeSidecarRouteBootstrapNoopProgress final
    {
        void operator()(const NativeSidecarRouteBootstrapProgress&) const noexcept {}
    };

    template<class Worker, class RandomFiller>
    inline NativeSidecarRouteBootstrapReport RunNativeSidecarRouteBootstrap(
        Worker& worker, NativeSidecarRouteRequest request,
        HANDLE cancelEvent, RandomFiller&& fillRandomPortBytes)
    {
        return RunNativeSidecarRouteBootstrapCore(worker, std::move(request),
            cancelEvent, std::forward<RandomFiller>(fillRandomPortBytes),
            NativeSidecarRouteBootstrapNoopProgress{});
    }

    template<class Worker, class ProgressCallback>
    inline NativeSidecarRouteBootstrapReport RunNativeSidecarRouteBootstrapWithProgress(
        Worker& worker, NativeSidecarRouteRequest request,
        HANDLE cancelEvent, ProgressCallback&& progressCallback)
    {
        return RunNativeSidecarRouteBootstrapCore(worker, std::move(request), cancelEvent,
            [](std::array<uint8_t, 2>& bytes) noexcept
            {
                return BCryptGenRandom(nullptr, bytes.data(),
                    static_cast<ULONG>(bytes.size()),
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
            }, std::forward<ProgressCallback>(progressCallback));
    }

    template<class Worker>
    inline NativeSidecarRouteBootstrapReport RunNativeSidecarRouteBootstrap(
        Worker& worker, NativeSidecarRouteRequest request,
        HANDLE cancelEvent = nullptr)
    {
        return RunNativeSidecarRouteBootstrapWithProgress(worker,
            std::move(request), cancelEvent,
            NativeSidecarRouteBootstrapNoopProgress{});
    }
}
