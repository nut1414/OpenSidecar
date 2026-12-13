#pragma once

#include "NativeSidecarDeviceWorker.h"

namespace OpenSidecar
{
    inline constexpr unsigned int NativeSidecarRouteWatchAttemptsPerCycle = 3;

    inline constexpr DWORD NativeSidecarRouteWatchBackoffMs(
        unsigned int completedAttempt) noexcept
    {
        return completedAttempt == 1 ? 500 : completedAttempt == 2 ? 1000 : 2000;
    }

    // Keep the attachment worker alive after a bounded set of retries, while
    // restarting each recovery cycle with the shortest delay. The delay stays
    // capped and the caller exits only on cancellation or a non-retryable
    // failure.
    inline constexpr unsigned int NextNativeSidecarRouteWatchAttempt(
        unsigned int completedAttempt) noexcept
    {
        return completedAttempt >= NativeSidecarRouteWatchAttemptsPerCycle
            ? 1 : completedAttempt + 1;
    }

    // Route-watch retries are deliberately narrow. Only timeout and low-level
    // transport I/O errors from route setup or the established-route pump are
    // eligible;
    // admission/authentication, configuration, protocol-integrity, and local
    // setup errors must terminate the attachment attempt.
    inline bool IsRetryableNativeSidecarRouteWatchFailure(
        NativeSidecarDeviceWorker::Stage lastStage, DWORD error) noexcept
    {
        using Stage = NativeSidecarDeviceWorker::Stage;
        const bool continuationStage = lastStage == Stage::RdLinkDiscovery ||
            lastStage == Stage::CompanionAdmission ||
            lastStage == Stage::RapportControl || lastStage == Stage::RdLinkRoute ||
            lastStage == Stage::RouteVerified;
        if (!continuationStage) return false;

        // A discovery window can end before the RDLink advertisement/neighbor
        // exchange is visible. The worker reports that as ERROR_NOT_FOUND; it
        // is retryable only at discovery, never for later protocol stages.
        if (lastStage == Stage::RdLinkDiscovery && error == ERROR_NOT_FOUND)
            return true;

        return error == WAIT_TIMEOUT || error == ERROR_TIMEOUT ||
            error == ERROR_SEM_TIMEOUT || error == ERROR_READ_FAULT ||
            error == ERROR_WRITE_FAULT;
    }
}
