#pragma once

namespace OpenSidecar
{
    // The native probe must not report success for an authenticated control
    // session when a requested media runtime failed to initialize or run.
    // This is only process-outcome accounting; it does not claim admission or
    // displayed video.
    inline bool IsNativeRdLinkRunSuccessful(
        bool authenticated,
        bool streamStartRequested,
        bool streamStartValid,
        bool mediaRouteValid,
        bool mediaRuntimeRequested,
        bool mediaRuntimeReady,
        bool mediaBridgeSucceeded) noexcept
    {
        if (!authenticated) return false;
        if (!streamStartRequested) return true;
        if (!streamStartValid || !mediaRouteValid) return false;
        if (!mediaRuntimeRequested) return true;
        return mediaRuntimeReady && mediaBridgeSucceeded;
    }
}
