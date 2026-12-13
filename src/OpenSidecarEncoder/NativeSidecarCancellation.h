#pragma once

#include <Windows.h>

namespace OpenSidecar
{
    // Borrowed cancellation event for synchronous protocol pumps. Fail closed
    // if the owner invalidates the event before the pump returns.
    inline bool IsNativeSidecarCancellationRequested(HANDLE cancelEvent) noexcept
    {
        if (!cancelEvent) return false;
        return WaitForSingleObject(cancelEvent, 0) != WAIT_TIMEOUT;
    }
}
