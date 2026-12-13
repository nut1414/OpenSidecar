#pragma once

#include "NativeSidecarDeviceHost.h"

#include <algorithm>
#include <new>

namespace OpenSidecar
{
    // A pair being discovered is deliberately a weaker state than an
    // authenticated Companion session or an admitted Sidecar display.
    enum class NativeSidecarHostWaitResult
    {
        PairDiscovered,
        TimedOut,
        Cancelled,
        InvalidArgument,
        WaitFailed
    };

    struct NativeSidecarHostWaitReport final
    {
        NativeSidecarHostWaitResult Result = NativeSidecarHostWaitResult::TimedOut;
        DWORD Win32Error = ERROR_SUCCESS;
        std::wstring ParentInstanceId;
        NativeSidecarDeviceHost::DeviceStatus Device{};
        NativeSidecarDeviceHost::Status Snapshot{};
    };

    // Wait for the host to enumerate a complete, successfully discovered
    // Apple NCM4/NCM5 interface pair. This is useful to interactive clients
    // that start the user-mode host and need an event-like readiness boundary
    // without implementing their own polling loop. It does not mean the worker
    // has completed, Companion Link has authenticated, Sidecar has admitted,
    // or media is ready; callers must inspect Device and use the protocol
    // worker's explicit reports for those later states.
    template<class Host>
    inline NativeSidecarHostWaitReport WaitForNativeSidecarNcmPair(
        const Host& host,
        DWORD timeoutMs,
        HANDLE cancelEvent = nullptr,
        DWORD pollIntervalMs = 100) noexcept
    {
        NativeSidecarHostWaitReport report{};
        if (timeoutMs == INFINITE || pollIntervalMs == 0)
        {
            report.Result = NativeSidecarHostWaitResult::InvalidArgument;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }
        if (cancelEvent && WaitForSingleObject(cancelEvent, 0) == WAIT_FAILED)
        {
            report.Result = NativeSidecarHostWaitResult::InvalidArgument;
            report.Win32Error = GetLastError();
            return report;
        }

        const ULONGLONG started = GetTickCount64();
        for (;;)
        {
            try { host.Query(report.Snapshot); }
            catch (const std::bad_alloc&)
            {
                report.Result = NativeSidecarHostWaitResult::WaitFailed;
                report.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
                return report;
            }
            catch (...)
            {
                report.Result = NativeSidecarHostWaitResult::WaitFailed;
                report.Win32Error = ERROR_GEN_FAILURE;
                return report;
            }
            for (const auto& item : report.Snapshot.Devices)
            {
                if (!item.second.CompletePairPresent ||
                    item.second.DiscoveryError != ERROR_SUCCESS)
                    continue;

                report.Result = NativeSidecarHostWaitResult::PairDiscovered;
                try { report.ParentInstanceId = item.first; }
                catch (...)
                {
                    report.Result = NativeSidecarHostWaitResult::WaitFailed;
                    report.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
                    return report;
                }
                report.Device = item.second;
                report.Win32Error = ERROR_SUCCESS;
                return report;
            }

            const ULONGLONG elapsed = GetTickCount64() - started;
            if (elapsed >= timeoutMs)
            {
                report.Result = NativeSidecarHostWaitResult::TimedOut;
                report.Win32Error = ERROR_TIMEOUT;
                return report;
            }

            const DWORD waitMs = static_cast<DWORD>((std::min)(
                static_cast<ULONGLONG>(pollIntervalMs),
                static_cast<ULONGLONG>(timeoutMs) - elapsed));
            if (cancelEvent)
            {
                const DWORD wait = WaitForSingleObject(cancelEvent, waitMs);
                if (wait == WAIT_OBJECT_0)
                {
                    report.Result = NativeSidecarHostWaitResult::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    return report;
                }
                if (wait != WAIT_TIMEOUT)
                {
                    report.Result = NativeSidecarHostWaitResult::WaitFailed;
                    report.Win32Error = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
                    return report;
                }
            }
            else
            {
                Sleep(waitMs);
            }
        }
    }
}
