#pragma once

#include <windows.h>
#include <chrono>

namespace OpenSidecar
{
    // Short sleeps can round up to a full scheduler tick on an occluded host.
    // Each media thread needs its own timer so waits cannot cancel each other.
    inline void WaitForMediaInterval(std::chrono::microseconds delay) noexcept
    {
        if (delay.count() <= 0) return;
        struct Timer
        {
            HANDLE handle = CreateWaitableTimerExW(nullptr, nullptr,
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_MODIFY_STATE | SYNCHRONIZE);
            ~Timer() { if (handle) CloseHandle(handle); }
        };
        static thread_local Timer timer;
        LARGE_INTEGER due{};
        due.QuadPart = -10LL * delay.count();
        if (!timer.handle || !SetWaitableTimer(timer.handle, &due, 0, nullptr, nullptr, FALSE) ||
            WaitForSingleObject(timer.handle, INFINITE) != WAIT_OBJECT_0)
            Sleep(static_cast<DWORD>((delay.count() + 999) / 1000));
    }
}
