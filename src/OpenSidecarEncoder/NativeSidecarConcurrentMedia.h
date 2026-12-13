#pragma once

#include "NativeNcmEstablishedSessionPump.h"
#include <thread>

namespace OpenSidecar
{
    struct NativeSidecarConcurrentMediaReport final
    {
        HRESULT Result = E_UNEXPECTED;
        HRESULT MediaResult = E_UNEXPECTED;
        NativeNcmEstablishedSessionPumpReport Control{};
        bool MediaThreadJoined = false;
    };

    // Control owns bulk IN and Rapport objects on the caller thread. Media
    // owns only the encoder pipe and its RTP pipeline. Both must write through
    // a channel with an interface-wide NcmNtb16OutputSequencer. The caller must
    // keep the channel/runtime alive through return; neither callback may close it.
    template<class MediaRun, class ControlRun, class StopMedia>
    NativeSidecarConcurrentMediaReport RunNativeSidecarConcurrentMedia(
        MediaRun&& mediaRun, ControlRun&& controlRun, StopMedia&& stopMedia) noexcept
    {
        NativeSidecarConcurrentMediaReport report{};
        std::atomic<bool> mediaFinished{ false };
        std::thread media;
        try
        {
            media = std::thread([&]()
            {
                try { report.MediaResult = mediaRun(); }
                catch (...) { report.MediaResult = E_FAIL; }
                mediaFinished.store(true, std::memory_order_release);
            });
        }
        catch (...) { report.Result = E_OUTOFMEMORY; return report; }

        try { report.Control = controlRun(mediaFinished); }
        catch (...)
        {
            report.Control.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
            report.Control.Win32Error = ERROR_UNHANDLED_EXCEPTION;
        }

        // Signal first, then repeatedly cancel synchronous IPC I/O. A single
        // CancelSynchronousIo can miss the interval immediately before ReadFile.
        // Never detach: runtime/keys/channel must outlive the media thread.
        try { stopMedia(); } catch (...) {}
        HANDLE worker = reinterpret_cast<HANDLE>(media.native_handle());
        while (!mediaFinished.load(std::memory_order_acquire))
        {
            (void)CancelSynchronousIo(worker);
            if (WaitForSingleObject(worker, 100) == WAIT_OBJECT_0) break;
        }
        media.join();
        report.MediaThreadJoined = true;
        const auto status = report.Control.Status;
        if (status != NativeNcmEstablishedSessionPumpReport::Result::Stopped || report.Control.Win32Error)
        {
            DWORD error = report.Control.Win32Error;
            if (!error)
                error = status == NativeNcmEstablishedSessionPumpReport::Result::TimedOut ? WAIT_TIMEOUT :
                    status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled ? ERROR_CANCELLED : ERROR_INVALID_DATA;
            report.Result = HRESULT_FROM_WIN32(error);
        }
        else report.Result = report.MediaResult;
        return report;
    }
}
