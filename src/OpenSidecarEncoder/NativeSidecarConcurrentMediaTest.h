#pragma once
#include "NativeSidecarConcurrentMedia.h"
#include "NcmNtb16.h"

namespace OpenSidecar
{
    inline bool TestNativeSidecarConcurrentMedia()
    {
        NcmNtb16Limits limits{};
        limits.MaxSize = 4096; limits.Divisor = 4; limits.Alignment = 4;
        limits.MaxDatagrams = 16;
        NcmNtb16OutputSequencer sequencer(0xFFFE);
        std::atomic<bool> mediaStarted{ false };
        uint16_t expected = 0xFFFE;
        size_t mediaWrites = 0, controlWrites = 0;
        bool valid = true;
        auto write = [&](uint8_t producer)
        {
            std::vector<uint8_t> block;
            std::vector<uint8_t> frame(60, producer);
            if (!EncodeNcmNtb16({ frame }, limits, 7, block)) return false;
            return sequencer.Write(block.data(), block.size(), limits,
                [&](uint8_t* bytes, size_t size)
                {
                    NcmNtb16DecodedBlock decoded{};
                    if (!DecodeNcmNtb16(bytes, size, limits, false, decoded) ||
                        decoded.Sequence != expected++ || decoded.Frames.size() != 1 ||
                        decoded.Frames[0] != frame) valid = false;
                    if (producer == 1) ++mediaWrites; else ++controlWrites;
                    SwitchToThread();
                    return true;
                }) == NcmNtb16OutputSequencer::Result::Written;
        };
        const auto concurrent = RunNativeSidecarConcurrentMedia(
            [&]() -> HRESULT
            {
                mediaStarted.store(true);
                for (int i = 0; i < 128; ++i) if (!write(1)) return E_FAIL;
                return S_OK;
            },
            [&](const std::atomic<bool>& finished)
            {
                while (!mediaStarted.load()) SwitchToThread();
                NativeNcmEstablishedSessionPumpReport r{};
                r.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
                for (int i = 0; i < 128; ++i) if (!write(2)) r.Win32Error = ERROR_WRITE_FAULT;
                while (!finished.load()) SwitchToThread();
                return r;
            }, []() {});
        if (concurrent.Result != S_OK || !concurrent.MediaThreadJoined || !valid ||
            mediaWrites != 128 || controlWrites != 128 || sequencer.NextSequence() != 254)
            return false;

        // A bulk/control error must cancel a blocked encoder read and retain
        // its original error rather than replacing it with IPC cancellation.
        HANDLE pipeRead = nullptr, pipeWrite = nullptr;
        if (!CreatePipe(&pipeRead, &pipeWrite, nullptr, 0)) return false;
        std::atomic<bool> reading{ false }, stopRequested{ false };
        const auto failed = RunNativeSidecarConcurrentMedia(
            [&]() -> HRESULT
            {
                reading.store(true);
                uint8_t byte = 0; DWORD count = 0;
                if (ReadFile(pipeRead, &byte, 1, &count, nullptr)) return E_UNEXPECTED;
                return HRESULT_FROM_WIN32(GetLastError());
            },
            [&](const std::atomic<bool>&)
            {
                while (!reading.load()) SwitchToThread();
                NativeNcmEstablishedSessionPumpReport r{};
                r.Status = NativeNcmEstablishedSessionPumpReport::Result::IoFailure;
                r.Win32Error = ERROR_WRITE_FAULT;
                return r;
            }, [&]() { stopRequested.store(true); });
        CloseHandle(pipeRead); CloseHandle(pipeWrite);
        if (!failed.MediaThreadJoined || !stopRequested.load() ||
            failed.Result != HRESULT_FROM_WIN32(ERROR_WRITE_FAULT) ||
            failed.MediaResult != HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED)) return false;

        const auto mediaError = RunNativeSidecarConcurrentMedia(
            []() -> HRESULT { return E_ABORT; },
            [](const std::atomic<bool>& finished)
            {
                while (!finished.load()) SwitchToThread();
                NativeNcmEstablishedSessionPumpReport r{};
                r.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
                return r;
            }, []() {});
        if (!mediaError.MediaThreadJoined || mediaError.Result != E_ABORT) return false;

        // Cancellation is reported independently from a clean media exit.
        const auto cancelled = RunNativeSidecarConcurrentMedia(
            []() -> HRESULT { return S_OK; },
            [](const std::atomic<bool>&)
            {
                NativeNcmEstablishedSessionPumpReport r{};
                r.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                r.Win32Error = ERROR_CANCELLED;
                return r;
            }, []() {});
        if (!cancelled.MediaThreadJoined || cancelled.Result != HRESULT_FROM_WIN32(ERROR_CANCELLED))
            return false;
        const auto thrown = RunNativeSidecarConcurrentMedia(
            []() -> HRESULT { return S_OK; },
            [](const std::atomic<bool>&) -> NativeNcmEstablishedSessionPumpReport { throw 1; },
            []() {});
        if (!thrown.MediaThreadJoined || thrown.Result != HRESULT_FROM_WIN32(ERROR_UNHANDLED_EXCEPTION))
            return false;

        // A failed write does not advance the interface-wide sequence.
        std::vector<uint8_t> block;
        if (!EncodeNcmNtb16({ std::vector<uint8_t>(60, 3) }, limits, 0, block)) return false;
        const auto before = sequencer.NextSequence();
        return sequencer.Write(block.data(), block.size(), limits,
            [](uint8_t*, size_t) { return false; }) == NcmNtb16OutputSequencer::Result::WriteFailed &&
            sequencer.NextSequence() == before;
    }
}
