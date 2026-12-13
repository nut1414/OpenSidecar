#pragma once

#include "AvcAccessUnitIpc.h"
#include "AvcAccessUnitNamedPipe.h"
#include "NativeSidecarAvcNcmSession.h"

#include <string>
#include <utility>
#include <limits>

namespace OpenSidecar
{
    namespace NativeSidecarAvcIpcDetail
    {
        enum class AcceptFailureAction
        {
            Retry,
            Return
        };

        inline bool IsPipeDisconnect(HRESULT hr) noexcept
        {
            if (hr == S_FALSE) return true;
            if (HRESULT_FACILITY(hr) != FACILITY_WIN32) return false;
            const DWORD error = HRESULT_CODE(hr);
            return error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF ||
                error == ERROR_PIPE_NOT_CONNECTED || error == ERROR_NO_DATA;
        }

        inline bool IsStopRequested(HANDLE stopEvent) noexcept
        {
            return stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0;
        }

        inline HRESULT StopResultIfRequested(HANDLE stopEvent, HRESULT operationResult) noexcept
        {
            if (!IsStopRequested(stopEvent)) return operationResult;
            // CancelSynchronousIo reports ERROR_OPERATION_ABORTED to a blocked
            // synchronous pipe operation. Surface a stable cooperative-stop
            // result to session owners instead of treating it as a transport fault.
            return HRESULT_FROM_WIN32(ERROR_CANCELLED);
        }

        // A client rejected by the server-side identity gate is an expected
        // transient pipe occupant. Keep the authenticated media session alive
        // and create a fresh pipe instance for the next client.
        inline AcceptFailureAction DecideAcceptFailure(
            HRESULT hr, bool rejectedClient) noexcept
        {
            return rejectedClient || IsPipeDisconnect(hr)
                ? AcceptFailureAction::Retry
                : AcceptFailureAction::Return;
        }
    }

    struct NativeSidecarAvcIpcPumpStats
    {
        uint64_t AccessUnitsSent = 0;
        uint64_t IdrAccessUnitsSent = 0;
        uint64_t BytesSent = 0;
        uint64_t LastSequence = 0;
        int64_t LastTimeHns = 0;
        bool HasLastSequence = false;
    };

    // Reads one framed encoder output at a time and forwards it to an already
    // authenticated/initialized Sidecar media session. The byte-stream handle
    // is borrowed; pipe ACL, process identity, cancellation, and lifetime are
    // the caller's responsibility.
    class NativeSidecarAvcIpcPump final
    {
    public:
        NativeSidecarAvcIpcPump(HANDLE byteStream,
            NativeSidecarAvcNcmSession& mediaSession) noexcept
            : m_Reader(byteStream), m_MediaSession(mediaSession) {}

        NativeSidecarAvcIpcPump(const NativeSidecarAvcIpcPump&) = delete;
        NativeSidecarAvcIpcPump& operator=(const NativeSidecarAvcIpcPump&) = delete;

        // S_OK means one access unit was sent. A clean EOF and expected pipe
        // disconnect errors set pipeDisconnected so the owner can reconnect.
        HRESULT PumpOne(bool* pipeDisconnected = nullptr)
        {
            if (pipeDisconnected) *pipeDisconnected = false;
            if (!m_MediaSession.IsReady() || m_MediaSession.Failed())
                return E_UNEXPECTED;

            AvcAccessUnitIpcRecord record{};
            const HRESULT readHr = m_Reader.Read(record);
            if (readHr != S_OK)
            {
                if (pipeDisconnected && NativeSidecarAvcIpcDetail::IsPipeDisconnect(readHr))
                    *pipeDisconnected = true;
                return readHr;
            }

            const HRESULT sendHr = m_MediaSession.SendAccessUnit(
                record.AnnexB.data(), record.AnnexB.size(), record.TimeHns);
            if (FAILED(sendHr)) return sendHr;

            ++m_Stats.AccessUnitsSent;
            if (record.IsIdr) ++m_Stats.IdrAccessUnitsSent;
            m_Stats.BytesSent += record.AnnexB.size();
            m_Stats.LastSequence = record.Sequence;
            m_Stats.LastTimeHns = record.TimeHns;
            m_Stats.HasLastSequence = true;
            return S_OK;
        }

        const NativeSidecarAvcIpcPumpStats& Stats() const noexcept { return m_Stats; }

    private:
        AvcAccessUnitIpcStreamReader m_Reader;
        NativeSidecarAvcNcmSession& m_MediaSession;
        NativeSidecarAvcIpcPumpStats m_Stats{};
    };

    // Owns the named-pipe-to-media-session lifecycle. Invoke Run on a native
    // session worker only after authenticated negotiation and media-session
    // initialization have completed. A clean EOF or broken pipe reconnects
    // to the same UMDF client endpoint; malformed IPC and media/USB failures
    // remain terminal.
    class NativeSidecarAvcIpcBridge final
    {
    public:
        explicit NativeSidecarAvcIpcBridge(
            NativeSidecarAvcNcmSession& mediaSession,
            std::wstring pipeName = kAvcAccessUnitIpcPipeName)
            : m_MediaSession(mediaSession),
              m_PipeName(std::move(pipeName)) {}

        NativeSidecarAvcIpcBridge(const NativeSidecarAvcIpcBridge&) = delete;
        NativeSidecarAvcIpcBridge& operator=(const NativeSidecarAvcIpcBridge&) = delete;

        // stopEvent is optional to preserve existing callers. A caller stopping
        // a worker blocked in ConnectNamedPipe/ReadFile must signal this event
        // and cancel that worker's synchronous I/O (typically by repeatedly
        // calling CancelSynchronousIo while joining it). Keep the worker HANDLE
        // valid and open until Run returns; this method never retains it.
        HRESULT Run(NativeSidecarAvcIpcPumpStats* finalStats = nullptr,
            HANDLE stopEvent = nullptr)
        {
            if (!m_MediaSession.IsReady() || m_MediaSession.Failed())
                return E_UNEXPECTED;

            NativeSidecarAvcIpcPumpStats totals{};
            for (;;)
            {
                if (NativeSidecarAvcIpcDetail::IsStopRequested(stopEvent))
                    return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                if (!m_MediaSession.IsReady() || m_MediaSession.Failed())
                    return E_UNEXPECTED;

                AvcAccessUnitNamedPipeServer server(m_PipeName.c_str());
                HRESULT hr = server.Create();
                if (FAILED(hr)) return hr;

                if (NativeSidecarAvcIpcDetail::IsStopRequested(stopEvent))
                    return HRESULT_FROM_WIN32(ERROR_CANCELLED);

                bool rejectedClient = false;
                hr = server.AcceptUmdfClient(&rejectedClient);
                if (FAILED(hr))
                {
                    hr = NativeSidecarAvcIpcDetail::StopResultIfRequested(stopEvent, hr);
                    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return hr;
                    if (NativeSidecarAvcIpcDetail::DecideAcceptFailure(hr,
                        rejectedClient) == NativeSidecarAvcIpcDetail::AcceptFailureAction::Retry)
                    {
                        if (stopEvent)
                        {
                            if (WaitForSingleObject(stopEvent, 10) == WAIT_OBJECT_0)
                                return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                        }
                        else Sleep(10);
                        continue;
                    }
                    return hr;
                }

                NativeSidecarAvcIpcPump pump(server.Get(), m_MediaSession);
                bool pipeDisconnected = false;
                do
                {
                    if (NativeSidecarAvcIpcDetail::IsStopRequested(stopEvent))
                    {
                        hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
                        break;
                    }
                    hr = pump.PumpOne(&pipeDisconnected);
                    hr = NativeSidecarAvcIpcDetail::StopResultIfRequested(stopEvent, hr);
                } while (hr == S_OK);

                Accumulate(totals, pump.Stats());
                if (finalStats) *finalStats = totals;
                if (!pipeDisconnected) return hr;
            }
        }

    private:
        static uint64_t SaturatingAdd(uint64_t left, uint64_t right) noexcept
        {
            const uint64_t maximum = (std::numeric_limits<uint64_t>::max)();
            return right > maximum - left ? maximum : left + right;
        }

        static void Accumulate(NativeSidecarAvcIpcPumpStats& total,
            const NativeSidecarAvcIpcPumpStats& current) noexcept
        {
            total.AccessUnitsSent = SaturatingAdd(total.AccessUnitsSent, current.AccessUnitsSent);
            total.IdrAccessUnitsSent = SaturatingAdd(total.IdrAccessUnitsSent, current.IdrAccessUnitsSent);
            total.BytesSent = SaturatingAdd(total.BytesSent, current.BytesSent);
            if (current.HasLastSequence)
            {
                total.LastSequence = current.LastSequence;
                total.LastTimeHns = current.LastTimeHns;
                total.HasLastSequence = true;
            }
        }

        NativeSidecarAvcNcmSession& m_MediaSession;
        std::wstring m_PipeName;
    };
}
