#pragma once

#include "NcmBulkChannel.h"
#include "NativeSidecarCancellation.h"
#include "RapportOpack.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <string>
#include <type_traits>
#include <utility>

namespace OpenSidecar
{
    struct NativeNcmRapportEventSummary final
    {
        uint8_t SessionIndex = 0;
        bool IsSidecarEvent = false;
        uint8_t FrameTag = 0;
        uint8_t BodyKind = 0;
        uint32_t RootCollectionCount = 0;
    };

    struct NativeNcmEstablishedSessionPumpReport
    {
        enum class Result { Stopped, TimedOut, IoFailure, ProtocolFailure, Cancelled }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
        size_t SessionAPendingRapportRequests = 0;
        size_t SessionBPendingRapportRequests = 0;
        size_t SessionAHandledRapportRequests = 0;
        size_t SessionBHandledRapportRequests = 0;
        size_t SessionAPendingRapportEvents = 0;
        size_t SessionBPendingRapportEvents = 0;
        size_t SessionAHandledRapportEvents = 0;
        size_t SessionBHandledRapportEvents = 0;
        // The initial-output callback produced a non-empty application message.
        // This remains true if the subsequent channel write fails, because the
        // caller must treat that send attempt as potentially ambiguous.
        bool InitialApplicationOutputPrepared = false;
        bool InitialApplicationOutputSent = false;
        std::array<NativeNcmRapportEventSummary, 32> PendingEventSummaries{};
        size_t PendingEventSummaryCount = 0;
        size_t PendingEventSummaryOverflowCount = 0;
    };

    inline bool IsNativeNcmEstablishedSessionTransportFailure(
        NativeNcmEstablishedSessionPumpReport::Result status) noexcept
    {
        return status == NativeNcmEstablishedSessionPumpReport::Result::IoFailure ||
            status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
    }

    inline DWORD NativeNcmEstablishedSessionWin32ErrorFromHRESULT(HRESULT hr) noexcept
    {
        if (SUCCEEDED(hr)) return ERROR_SUCCESS;
        return HRESULT_FACILITY(hr) == FACILITY_WIN32
            ? HRESULT_CODE(hr) : ERROR_INVALID_DATA;
    }

    // Both production NCM channel implementations require at least 10 ms for
    // a read timeout. Treat a shorter remaining session budget as expiration
    // instead of passing an invalid timeout to ReadTransfer and misreporting
    // the normal deadline as an I/O failure.
    inline bool TryGetNativeNcmEstablishedSessionReadTimeout(
        ULONGLONG now, ULONGLONG deadline, DWORD& timeoutMs) noexcept
    {
        timeoutMs = 0;
        if (deadline <= now) return false;
        const ULONGLONG remaining = deadline - now;
        if (remaining < 10) return false;
        timeoutMs = static_cast<DWORD>((std::min<ULONGLONG>)(100, remaining));
        return true;
    }

    template<class EventRange>
    inline void CaptureNativeNcmRapportEventSummaries(
        NativeNcmEstablishedSessionPumpReport& report,
        uint8_t sessionIndex, const EventRange& events) noexcept
    {
        for (const auto& event : events)
        {
            if (report.PendingEventSummaryCount >= report.PendingEventSummaries.size())
            {
                ++report.PendingEventSummaryOverflowCount;
                continue;
            }

            NativeNcmRapportEventSummary summary{};
            summary.SessionIndex = sessionIndex;
            summary.IsSidecarEvent = event.Envelope.EventId == "com.apple.sidecar";
            summary.FrameTag = event.FrameTag;
            summary.BodyKind = static_cast<uint8_t>(event.Envelope.Body.Kind);
            size_t rootCollectionCount = 0;
            switch (event.Envelope.Body.Kind)
            {
            case RapportOpackValue::Type::Array:
                rootCollectionCount = event.Envelope.Body.Array.size();
                break;
            case RapportOpackValue::Type::Dictionary:
                rootCollectionCount = event.Envelope.Body.Dictionary.size();
                break;
            case RapportOpackValue::Type::IntegerDictionary:
                rootCollectionCount = event.Envelope.Body.IntegerDictionary.size();
                break;
            default:
                break;
            }
            summary.RootCollectionCount = rootCollectionCount > UINT32_MAX
                ? UINT32_MAX : static_cast<uint32_t>(rootCollectionCount);
            report.PendingEventSummaries[report.PendingEventSummaryCount++] = summary;
        }
    }

    struct NativeNcmEstablishedSessionNoRequestHandler {};

    // Keep the moved request outside the large dispatch lambda. MSVC 14.44
    // crashes while optimizing its construction and destruction there.
    template<class Session>
    __declspec(noinline) bool ConsumeMatchingRapportRequest(Session& session,
        uint32_t xid, const std::string& requestId, uint8_t frameTag)
    {
        typename Session::PendingRapportRequest consumed{};
        return session.TakePendingRapportRequest(consumed) &&
            consumed.Envelope.Xid == xid && consumed.Envelope.RequestId == requestId &&
            consumed.FrameTag == frameTag;
    }
    struct NativeNcmEstablishedSessionNoEventHandler {};
    struct NativeNcmEstablishedSessionNoEventPump
    {
        template<class SessionA, class SessionB>
        HRESULT operator()(SessionA&, SessionB&) const noexcept { return S_OK; }
    };

    struct NativeNcmEstablishedSessionNoInitialOutput
    {
        template<class Session>
        HRESULT operator()(Session&, std::vector<uint8_t>& output) const noexcept
        {
            output.clear();
            return S_FALSE;
        }
    };

    // Keep two already-authenticated TCP/Rapport sessions serviced while a
    // separate media worker writes RTP on the same NCM channel. Each TCP flow
    // has its own input reassembler; bulk OUT is serialized by the channel.
    // This pump acknowledges/reassembles Rapport traffic and queues inbound
    // requests on their sessions; application-specific request handling stays
    // with the owner.
    // Optional application dispatch runs only after a session has had a chance
    // to advance its current TCP/Rapport input. Return S_OK after queuing one
    // response in outputNtb, S_FALSE to leave the front request queued, or a
    // failing HRESULT to stop the pump. This preserves the session's serialized
    // AEAD state and prevents a response from being sent while an outbound
    // Rapport request is still awaiting its correlated reply.
    // Optional per-iteration keepalive: returns S_OK with an output NTB to send
    // on session A, S_FALSE to do nothing. Used to refresh the peer's RDLink
    // application-data read timer while media occupies the channel.
    struct NativeNcmEstablishedSessionNoKeepalive
    {
        template<class Session>
        HRESULT operator()(Session&, std::vector<uint8_t>& output) const
        {
            output.clear();
            return S_FALSE;
        }
    };

    template<class Channel, class SessionA, class SessionB, class RequestHandler,
        class EventHandler, class EventPump, class InitialOutputHandler,
        class KeepaliveHandler = NativeNcmEstablishedSessionNoKeepalive>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPumpCore(Channel& channel, SessionA& sessionA,
        SessionB& sessionB, const std::atomic<bool>& stop, DWORD budgetMs,
        RequestHandler&& requestHandler, EventHandler&& eventHandler,
        EventPump&& eventPump, InitialOutputHandler&& initialOutputHandler,
        HANDLE cancelEvent = nullptr,
        KeepaliveHandler&& keepaliveHandler = KeepaliveHandler{})
    {
        using StateA = typename SessionA::State;
        using StateB = typename SessionB::State;
        NativeNcmEstablishedSessionPumpReport report{};
        if (!channel.IsOpen() || budgetMs == 0 || budgetMs > 300000 ||
            sessionA.CurrentState() == StateA::Failed ||
            sessionB.CurrentState() == StateB::Failed)
        {
            report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        ULONGLONG lastA = GetTickCount64();
        ULONGLONG lastB = lastA;
        auto write = [&](auto& session, std::vector<uint8_t>& output,
            ULONGLONG& lastOutput) -> bool
        {
            if (output.empty()) return true;
            if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
            {
                report.Status = IsNativeSidecarCancellationRequested(cancelEvent)
                    ? NativeNcmEstablishedSessionPumpReport::Result::Cancelled
                    : NativeNcmEstablishedSessionPumpReport::Result::IoFailure;
                if (report.Status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled)
                    report.Win32Error = ERROR_CANCELLED;
                return false;
            }
            session.OutputWriteCompleted();
            ++report.OutputNtbCount;
            lastOutput = GetTickCount64();
            output.clear();
            return true;
        };
        auto advance = [&](auto& session, std::vector<uint8_t> output,
            ULONGLONG& lastOutput) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (!write(session, output, lastOutput)) return false;
                if (!session.AdvanceAfterWrite(output)) return false;
                if (output.empty()) return true;
            }
            return false;
        };
        auto recordPendingRequests = [&]()
        {
            report.SessionAPendingRapportRequests = (std::max)(
                report.SessionAPendingRapportRequests,
                sessionA.PendingRapportRequestCount());
            report.SessionBPendingRapportRequests = (std::max)(
                report.SessionBPendingRapportRequests,
                sessionB.PendingRapportRequestCount());
        };
        auto recordPendingEvents = [&]()
        {
            report.SessionAPendingRapportEvents = (std::max)(
                report.SessionAPendingRapportEvents,
                sessionA.PendingRapportEventCount());
            report.SessionBPendingRapportEvents = (std::max)(
                report.SessionBPendingRapportEvents,
                sessionB.PendingRapportEventCount());
        };
        auto capturePendingEvents = [&]() noexcept
        {
            CaptureNativeNcmRapportEventSummaries(
                report, 0, sessionA.PendingRapportEvents());
            CaptureNativeNcmRapportEventSummaries(
                report, 1, sessionB.PendingRapportEvents());
        };
        auto pumpEvents = [&]() -> bool
        {
            const HRESULT hr = eventPump(sessionA, sessionB);
            if (FAILED(hr))
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Win32Error = HRESULT_FACILITY(hr) == FACILITY_WIN32
                    ? HRESULT_CODE(hr) : ERROR_INVALID_DATA;
                return false;
            }
            return true;
        };
        auto dispatchPending = [&](auto& session, ULONGLONG& lastOutput,
            size_t& handledCount) -> bool
        {
            if constexpr (std::is_same_v<std::decay_t<RequestHandler>,
                NativeNcmEstablishedSessionNoRequestHandler>)
            {
                (void)session;
                (void)lastOutput;
                (void)handledCount;
                return true;
            }
            else
            {
                while (session.PendingRapportRequestCount() != 0)
                {
                    using Session = std::remove_reference_t<decltype(session)>;
                    const typename Session::PendingRapportRequest* pending = nullptr;
                    if (!session.PeekPendingRapportRequest(pending) || !pending)
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = ERROR_INVALID_DATA;
                        return false;
                    }
                    const uint32_t pendingXid = pending->Envelope.Xid;
                    const std::string pendingRequestId = pending->Envelope.RequestId;
                    const uint8_t pendingFrameTag = pending->FrameTag;
                    std::vector<uint8_t> responseNtb;
                    const HRESULT hr = requestHandler(session, *pending, responseNtb);
                    if (hr == S_FALSE)
                    {
                        if (!responseNtb.empty())
                        {
                            report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                            report.Win32Error = ERROR_INVALID_DATA;
                            return false;
                        }
                        return true;
                    }
                    if (FAILED(hr) || hr != S_OK || responseNtb.empty())
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = FAILED(hr)
                            ? NativeNcmEstablishedSessionWin32ErrorFromHRESULT(hr)
                            : ERROR_INVALID_DATA;
                        return false;
                    }

                    if (!ConsumeMatchingRapportRequest(session, pendingXid,
                            pendingRequestId, pendingFrameTag))
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = ERROR_INVALID_DATA;
                        return false;
                    }
                    if (!advance(session, std::move(responseNtb), lastOutput))
                    {
                        if (!IsNativeNcmEstablishedSessionTransportFailure(report.Status))
                        {
                            report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                            report.Win32Error = ERROR_INVALID_DATA;
                        }
                        return false;
                    }
                    ++handledCount;
                }
                return true;
            }
        };
        auto dispatchEvents = [&](auto& session, size_t& handledCount) -> bool
        {
            if constexpr (std::is_same_v<std::decay_t<EventHandler>,
                NativeNcmEstablishedSessionNoEventHandler>)
            {
                (void)session;
                (void)handledCount;
                return true;
            }
            else
            {
                size_t eventIndex = 0;
                while (eventIndex < session.PendingRapportEventCount())
                {
                    using Session = std::remove_reference_t<decltype(session)>;
                    const typename Session::PendingRapportEvent* pending = nullptr;
                    if (!session.PeekPendingRapportEventAt(eventIndex, pending) || !pending)
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = ERROR_INVALID_DATA;
                        return false;
                    }
                    const size_t queuedEventCount = session.PendingRapportEventCount();
                    const std::string eventId = pending->Envelope.EventId;
                    const uint8_t frameTag = pending->FrameTag;
                    const HRESULT hr = eventHandler(session, *pending);
                    if (hr == S_FALSE)
                    {
                        const typename Session::PendingRapportEvent* retained = nullptr;
                        if (session.PendingRapportEventCount() != queuedEventCount ||
                            !session.PeekPendingRapportEventAt(eventIndex, retained) || !retained ||
                            retained->Envelope.EventId != eventId || retained->FrameTag != frameTag)
                        {
                            report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                            report.Win32Error = ERROR_INVALID_DATA;
                            return false;
                        }
                        // Preserve relative queue order, but let a selective
                        // protocol consumer reach its event behind entries it
                        // does not own. A later matching event may be handled
                        // before these preserved entries.
                        ++eventIndex;
                        continue;
                    }
                    if (FAILED(hr) || hr != S_OK)
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = FAILED(hr)
                            ? NativeNcmEstablishedSessionWin32ErrorFromHRESULT(hr)
                            : ERROR_INVALID_DATA;
                        return false;
                    }
                    typename Session::PendingRapportEvent consumed{};
                    if (session.PendingRapportEventCount() != queuedEventCount ||
                        !session.TakePendingRapportEventAt(eventIndex, consumed) ||
                        consumed.Envelope.EventId != eventId || consumed.FrameTag != frameTag)
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = ERROR_INVALID_DATA;
                        return false;
                    }
                    ++handledCount;
                }
                return true;
            }
        };

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        if (!pumpEvents())
        {
            capturePendingEvents();
            return report;
        }
        // The event pump can enqueue already-buffered requests/events before
        // the first bulk read. Include that initial queue state in the peak
        // counters just like later post-read snapshots.
        recordPendingRequests();
        recordPendingEvents();
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            capturePendingEvents();
            return report;
        }
        std::vector<uint8_t> initialOutput;
        const HRESULT initialOutputResult = initialOutputHandler(sessionA, initialOutput);
        if (initialOutputResult == S_OK)
        {
            if (initialOutput.empty())
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                capturePendingEvents();
                return report;
            }
            report.InitialApplicationOutputPrepared = true;
            if (!advance(sessionA, std::move(initialOutput), lastA))
            {
                if (!IsNativeNcmEstablishedSessionTransportFailure(report.Status))
                {
                    report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                }
                capturePendingEvents();
                return report;
            }
            report.InitialApplicationOutputSent = true;
        }
        else if (initialOutputResult == S_FALSE)
        {
            if (!initialOutput.empty())
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                capturePendingEvents();
                return report;
            }
        }
        else
        {
            report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
            report.Win32Error = FAILED(initialOutputResult) &&
                HRESULT_FACILITY(initialOutputResult) == FACILITY_WIN32
                ? HRESULT_CODE(initialOutputResult) : ERROR_INVALID_DATA;
            capturePendingEvents();
            return report;
        }
        while (!stop.load(std::memory_order_acquire))
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                capturePendingEvents();
                return report;
            }
            if (sessionA.CurrentState() == StateA::Failed ||
                sessionB.CurrentState() == StateB::Failed)
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_STATE;
                capturePendingEvents();
                return report;
            }
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline)
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::TimedOut;
                report.Win32Error = WAIT_TIMEOUT;
                capturePendingEvents();
                return report;
            }

            auto retransmit = [&](auto& session, ULONGLONG& lastOutput) -> bool
            {
                if (GetTickCount64() - lastOutput < 1000) return true;
                std::vector<uint8_t> retry;
                if (!session.PrepareRetransmission(retry) || retry.empty()) return true;
                return advance(session, std::move(retry), lastOutput);
            };
            if (!retransmit(sessionA, lastA) || !retransmit(sessionB, lastB))
            {
                if (!IsNativeNcmEstablishedSessionTransportFailure(report.Status))
                {
                    report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                }
                capturePendingEvents();
                return report;
            }
            std::vector<uint8_t> keepaliveOutput;
            const HRESULT keepaliveHr = keepaliveHandler(sessionA, keepaliveOutput);
            if (keepaliveHr == S_OK)
            {
                if (keepaliveOutput.empty() ||
                    !advance(sessionA, std::move(keepaliveOutput), lastA))
                {
                    if (!IsNativeNcmEstablishedSessionTransportFailure(report.Status))
                    {
                        report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                        report.Win32Error = ERROR_INVALID_DATA;
                    }
                    capturePendingEvents();
                    return report;
                }
            }
            else if (keepaliveHr != S_FALSE)
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Win32Error = FAILED(keepaliveHr) &&
                    HRESULT_FACILITY(keepaliveHr) == FACILITY_WIN32
                    ? HRESULT_CODE(keepaliveHr) : ERROR_INVALID_DATA;
                capturePendingEvents();
                return report;
            }

            const ULONGLONG readNow = GetTickCount64();
            DWORD timeout = 0;
            if (!TryGetNativeNcmEstablishedSessionReadTimeout(readNow, deadline, timeout))
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::TimedOut;
                report.Win32Error = WAIT_TIMEOUT;
                capturePendingEvents();
                return report;
            }
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeout, read, report.Win32Error))
            {
                report.Status = IsNativeSidecarCancellationRequested(cancelEvent)
                    ? NativeNcmEstablishedSessionPumpReport::Result::Cancelled
                    : NativeNcmEstablishedSessionPumpReport::Result::IoFailure;
                if (report.Status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled)
                    report.Win32Error = ERROR_CANCELLED;
                capturePendingEvents();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            std::vector<uint8_t> outputA, outputB;
            if (!sessionA.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, outputA) ||
                !sessionB.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, outputB))
            {
                report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                capturePendingEvents();
                return report;
            }
            ++report.InputTransferCount;
            if (!advance(sessionA, std::move(outputA), lastA) ||
                !advance(sessionB, std::move(outputB), lastB))
            {
                if (!IsNativeNcmEstablishedSessionTransportFailure(report.Status))
                {
                    report.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                }
                capturePendingEvents();
                return report;
            }
            recordPendingRequests();
            recordPendingEvents();
            if (!pumpEvents() ||
                !dispatchPending(sessionA, lastA, report.SessionAHandledRapportRequests) ||
                !dispatchPending(sessionB, lastB, report.SessionBHandledRapportRequests) ||
                !dispatchEvents(sessionA, report.SessionAHandledRapportEvents) ||
                !dispatchEvents(sessionB, report.SessionBHandledRapportEvents))
            {
                capturePendingEvents();
                return report;
            }
        }

        report.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        capturePendingEvents();
        return report;
    }

    // Additive hook for owners that must selectively move a subset of queued
    // Rapport events into a separate protocol consumer. S_FALSE preserves the
    // event and lets dispatch continue to later queued entries. The hook runs
    // once before the first bulk read and after each read has been advanced by
    // both authenticated sessions.
    template<class Channel, class SessionA, class SessionB, class RequestHandler,
        class EventHandler, class EventPump>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPumpWithEventPump(Channel& channel,
        SessionA& sessionA, SessionB& sessionB, const std::atomic<bool>& stop,
        DWORD budgetMs, RequestHandler&& requestHandler, EventHandler&& eventHandler,
        EventPump&& eventPump, HANDLE cancelEvent = nullptr)
    {
        return RunNativeNcmEstablishedSessionPumpCore(channel, sessionA, sessionB,
            stop, budgetMs, std::forward<RequestHandler>(requestHandler),
            std::forward<EventHandler>(eventHandler),
            std::forward<EventPump>(eventPump),
            NativeNcmEstablishedSessionNoInitialOutput{}, cancelEvent);
    }

    template<class Channel, class SessionA, class SessionB, class RequestHandler,
        class EventHandler, class EventPump, class InitialOutputHandler>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPumpWithInitialOutput(Channel& channel,
        SessionA& sessionA, SessionB& sessionB, const std::atomic<bool>& stop,
        DWORD budgetMs, RequestHandler&& requestHandler,
        EventHandler&& eventHandler, EventPump&& eventPump,
        InitialOutputHandler&& initialOutputHandler,
        HANDLE cancelEvent = nullptr)
    {
        return RunNativeNcmEstablishedSessionPumpCore(channel, sessionA, sessionB,
            stop, budgetMs, std::forward<RequestHandler>(requestHandler),
            std::forward<EventHandler>(eventHandler),
            std::forward<EventPump>(eventPump),
            std::forward<InitialOutputHandler>(initialOutputHandler), cancelEvent);
    }

    template<class Channel, class SessionA, class SessionB, class RequestHandler,
        class EventHandler>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPump(Channel& channel, SessionA& sessionA,
        SessionB& sessionB, const std::atomic<bool>& stop, DWORD budgetMs,
        RequestHandler&& requestHandler, EventHandler&& eventHandler,
        HANDLE cancelEvent = nullptr)
    {
        return RunNativeNcmEstablishedSessionPumpCore(channel, sessionA, sessionB,
            stop, budgetMs, std::forward<RequestHandler>(requestHandler),
            std::forward<EventHandler>(eventHandler),
            NativeNcmEstablishedSessionNoEventPump{},
            NativeNcmEstablishedSessionNoInitialOutput{}, cancelEvent);
    }

    template<class Channel, class SessionA, class SessionB, class RequestHandler>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPump(Channel& channel, SessionA& sessionA,
        SessionB& sessionB, const std::atomic<bool>& stop, DWORD budgetMs,
        RequestHandler&& requestHandler)
    {
        return RunNativeNcmEstablishedSessionPump(channel, sessionA, sessionB,
            stop, budgetMs, std::forward<RequestHandler>(requestHandler),
            NativeNcmEstablishedSessionNoEventHandler{});
    }

    template<class Channel, class SessionA, class SessionB>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPump(Channel& channel, SessionA& sessionA,
        SessionB& sessionB, const std::atomic<bool>& stop, DWORD budgetMs)
    {
        return RunNativeNcmEstablishedSessionPump(channel, sessionA, sessionB,
            stop, budgetMs, NativeNcmEstablishedSessionNoRequestHandler{},
            NativeNcmEstablishedSessionNoEventHandler{});
    }

    // Same pump, plus a throttled keepalive on session A. The handler runs on
    // the pump's thread so the session's AEAD/TCP send state stays serialized.
    template<class Channel, class SessionA, class SessionB, class RequestHandler,
        class KeepaliveHandler>
    inline NativeNcmEstablishedSessionPumpReport
    RunNativeNcmEstablishedSessionPumpWithKeepalive(Channel& channel,
        SessionA& sessionA, SessionB& sessionB, const std::atomic<bool>& stop,
        DWORD budgetMs, RequestHandler&& requestHandler,
        KeepaliveHandler&& keepaliveHandler)
    {
        return RunNativeNcmEstablishedSessionPumpCore(channel, sessionA, sessionB,
            stop, budgetMs, std::forward<RequestHandler>(requestHandler),
            NativeNcmEstablishedSessionNoEventHandler{},
            NativeNcmEstablishedSessionNoEventPump{},
            NativeNcmEstablishedSessionNoInitialOutput{},
            nullptr, std::forward<KeepaliveHandler>(keepaliveHandler));
    }
}
