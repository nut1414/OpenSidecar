#pragma once
#include "NcmBulkChannel.h"
#include "RapportOpack.h"
#include "Suite5RtpTransform.h"
#include <algorithm>
#include <string_view>
#include <vector>

namespace OpenSidecar
{
    struct NativeCallbackSystemInfoSocketReport
    {
        bool OutputPrepared = false;
        bool RequestSent = false;
        bool ResponseReceived = false;
        bool BudgetExpired = false;
        bool ProtocolFailure = false;
        bool PeerClosed = false;
        bool PeerErrorPresent = false;
        uint64_t PeerErrorCode = 0;
        DWORD IoError = ERROR_SUCCESS;
        size_t PendingRequests = 0;
        size_t PendingEvents = 0;
        const char* FirstRequestKind = "none";
        uint8_t FirstStreamType = 0;
        bool FirstStreamIsAvc = false;
        size_t OutputPacketCount = 0;
        bool RelayOpenSent = false;
        bool DisplayRequestSent = false;
        bool DdispSent = false;
        bool DisplayServiceAccepted = false;
        bool RelayPeerClosed = false;
        bool RelayPeerErrorPresent = false;
        uint64_t RelayPeerErrorCode = 0;
        size_t MatchingRelayPackets = 0;
        bool DisplayInitSent = false;
        size_t DisplayInitPacketsSent = 0;
        bool AvcAnswerCorrelated = false;
        size_t AvcAnswerBytes = 0;
        // Raw correlated iPad AVC answer payload, retained for offline analysis
        // of the negotiated media parameters (e.g. SRTP media key source).
        std::vector<uint8_t> AvcAnswerBlob;
        size_t CompletedTransferGroups = 0;
        uint32_t LastTransferInitialType = 0;
        size_t LastTransferItemCount = 0;
        size_t LastTransferFirstItemBytes = 0;
        HRESULT LastAvcAnswerHr = S_OK;
        CallerSuppliedSidecarSessionId MediaSessionId{};
        bool HasMediaSessionId = false;
        bool DisplayStartSent = false;
        // SidecarCore display request id, needed by the media window to send
        // the post-configuration `vdisp` transfer the Mac emits after the
        // virtual display is configured.
        uint32_t DisplayRequestId = 0;
        uint64_t AnswerWidth = 0;
        uint64_t AnswerHeight = 0;
        uint64_t AnswerScale = 0;
        uint64_t StartWidth = 0;
        uint64_t StartHeight = 0;
        // Optional geometry override used by the native 1:1 virtual-display
        // mode; zero keeps the SidecarCore answer geometry.
        uint64_t StartWidthOverride = 0;
        uint64_t StartHeightOverride = 0;
        uint64_t StartScaleOverride = 0;
        DWORD FollowupError = ERROR_SUCCESS;
        HRESULT RelayHr = S_OK;
        uint8_t RelayPhase = 0;
        bool ObservationOkay() const
        {
            return RequestSent && ResponseReceived && BudgetExpired && !ProtocolFailure &&
                !PeerClosed && !PeerErrorPresent && IoError == ERROR_SUCCESS;
        }
    };

    struct NativeCallbackSystemInfoSocketNoFollowup
    {
        template<class Session>
        HRESULT operator()(Session&, NativeCallbackSystemInfoSocketReport&,
            std::vector<uint8_t>& output, ULONGLONG) const
        { output.clear(); return S_FALSE; }
    };

    // Same verified session and AEAD counters as Pair-Verify. No stream-start
    // request, synthetic application response or identity-proof fallback.
    template<class Channel, class Session, class Clock,
        class Followup = NativeCallbackSystemInfoSocketNoFollowup>
    NativeCallbackSystemInfoSocketReport RunNativeCallbackSystemInfoSocketProbe(
        Channel& channel, Session& session, std::string_view localName, DWORD budgetMs, Clock&& clock,
        Followup&& followup = {})
    {
        NativeCallbackSystemInfoSocketReport report;
        if (!budgetMs || budgetMs > 300000) { report.IoError = ERROR_INVALID_PARAMETER; return report; }
        const auto deadline = clock() + budgetMs;
        const auto capture = [&]()
        {
            if (session.CurrentState() == Session::State::RapportResponseReceived) report.ResponseReceived = true;
            report.PeerClosed = session.LinkPeerClosed();
            report.PeerErrorPresent = session.RapportErrorCodePresent();
            report.PeerErrorCode = session.RapportErrorCode();
            report.PendingRequests = session.PendingRapportRequestCount();
            report.PendingEvents = session.PendingRapportEventCount();
            const typename Session::PendingRapportRequest* pending = nullptr;
            if (session.PeekPendingRapportRequest(pending) && pending)
            {
                const auto& id = pending->Envelope.RequestId;
                report.FirstRequestKind = id == "_streamStart" ? "stream_start" :
                    id == "_systemInfo" ? "system_info" : id == "_sessionStart" ? "session_start" : "other";
                if (id == "_streamStart" && pending->Envelope.Body.Kind == RapportOpackValue::Type::Dictionary)
                {
                    unsigned types = 0, ids = 0;
                    for (const auto& entry : pending->Envelope.Body.Dictionary)
                    {
                        if (entry.first == "_streamType")
                        {
                            ++types;
                            if (entry.second.Kind == RapportOpackValue::Type::UnsignedInteger &&
                                entry.second.Integer >= 1 && entry.second.Integer <= 3)
                                report.FirstStreamType = static_cast<uint8_t>(entry.second.Integer);
                        }
                        if (entry.first == "_streamID")
                        {
                            ++ids;
                            report.FirstStreamIsAvc = entry.second.Kind == RapportOpackValue::Type::String &&
                                entry.second.Text == "AVCVideoStream";
                        }
                    }
                    if (types != 1) report.FirstStreamType = 0;
                    if (ids != 1) report.FirstStreamIsAvc = false;
                }
            }
        };
        const auto advance = [&](std::vector<uint8_t> output) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (!output.empty())
                {
                    if (!channel.WriteNtb(output.data(), output.size(), report.IoError)) return false;
                    ++report.OutputPacketCount;
                    if (report.OutputPrepared) report.RequestSent = true;
                    session.OutputWriteCompleted();
                }
                output.clear();
                if (!session.AdvanceAfterWrite(output)) { report.ProtocolFailure = true; capture(); return false; }
                capture();
                if (session.CurrentState() == Session::State::Failed) { report.ProtocolFailure = true; return false; }
                if (report.PeerClosed || report.PeerErrorPresent) return false;
                if (output.empty()) return true;
            }
            report.ProtocolFailure = true; return false;
        };
        std::vector<uint8_t> initial;
        if (!session.BeginDiagnosticCallbackSystemInfo(session.ExpectedNextRapportXid(), localName, initial) || initial.empty())
        { report.ProtocolFailure = true; capture(); return report; }
        report.OutputPrepared = true;
        if (!advance(std::move(initial))) return report;
        while (true)
        {
            const auto now = clock();
            if (now >= deadline || deadline-now < 10) { report.BudgetExpired = true; break; }
            std::vector<uint8_t> followupOutput;
            const HRESULT next = followup(session, report, followupOutput, now);
            if (FAILED(next) || (next == S_OK && followupOutput.empty()) ||
                (next != S_OK && !followupOutput.empty()))
            { report.FollowupError = static_cast<DWORD>(FAILED(next) ? next : E_UNEXPECTED); report.ProtocolFailure = true; break; }
            if (next == S_OK && !advance(std::move(followupOutput))) break;
            NcmBulkReadResult read;
            if (!channel.ReadTransfer(static_cast<DWORD>((std::min<ULONGLONG>)(100, deadline-now)), read, report.IoError))
                break;
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<uint8_t> output;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, output))
            { report.ProtocolFailure = true; capture(); break; }
            if (!advance(std::move(output))) break;
        }
        capture();
        return report;
    }
}
