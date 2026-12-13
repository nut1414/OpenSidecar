#pragma once
#include "NativeCallbackSystemInfoSocketProbe.h"

namespace OpenSidecar
{
    inline bool TestNativeCallbackSystemInfoSocketObservation()
    {
        struct Session
        {
            enum class State { Verified, WaitingRapport, RapportResponseReceived, Failed };
            struct PendingRapportRequest { RapportRequestEnvelope Envelope; } Pending;
            State Current = State::Verified;
            bool Allow = true, Closed = false, Reject = false, DuplicateType = false;
            unsigned Reads = 0;
            size_t Requests = 0;
            State CurrentState() const { return Current; }
            uint32_t ExpectedNextRapportXid() const { return 1; }
            bool BeginDiagnosticCallbackSystemInfo(uint32_t xid, std::string_view,
                std::vector<uint8_t>& output)
            {
                if (!Allow || xid != 1) return false;
                Current = State::WaitingRapport; output = { 1 }; return true;
            }
            void OutputWriteCompleted() {}
            bool AdvanceAfterWrite(std::vector<uint8_t>& output)
            { output.clear(); return Current != State::Failed; }
            bool ReadCompleted(const uint8_t*, size_t, bool closed, std::vector<uint8_t>& output)
            {
                output.clear(); Closed = closed; ++Reads;
                if (Reads == 2) Current = Reject ? State::Failed : State::RapportResponseReceived;
                if (Reads == 3)
                {
                    Requests = 1; Pending.Envelope.RequestId = "_streamStart";
                    Pending.Envelope.Body = RapportOpackValue::Map({
                        {"_streamType", RapportOpackValue::UInt(2)},
                        {"_streamID", RapportOpackValue::String("AVCVideoStream")},
                        {"_streamKey", RapportOpackValue::Data(std::vector<uint8_t>(32, 99))}});
                    if (DuplicateType) Pending.Envelope.Body.Dictionary.emplace_back("_streamType", RapportOpackValue::UInt(1));
                }
                return true;
            }
            bool LinkPeerClosed() const { return Closed; }
            bool RapportErrorCodePresent() const { return Reject && Reads >= 2; }
            uint64_t RapportErrorCode() const { return RapportErrorCodePresent() ? 13 : 0; }
            size_t PendingRapportRequestCount() const { return Requests; }
            size_t PendingRapportEventCount() const { return 0; }
            bool PeekPendingRapportRequest(const PendingRapportRequest*& value) const
            { value = Requests ? &Pending : nullptr; return value != nullptr; }
        };
        struct Channel
        {
            unsigned Reads = 0, Writes = 0;
            bool FailWrite = false, FailRead = false, Close = false;
            bool WriteNtb(const uint8_t*, size_t, DWORD& error)
            { ++Writes; error = FailWrite ? ERROR_WRITE_FAULT : ERROR_SUCCESS; return !FailWrite; }
            bool ReadTransfer(DWORD, NcmBulkReadResult& read, DWORD& error)
            {
                ++Reads;
                if (FailRead && Reads == 4) { error = ERROR_READ_FAULT; return false; }
                read = NcmBulkReadResult{}; error = ERROR_SUCCESS;
                if (Reads <= 3) read.Bytes = { 1 };
                else if (Close) read.ShortPacket = true;
                else read.Status = NcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
        };
        const auto run = [](Channel& channel, Session& session)
        {
            ULONGLONG time = 0;
            return RunNativeCallbackSystemInfoSocketProbe(channel, session, "Fixture PC", 100,
                [&]() { time += 5; return time; });
        };
        Channel channel; Session session;
        const auto good = run(channel, session);
        if (!good.ObservationOkay() || session.Reads != 3 || channel.Writes != 1 ||
            good.PendingRequests != 1 || std::string_view(good.FirstRequestKind) != "stream_start" ||
            good.FirstStreamType != 2 || !good.FirstStreamIsAvc) return false;
        Channel deniedChannel; Session denied; denied.Allow = false;
        const auto deniedResult = run(deniedChannel, denied);
        if (!deniedResult.ProtocolFailure || deniedResult.RequestSent || deniedChannel.Writes || deniedChannel.Reads) return false;
        Channel writeChannel; Session writeSession; writeChannel.FailWrite = true;
        const auto writeResult = run(writeChannel, writeSession);
        if (writeResult.RequestSent || !writeResult.OutputPrepared || writeResult.IoError != ERROR_WRITE_FAULT || writeChannel.Reads) return false;
        Channel readChannel; Session readSession; readChannel.FailRead = true;
        const auto readResult = run(readChannel, readSession);
        if (readResult.ObservationOkay() || !readResult.ResponseReceived || readResult.IoError != ERROR_READ_FAULT) return false;
        Channel closedChannel; Session closedSession; closedChannel.Close = true;
        const auto closedResult = run(closedChannel, closedSession);
        if (closedResult.ObservationOkay() || !closedResult.ResponseReceived || !closedResult.PeerClosed) return false;
        Channel rejectChannel; Session rejectSession; rejectSession.Reject = true;
        const auto rejected = run(rejectChannel, rejectSession);
        if (rejected.ObservationOkay() || !rejected.PeerErrorPresent || rejected.PeerErrorCode != 13 || rejectChannel.Reads != 2) return false;
        Channel duplicateChannel; Session duplicate; duplicate.DuplicateType = true;
        const auto duplicateResult = run(duplicateChannel, duplicate);
        return duplicateResult.FirstStreamType == 0 && duplicateResult.ResponseReceived;
    }
}
