#pragma once
#include "NativeCallbackSystemInfoProbe.h"

namespace OpenSidecar
{
    inline bool TestNativeCallbackSystemInfoObservation()
    {
        struct Event
        {
            uint8_t FrameTag = 0;
            RapportEventEnvelope Envelope;
        };
        struct Session
        {
            enum class State { Verified, WaitingRapport, RapportResponseReceived, Failed };
            State Current = State::Verified;
            bool IsRdLink = false;
            size_t Requests = 0;
            unsigned Reads = 0;
            std::vector<Event> Events;
            State CurrentState() const { return Current; }
            uint32_t ExpectedNextRapportXid() const { return 1; }
            bool LinkPeerClosed() const { return false; }
            bool RapportErrorCodePresent() const { return false; }
            bool CanQueueRapportEvent() const { return Current == State::RapportResponseReceived; }
            bool SendSidecarRelayOpen(uint32_t& channel, uint8_t, std::vector<uint8_t>& output)
            {
                if (!IsRdLink || !CanQueueRapportEvent()) return false;
                channel = 1; output = { 10 }; return true;
            }
            bool SendSidecarRelayPacket(const RapportOpackValue&, const std::vector<uint8_t>&,
                uint8_t, std::vector<uint8_t>& output)
            { output = { 11 }; return IsRdLink; }
            bool BeginDiagnosticCallbackSystemInfo(uint32_t xid, std::string_view name,
                std::vector<uint8_t>& output)
            {
                if (xid != 1 || name.empty()) return false;
                Current = State::WaitingRapport; output = { 9 }; return true;
            }
            bool BeginRdlinkSystemInfo(uint32_t xid, std::string_view name,
                std::string_view, std::vector<uint8_t>& output)
            {
                return BeginDiagnosticCallbackSystemInfo(xid, name, output);
            }
            void OutputWriteCompleted() {}
            bool PrepareRetransmission(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool AdvanceAfterWrite(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool ReadCompleted(const uint8_t*, size_t, bool, std::vector<uint8_t>& output)
            {
                output.clear(); ++Reads;
                if (IsRdLink)
                {
                    Current = State::RapportResponseReceived;
                    if (Reads == 2) ++Requests; // separate transfer after the response
                }
                return true;
            }
            size_t PendingRapportRequestCount() const { return Requests; }
            size_t PendingRapportEventCount() const { return Events.size(); }
            const std::vector<Event>& PendingRapportEvents() const { return Events; }
        };
        struct Channel
        {
            unsigned Reads = 0, Writes = 0;
            bool FailRelayWrite = false;
            bool IsOpen() const { return true; }
            bool WriteNtb(const uint8_t*, size_t, DWORD& error)
            {
                ++Writes;
                error = FailRelayWrite && Writes == 2 ? ERROR_WRITE_FAULT : ERROR_SUCCESS;
                return error == ERROR_SUCCESS;
            }
            bool ReadTransfer(DWORD, NcmBulkReadResult& read, DWORD& error)
            {
                if (++Reads > 2) { error = ERROR_OPERATION_ABORTED; return false; }
                read.Bytes = { static_cast<uint8_t>(Reads) };
                read.Status = NcmBulkReadResult::Outcome::Completed;
                error = ERROR_SUCCESS; return true;
            }
        };
        Channel channel;
        Session rdLink, companion;
        rdLink.IsRdLink = true;
        const auto report = RunNativeCallbackSystemInfoProbe(
            channel, rdLink, companion, "Fixture PC", 1000);
        if (report.Status != NativeNcmEstablishedSessionPumpReport::Result::IoFailure ||
            report.Win32Error != ERROR_OPERATION_ABORTED || !report.InitialApplicationOutputSent ||
            report.InputTransferCount != 2 || report.SessionAPendingRapportRequests != 1 ||
            rdLink.Reads != 2 || companion.Reads != 2 || channel.Writes != 1)
            return false;
        Channel invalidChannel;
        Channel relayChannel;
        Session relayRdLink, relayCompanion;
        relayRdLink.IsRdLink = true;
        NativeCallbackSystemInfoSocketReport relayReport;
        const auto relayResult = RunNativeCallbackSystemInfoProbe<true>(
            relayChannel, relayRdLink, relayCompanion, "Fixture PC", 1000, &relayReport);
        if (relayResult.Win32Error != ERROR_OPERATION_ABORTED || relayChannel.Writes != 2 ||
            !relayReport.ResponseReceived || !relayReport.RelayOpenSent ||
            relayReport.DisplayServiceAccepted || relayCompanion.Reads != 2)
            return false;
        Channel failedChannel;
        failedChannel.FailRelayWrite = true;
        Session failedRdLink, failedCompanion;
        failedRdLink.IsRdLink = true;
        NativeCallbackSystemInfoSocketReport failedReport;
        const auto failed = RunNativeCallbackSystemInfoProbe<true>(
            failedChannel, failedRdLink, failedCompanion, "Fixture PC", 1000, &failedReport);
        if (failed.Win32Error != ERROR_WRITE_FAULT || failedReport.RelayOpenSent ||
            failedReport.DisplayServiceAccepted || failedReport.IoError != ERROR_WRITE_FAULT)
            return false;
        Session invalidRdLink, invalidCompanion;
        const auto invalid = RunNativeCallbackSystemInfoProbe(
            invalidChannel, invalidRdLink, invalidCompanion, "", 1000);
        return invalid.Status == NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure &&
            !invalid.InitialApplicationOutputSent && invalidChannel.Writes == 0 && invalidChannel.Reads == 0;
    }
}
