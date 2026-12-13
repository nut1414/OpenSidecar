#pragma once
#include "NativeSidecarRelayDisplaySocketProbe.h"

namespace OpenSidecar
{
    inline bool TestNativeSidecarRelayDisplaySocketProbe()
    {
        struct Session
        {
            bool Allowed = true;
            unsigned OpenCalls = 0, DisplayCalls = 0;
            RapportOpackValue Display;
            std::vector<SidecarRelayPendingEvent> Events;
            bool CanQueueRapportEvent() const { return Allowed; }
            const std::vector<SidecarRelayPendingEvent>& PendingRapportEvents() const { return Events; }
            bool SendSidecarRelayOpen(uint32_t& channel, uint8_t tag, std::vector<uint8_t>& output)
            {
                if (!Allowed || tag != 0x08) return false;
                ++OpenCalls; channel = 17; output = { 2 }; return true;
            }
            bool SendSidecarRelayPacket(const RapportOpackValue&,
                const std::optional<std::vector<uint8_t>>& data, uint8_t tag, std::vector<uint8_t>& output)
            {
                if (!Allowed || tag != 0x08 || !data ||
                    FAILED(DecodeRapportOpack(data->data(), data->size(), Display))) return false;
                ++DisplayCalls; output = { 3 }; return true;
            }
        };
        const auto packet = [](uint32_t channel, uint32_t type,
            const std::optional<RapportOpackValue>& message = std::nullopt, bool includeError = true)
        {
            SidecarRelayPendingEvent event;
            event.FrameTag = 0x08; event.Envelope.EventId = "com.apple.sidecar";
            auto header = RapportOpackValue::IntegerMap({
                {2, RapportOpackValue::UInt(type)}, {4, RapportOpackValue::UInt(channel)},
                {6, RapportOpackValue::UInt(1000)},
                {7, RapportOpackValue::UInt(13)}});
            if (!includeError) header.IntegerDictionary.pop_back();
            std::optional<std::vector<uint8_t>> data;
            if (message)
            {
                data.emplace();
                (void)EncodeRapportOpack(*message, *data);
            }
            (void)BuildSidecarRelayPacketEnvelope(header, data, event.Envelope.Body);
            return event;
        };
        NativeSidecarRelayDisplaySocketProbe followup;
        Session session;
        NativeCallbackSystemInfoSocketReport report;
        std::vector<uint8_t> output;
        if (followup(session, report, output, 0) != S_FALSE || session.OpenCalls) return false;
        report.ResponseReceived = true; report.OutputPacketCount = 1;
        session.Allowed = false;
        if (followup(session, report, output, 0) != S_FALSE || session.OpenCalls) return false;
        session.Allowed = true;
        if (followup(session, report, output, 0) != S_OK || output.empty() || session.OpenCalls != 1 || report.RelayOpenSent) return false;
        report.OutputPacketCount = 2;
        if (followup(session, report, output, 1) != S_FALSE || !report.RelayOpenSent || session.DisplayCalls) return false;
        if (followup(session, report, output, 1000) != S_FALSE || session.DisplayCalls) return false;
        if (followup(session, report, output, 1001) != S_OK || output.empty() || session.DisplayCalls != 1 || report.DisplayRequestSent) return false;
        uint32_t requestId = 0;
        bool serviceOkay = false;
        for (const auto& entry : session.Display.IntegerDictionary)
        {
            if (entry.first == 5 && entry.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                requestId = static_cast<uint32_t>(entry.second.Integer);
            if (entry.first == 6 && entry.second.Kind == RapportOpackValue::Type::String)
                serviceOkay = entry.second.Text == SidecarDisplayCoreServiceName;
        }
        if (!requestId || !serviceOkay) return false;
        report.OutputPacketCount = 3;
        if (followup(session, report, output, 1002) != S_OK || output.empty() ||
            !report.DisplayRequestSent || report.DisplayServiceAccepted || session.DisplayCalls != 2) return false;
        report.OutputPacketCount = 4;
        if (followup(session, report, output, 1003) != S_FALSE || !report.DdispSent || report.DisplayServiceAccepted) return false;
        auto wrong = RapportOpackValue::IntegerMap({{0, RapportOpackValue::UInt(2)},
            {5, RapportOpackValue::UInt(requestId == 1 ? 2 : requestId^1)}});
        session.Events.push_back(packet(17, 7, wrong));
        if (followup(session, report, output, 1004) != S_FALSE || report.DisplayServiceAccepted) return false;
        auto accept = RapportOpackValue::IntegerMap({{0, RapportOpackValue::UInt(2)}, {5, RapportOpackValue::UInt(requestId)}});
        session.Events.push_back(packet(18, 7, accept));
        if (followup(session, report, output, 1005) != S_FALSE || report.DisplayServiceAccepted) return false;
        session.Events.push_back(packet(17, 7, accept));
        if (followup(session, report, output, 1006) != S_FALSE || !report.DisplayServiceAccepted ||
            session.OpenCalls != 1 || session.DisplayCalls != 2) return false;
        if (followup(session, report, output, 2000) != S_FALSE || session.DisplayCalls != 2) return false;

        NativeSidecarRelayDisplaySocketProbe closed;
        Session closing;
        NativeCallbackSystemInfoSocketReport closeReport;
        closeReport.ResponseReceived = true; closeReport.OutputPacketCount = 1;
        if (closed(closing, closeReport, output, 0) != S_OK) return false;
        closeReport.OutputPacketCount = 2;
        closing.Events.push_back(packet(18, 4));
        if (closed(closing, closeReport, output, 1) != S_FALSE || closeReport.RelayPeerClosed) return false;
        closing.Events.push_back(packet(17, 4));
        const auto rejected = closed(closing, closeReport, output, 2);
        if (!FAILED(rejected) || !closeReport.RelayOpenSent || !closeReport.RelayPeerClosed ||
            !closeReport.RelayPeerErrorPresent || closeReport.RelayPeerErrorCode != 13 || closing.DisplayCalls != 0) return false;
        NativeSidecarRelayDisplaySocketProbe noCode;
        Session noCodeSession;
        NativeCallbackSystemInfoSocketReport noCodeReport;
        noCodeReport.ResponseReceived = true; noCodeReport.OutputPacketCount = 1;
        if (noCode(noCodeSession, noCodeReport, output, 0) != S_OK) return false;
        noCodeReport.OutputPacketCount = 2;
        noCodeSession.Events.push_back(packet(17, 4, std::nullopt, false));
        const bool rejectedNoCode = FAILED(noCode(noCodeSession, noCodeReport, output, 1)) &&
            noCodeReport.RelayPeerClosed && !noCodeReport.RelayPeerErrorPresent;
        if (!rejectedNoCode) return false;

        // A reconnect must be able to reserve an exact caller-supplied
        // Sidecar session UUID instead of generating a new identity.
        NativeSidecarSessionUuidRegistry registry;
        SidecarSessionId reused{};
        for (size_t index = 0; index < reused.size(); ++index)
            reused[index] = static_cast<uint8_t>(0x10 + index);
        NativeSidecarDisplaySessionIdentity identity;
        if (FAILED(identity.Acquire(reused, registry)) ||
            identity.Uuid() != reused ||
            identity.RequestId() != SidecarRequestIdFromSessionUuid(reused)) return false;
        SidecarSessionId second{};
        second[0] = 0x7f;
        return FAILED(identity.Acquire(second, registry));
    }
}
