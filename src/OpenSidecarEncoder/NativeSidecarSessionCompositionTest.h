#pragma once

// Offline composition test for the native Sidecar transport path. Every route,
// authenticated-session, and peer event below is a synthetic fixture. Passing
// this test proves serializer/parser/reassembly composition only; it does not
// prove that an iPad admitted the display or rendered video.

#include "NativeSidecarDeviceWorker.h"

namespace OpenSidecar
{
    inline std::vector<uint8_t> MakeSyntheticSidecarAvcAnswerPlist()
    {
        // Minimal five-object binary plist accepted by the bounded answer
        // validator. The second dictionary key is deliberately synthetic.
        std::vector<uint8_t> bytes{ 'b', 'p', 'l', 'i', 's', 't', '0', '0' };
        std::array<size_t, 5> offsets{};
        const auto beginObject = [&](size_t index) { offsets[index] = bytes.size(); };
        const auto appendString = [&](const std::string& value)
        {
            if (value.size() < 15)
                bytes.push_back(static_cast<uint8_t>(0x50 | value.size()));
            else
            {
                bytes.push_back(0x5f);
                bytes.push_back(0x10);
                bytes.push_back(static_cast<uint8_t>(value.size()));
            }
            bytes.insert(bytes.end(), value.begin(), value.end());
        };

        beginObject(0);
        bytes.insert(bytes.end(), { 0xd2, 1, 2, 3, 4 });
        beginObject(1);
        appendString("avcMediaStreamNegotiatorMediaBlob");
        beginObject(2);
        appendString("syntheticEndpointInfo");
        beginObject(3);
        bytes.insert(bytes.end(), { 0x43, 0x10, 0x20, 0x30 });
        beginObject(4);
        bytes.insert(bytes.end(), { 0x42, 0xaa, 0xbb });

        const size_t offsetTable = bytes.size();
        for (const size_t offset : offsets)
            bytes.push_back(static_cast<uint8_t>(offset));
        const size_t trailer = bytes.size();
        bytes.resize(trailer + 32, 0);
        bytes[trailer + 6] = 1; // offset width
        bytes[trailer + 7] = 1; // object-reference width
        const auto writeU64 = [&](size_t at, uint64_t value)
        {
            for (size_t i = 0; i < 8; ++i)
                bytes[at + i] = static_cast<uint8_t>(value >> (56 - 8 * i));
        };
        writeU64(trailer + 8, 5); // object count
        writeU64(trailer + 16, 0); // top object
        writeU64(trailer + 24, offsetTable);
        return bytes;
    }

    inline bool TestSidecarRelayReceiveSessionIsolation()
    {
        struct Session
        {
            enum class State { RapportSessionOpen, Failed };
            std::vector<SidecarRelayPendingEvent> Events;
            State CurrentState() const { return State::RapportSessionOpen; }
            size_t PendingRapportRequestCount() const { return 0; }
            size_t PendingRapportEventCount() const { return Events.size(); }
            const auto& PendingRapportEvents() const { return Events; }
            void OutputWriteCompleted() {}
            bool PrepareRetransmission(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool AdvanceAfterWrite(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool ReadCompleted(const uint8_t*, size_t, bool, std::vector<uint8_t>& output)
            { output.clear(); return true; }
            HRESULT TakePendingSidecarRelayPacket(SidecarRelayRapportPacket& packet,
                uint32_t channel)
            {
                if (Events.empty()) return S_FALSE;
                const HRESULT hr = DecodeSidecarRelayRapportEvent(
                    Events.front().Envelope, Events.front().FrameTag, packet);
                if (FAILED(hr)) return hr;
                if (!packet.Channel || *packet.Channel != channel) return S_FALSE;
                Events.erase(Events.begin());
                return S_OK;
            }
        };
        struct Channel
        {
            bool IsOpen() const { return true; }
            bool WriteNtb(const uint8_t*, size_t, DWORD& error)
            { error = ERROR_INVALID_STATE; return false; }
            bool ReadTransfer(DWORD, NcmBulkReadResult&, DWORD& error)
            { error = ERROR_OPERATION_ABORTED; return false; }
        } channel;
        SidecarRelayPendingEvent close;
        close.FrameTag = 0x0C;
        close.Envelope.EventId = "com.apple.sidecar";
        const auto header = RapportOpackValue::IntegerMap({
            {2, RapportOpackValue::UInt(4)},
            {4, RapportOpackValue::UInt(7)},
            {6, RapportOpackValue::UInt(1000)} });
        if (FAILED(BuildSidecarRelayPacketEnvelope(header, std::nullopt,
                close.Envelope.Body))) return false;
        Session rdlink, companion;
        rdlink.Events.push_back(close);
        companion.Events.push_back(close); // Same channel/payload on another flow.
        const auto report = RunNativeSidecarRelayReceivePump(channel, rdlink,
            companion, 7, nullptr, 1000, NativeNcmEstablishedSessionNoRequestHandler{});
        return report.Pump.Status == NativeNcmEstablishedSessionPumpReport::Result::IoFailure &&
            report.Pump.Win32Error == ERROR_OPERATION_ABORTED &&
            report.PacketTypeCounts[4] == 1 && rdlink.Events.empty() &&
            companion.Events.size() == 1;
    }

    inline bool RunNativeSidecarSessionCompositionSelfTest()
    {
        if (!TestSidecarRelayReceiveSessionIsolation()) return false;
        constexpr uint32_t channel = 7;
        constexpr uint64_t timestamp = 123456789;
        constexpr uint8_t frameTag = 0x0C;
        constexpr uint32_t initTransferId = 0x1234567;
        constexpr uint32_t answerTransferId = 0x2345678;

        // Mock the preceding verified route and authenticated Companion/RDLink
        // sessions. Relay has no proven positive open ACK, so a completed local
        // open followed by a receive timeout is the expected fixture here.
        constexpr bool routeVerified = true;
        constexpr bool channelOpen = true;
        constexpr bool routeReady = true;
        constexpr bool rdLinkSessionAvailable = true;
        constexpr bool authenticatedConnectionAvailable = true;
        NativeSidecarRelayOpenReport relay{};
        relay.RelayOpenRequestSent = true;
        relay.Channel = channel;
        relay.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        relay.Win32Error = WAIT_TIMEOUT;
        if (!IsNativeSidecarDisplayServiceRequestTransportEligible(false,
                routeVerified, channelOpen, routeReady, rdLinkSessionAvailable,
                authenticatedConnectionAvailable, relay, 1, 5000, frameTag))
            return false;

        RapportOpackValue openHeader{};
        RapportOpackValueClearGuard clearOpenHeader(openHeader);
        if (FAILED(BuildSidecarRelayOpenHeader(channel, timestamp, openHeader)))
            return false;
        uint8_t packetType = 0;
        uint32_t packetChannel = 0;
        if (FAILED(ReadSidecarRelayPacketType(openHeader, packetType)) ||
            packetType != 3 || FAILED(ReadSidecarRelayChannel(openHeader, packetChannel)) ||
            packetChannel != channel)
            return false;

        NativeSidecarSessionUuidRegistry registry;
        NativeSidecarDisplaySessionIdentity identity;
        if (FAILED(identity.Acquire(registry)) || !identity.IsValid() ||
            identity.RequestId() == 0)
            return false;
        const uint32_t requestId = identity.RequestId();

        // Compose and round-trip the Display type-1 request.
        RapportOpackValue displayRequest{};
        RapportOpackValueClearGuard clearDisplayRequest(displayRequest);
        std::vector<uint8_t> displayRequestBytes;
        RapportOpackValue decodedDisplayRequest{};
        RapportOpackValueClearGuard clearDecodedDisplayRequest(decodedDisplayRequest);
        if (FAILED(BuildSidecarCoreDisplayServiceRequestMessage(requestId, displayRequest)) ||
            FAILED(EncodeRapportOpack(displayRequest, displayRequestBytes)) ||
            FAILED(DecodeRapportOpack(displayRequestBytes.data(), displayRequestBytes.size(),
                decodedDisplayRequest)))
            return false;

        // Mock the matching type-2 response as an authenticated event on the
        // same Relay channel, then pass through the real event and accept parsers.
        RapportOpackValue accept{};
        RapportOpackValueClearGuard clearAccept(accept);
        try
        {
            accept = RapportOpackValue::IntegerMap({
                { 0, RapportOpackValue::UInt(2) },
                { 5, RapportOpackValue::UInt(requestId) },
            });
        }
        catch (...) { return false; }
        std::vector<uint8_t> acceptBytes;
        if (FAILED(EncodeRapportOpack(accept, acceptBytes))) return false;
        RapportOpackValue acceptHeader{};
        RapportOpackValueClearGuard clearAcceptHeader(acceptHeader);
        if (FAILED(BuildSidecarRelayDataHeader(channel, timestamp + 1, acceptHeader)))
            return false;
        std::optional<std::vector<uint8_t>> acceptBody(std::move(acceptBytes));
        RapportOpackValue acceptRelayEnvelope{};
        RapportOpackValueClearGuard clearAcceptRelayEnvelope(acceptRelayEnvelope);
        if (FAILED(BuildSidecarRelayPacketEnvelope(acceptHeader, acceptBody,
                acceptRelayEnvelope)))
            return false;
        RapportEventEnvelope acceptEvent{};
        acceptEvent.EventId = "com.apple.sidecar";
        acceptEvent.Body = acceptRelayEnvelope;
        SidecarRelayRapportPacket decodedAcceptPacket{};
        if (FAILED(DecodeSidecarRelayRapportEvent(acceptEvent, frameTag,
                decodedAcceptPacket)) || !decodedAcceptPacket.Channel ||
            *decodedAcceptPacket.Channel != channel ||
            FAILED(ReadSidecarRelayPacketType(decodedAcceptPacket.Header, packetType)) ||
            packetType != 7 || !decodedAcceptPacket.SidecarCoreOpackData)
        {
            ClearNativeSidecarRelayPacket(decodedAcceptPacket);
            return false;
        }
        RapportOpackValue decodedAccept{};
        RapportOpackValueClearGuard clearDecodedAccept(decodedAccept);
        const auto& acceptPayload = *decodedAcceptPacket.SidecarCoreOpackData;
        const HRESULT acceptDecoded = DecodeRapportOpack(acceptPayload.data(),
            acceptPayload.size(), decodedAccept);
        ClearNativeSidecarRelayPacket(decodedAcceptPacket);
        if (FAILED(acceptDecoded) ||
            ParseCorrelatedSidecarCoreAcceptMessage(decodedAccept, requestId) != S_OK)
            return false;

        NativeSidecarDisplayServiceRequestReport service{};
        service.RequestId = requestId;
        service.RequestSent = true;
        service.CorrelatedAcceptReceived = true;
        service.AcceptParseResult = S_OK;
        service.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        service.Pump.Win32Error = ERROR_SUCCESS;
        service.Pump.InitialApplicationOutputSent = true;
        if (!service.IsRequestAccepted() ||
            !IsNativeSidecarDisplayInitTransportEligible(false, routeVerified,
                channelOpen, routeReady, rdLinkSessionAvailable,
                authenticatedConnectionAvailable, relay, service, initTransferId,
                5000, frameTag))
            return false;

        // Generate a real init transfer from the worker's identity lease. The
        // offer bytes remain a synthetic schema fixture, not a usable offer.
        SidecarDisplayInit init{};
        init.AvcOffer = { 0x01, 0x02, 0x03 };
        init.Defaults = RapportOpackValue::Map({});
        init.Version = "synthetic-test";
        std::vector<RapportOpackValue> initMessages;
        if (FAILED(identity.BuildInitTransferMessages(init, initTransferId,
                initMessages)) || initMessages.size() != 1 ||
            FAILED(ValidateSidecarCoreTransferMessage(initMessages.front())))
            return false;
        const auto& initMessage = initMessages.front();
        const RapportOpackValue* initRequestField = nullptr;
        const RapportOpackValue* initTransferField = nullptr;
        for (const auto& field : initMessage.IntegerDictionary)
        {
            if (field.first == 5) initRequestField = &field.second;
            else if (field.first == 7) initTransferField = &field.second;
        }
        if (!initRequestField || initRequestField->Integer != requestId ||
            !initTransferField || initTransferField->Integer != initTransferId)
            return false;

        // Mock the peer's type-4 AVC answer transfer on this same Relay channel.
        const auto avcAnswerPlist = MakeSyntheticSidecarAvcAnswerPlist();
        RapportOpackValue answerBody{};
        RapportOpackValueClearGuard clearAnswerBody(answerBody);
        try
        {
            answerBody = RapportOpackValue::Map({
                { "avc", RapportOpackValue::Data(avcAnswerPlist) },
                { "vers", RapportOpackValue::String("synthetic-answer") },
            });
        }
        catch (...) { return false; }
        std::vector<uint8_t> answerPayload;
        if (FAILED(EncodeRapportOpack(answerBody, answerPayload))) return false;
        std::vector<SidecarCoreTransferItem> answerItems;
        try
        {
            answerItems.emplace_back(0, std::move(answerPayload),
                RapportOpackValue::String("synthetic-answer-item"));
        }
        catch (...) { return false; }
        std::vector<RapportOpackValue> answerMessages;
        if (FAILED(BuildSidecarCoreTransferMessages(true, requestId,
                answerTransferId, answerItems, answerMessages)) || answerMessages.size() != 1)
            return false;

        SidecarCoreTransferReassembler reassembler;
        SidecarCoreTransferReassembledGroup completed{};
        HRESULT acceptedTransfer = E_FAIL;
        for (auto& answerMessage : answerMessages)
        {
            std::vector<uint8_t> answerMessageBytes;
            if (FAILED(EncodeRapportOpack(answerMessage, answerMessageBytes))) return false;
            RapportOpackValue answerHeader{};
            RapportOpackValueClearGuard clearAnswerHeader(answerHeader);
            if (FAILED(BuildSidecarRelayDataHeader(channel, timestamp + 2,
                    answerHeader)))
                return false;
            std::optional<std::vector<uint8_t>> answerRelayBody(
                std::move(answerMessageBytes));
            RapportOpackValue answerRelayEnvelope{};
            RapportOpackValueClearGuard clearAnswerRelayEnvelope(answerRelayEnvelope);
            if (FAILED(BuildSidecarRelayPacketEnvelope(answerHeader, answerRelayBody,
                    answerRelayEnvelope)))
                return false;
            RapportEventEnvelope answerEvent{};
            answerEvent.EventId = "com.apple.sidecar";
            answerEvent.Body = answerRelayEnvelope;
            SidecarRelayRapportPacket answerPacket{};
            if (FAILED(DecodeSidecarRelayRapportEvent(answerEvent, frameTag,
                    answerPacket)))
            {
                ClearNativeSidecarRelayPacket(answerPacket);
                return false;
            }
            acceptedTransfer = AcceptSidecarCoreTransferRelayPacket(answerPacket,
                channel, reassembler, completed);
            ClearNativeSidecarRelayPacket(answerPacket);
        }
        for (auto& message : initMessages) SecureClearRapportOpackValue(message);
        for (auto& message : answerMessages) SecureClearRapportOpackValue(message);
        if (acceptedTransfer != S_OK || completed.RequestId != requestId ||
            completed.TransferId != answerTransferId || completed.InitialMessageType != 4)
        {
            completed.Clear();
            return false;
        }

        SidecarAvcParsedAnswer parsedAnswer{};
        const HRESULT answerParse = DecodeCorrelatedSidecarAvcAnswerGroup(
            completed, requestId, parsedAnswer);
        completed.Clear();
        const bool parsed = answerParse == S_OK && parsedAnswer.RequestId == requestId &&
            parsedAnswer.TransferId == answerTransferId &&
            parsedAnswer.Payload.Version == "synthetic-answer" &&
            parsedAnswer.Payload.AvcAnswer == avcAnswerPlist;
        parsedAnswer.Clear();
        return parsed;
    }
}
