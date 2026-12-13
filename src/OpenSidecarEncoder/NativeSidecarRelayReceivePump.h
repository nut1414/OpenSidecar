#pragma once

#include "NativeNcmEstablishedSessionPump.h"
#include "RapportOpackStreamStart.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <limits>
#include <new>
#include <string>
#include <vector>

namespace OpenSidecar
{
    struct NativeSidecarRelayTransferItemSummary final
    {
        uint32_t ItemId = 0;
        std::string Type;
        uint64_t Length = 0;
    };

    struct NativeSidecarRelayTransferGroupSummary final
    {
        uint32_t RequestId = 0;
        uint32_t TransferId = 0;
        uint32_t InitialMessageType = 0;
        std::vector<NativeSidecarRelayTransferItemSummary> Items;
    };

    // Bounded diagnostic only. It records packet type counts and completed
    // transfer metadata, never SidecarCore payload bytes. None of these
    // observations establish destination-device identity, admission, or media
    // readiness.
    struct NativeSidecarRelayReceiveReport final
    {
        NativeNcmEstablishedSessionPumpReport Pump{};
        uint32_t ExpectedChannel = 0;
        std::array<uint64_t, 8> PacketTypeCounts{};
        uint64_t MatchingType7PayloadBytes = 0;
        size_t PeerClosePacketCount = 0;
        bool PeerCloseErrorCodePresent = false;
        uint64_t PeerCloseErrorCodeRaw = 0;
        size_t TransferMessagesAccepted = 0;
        size_t IncompleteTransferMessages = 0;
        size_t CompletedGroupCount = 0;
        bool TransferCorrelationEnabled = false;
        uint32_t ExpectedRequestId = 0;
        uint32_t ExpectedTransferId = 0;
        size_t CorrelatedCompletedGroupCount = 0;
        size_t NonmatchingCompletedGroupCount = 0;
        size_t SummaryOverflowCount = 0;
        size_t WrongChannelEventsRetained = 0;
        size_t UncorrelatedRelayEventsRetained = 0;
        size_t OtherRapportEventsRetained = 0;
        std::vector<NativeSidecarRelayTransferGroupSummary> CompletedGroups;
    };

    inline void ClearNativeSidecarRelayPacket(SidecarRelayRapportPacket& packet) noexcept
    {
        SecureClearRapportOpackValue(packet.Header);
        if (packet.SidecarCoreOpackData && !packet.SidecarCoreOpackData->empty())
            SecureZeroMemory(packet.SidecarCoreOpackData->data(),
                packet.SidecarCoreOpackData->size());
        packet.SidecarCoreOpackData.reset();
        packet.Channel.reset();
        packet.Timestamp.reset();
        packet.FrameTag = 0;
    }

    inline void ClearNativeSidecarRelayPacketPayload(
        SidecarRelayRapportPacket& packet) noexcept
    {
        if (packet.SidecarCoreOpackData && !packet.SidecarCoreOpackData->empty())
            SecureZeroMemory(packet.SidecarCoreOpackData->data(),
                packet.SidecarCoreOpackData->size());
        packet.SidecarCoreOpackData.reset();
    }

    inline HRESULT AppendNativeSidecarRelayCompletedGroupSummary(
        const SidecarCoreTransferReassembledGroup& group,
        NativeSidecarRelayReceiveReport& report) noexcept
    {
        constexpr size_t MaximumSummaries = 16;
        if (report.CompletedGroups.size() >= MaximumSummaries)
        {
            ++report.SummaryOverflowCount;
            return S_OK;
        }
        try
        {
            NativeSidecarRelayTransferGroupSummary summary{};
            summary.RequestId = group.RequestId;
            summary.TransferId = group.TransferId;
            summary.InitialMessageType = group.InitialMessageType;
            summary.Items.reserve(group.Items.size());
            for (const auto& item : group.Items)
            {
                NativeSidecarRelayTransferItemSummary itemSummary{};
                itemSummary.ItemId = item.ItemId;
                itemSummary.Type = item.Type;
                itemSummary.Length = item.Data.size();
                summary.Items.push_back(std::move(itemSummary));
            }
            report.CompletedGroups.push_back(std::move(summary));
            return S_OK;
        }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
    }

    // Preserve the first raw key-7 value observed on a received type-4 close.
    // The exact Apple trace identifies this as Swift Error.code but not its
    // domain or enum; do not reinterpret it as an admission/rejection reason.
    inline void RecordNativeSidecarRelayPeerClose(
        const RapportOpackValue& header,
        NativeSidecarRelayReceiveReport& report) noexcept
    {
        if (report.PeerClosePacketCount != (std::numeric_limits<size_t>::max)())
            ++report.PeerClosePacketCount;
        if (report.PeerCloseErrorCodePresent) return;
        uint64_t errorCode = 0;
        if (ReadSidecarRelayPeerErrorCode(header, errorCode) == S_OK)
        {
            report.PeerCloseErrorCodePresent = true;
            report.PeerCloseErrorCodeRaw = errorCode;
        }
    }

    template<class Channel, class RelaySession, class OtherSession,
        class RequestHandler, class CompletedGroupHandler>
    inline NativeSidecarRelayReceiveReport
    RunNativeSidecarRelayReceivePumpWithCompletedGroupHandler(
        Channel& channel, RelaySession& relaySession,
        OtherSession& otherSession, uint32_t expectedChannel,
        const SidecarRelayRapportPacket* seedPacket,
        DWORD budgetMs, RequestHandler&& requestHandler,
        CompletedGroupHandler&& completedGroupHandler,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarRelayReceiveReport report{};
        report.ExpectedChannel = expectedChannel;
        if (!channel.IsOpen() || expectedChannel == 0 ||
            expectedChannel > 0x7FFFFFFF || budgetMs == 0 || budgetMs > 300000)
        {
            report.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
            report.Pump.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        SidecarCoreTransferReassembler reassembler{};
        SidecarCoreTransferReassembledGroup completed{};
        std::atomic<bool> stop{ false };
        HRESULT processingResult = S_OK;
        auto processPacket = [&](const SidecarRelayRapportPacket& packet) -> HRESULT
        {
            if (!packet.Channel || *packet.Channel != expectedChannel)
                return S_FALSE;
            uint8_t packetType = 0;
            HRESULT hr = ReadSidecarRelayPacketType(packet.Header, packetType);
            if (FAILED(hr)) return hr;
            if (packetType >= report.PacketTypeCounts.size()) return E_INVALIDARG;
            ++report.PacketTypeCounts[packetType];

            if (packetType == 4)
                RecordNativeSidecarRelayPeerClose(packet.Header, report);

            // Relay type 7 carries SidecarCore data. Other packet types,
            // including type 3 and type 4, are classified only; no transfer
            // or close/error semantics are inferred here.
            if (packetType != 7) return S_OK;
            if (!packet.SidecarCoreOpackData) return E_INVALIDARG;
            const uint64_t payloadLength = packet.SidecarCoreOpackData->size();
            if (payloadLength > (std::numeric_limits<uint64_t>::max)() -
                    report.MatchingType7PayloadBytes)
                return E_INVALIDARG;
            report.MatchingType7PayloadBytes += payloadLength;
            hr = AcceptSidecarCoreTransferRelayPacket(packet, expectedChannel,
                reassembler, completed);
            if (hr == S_FALSE)
            {
                ++report.TransferMessagesAccepted;
                ++report.IncompleteTransferMessages;
                return S_OK;
            }
            if (FAILED(hr)) return hr;
            ++report.TransferMessagesAccepted;
            ++report.CompletedGroupCount;
            // The callback borrows the completed, reassembled group only for
            // this synchronous call. It must copy/move data it needs later.
            // Always wipe the payload before leaving this completion path.
            try { hr = completedGroupHandler(completed); }
            catch (...) { hr = E_FAIL; }
            const bool continueCollecting = hr == S_FALSE;
            if (FAILED(hr))
            {
                completed.Clear();
                return hr;
            }
            hr = AppendNativeSidecarRelayCompletedGroupSummary(completed, report);
            completed.Clear();
            if (SUCCEEDED(hr) && !continueCollecting)
                stop.store(true, std::memory_order_release);
            return hr;
        };

        // The one-shot open waiter may already have consumed the first Relay
        // packet. Seed the bounded reassembler from that exact packet before
        // the established-session pump becomes the sole NCM reader.
        if (seedPacket && seedPacket->Channel &&
            *seedPacket->Channel == expectedChannel)
        {
            processingResult = processPacket(*seedPacket);
            completed.Clear();
            if (FAILED(processingResult))
            {
                report.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                report.Pump.Win32Error = HRESULT_FACILITY(processingResult) == FACILITY_WIN32
                    ? HRESULT_CODE(processingResult) : ERROR_INVALID_DATA;
                reassembler.Reset();
                return report;
            }
        }

        auto eventPump = [&](auto& relay, auto&) -> HRESULT
        {
            // A completed seed packet may already have stopped collection.
            // Do not consume even one additional queued Relay event in the
            // established pump's mandatory pre-read event-pump call.
            if (stop.load(std::memory_order_acquire)) return S_OK;
            // The channel-aware extractor removes only structurally valid
            // Sidecar Relay events for this channel. Other Rapport events,
            // malformed/unkeyed Relay events, and Relay events for other
            // channels remain in the Relay-owning session queue.
            for (size_t count = 0; count < 16; ++count)
            {
                SidecarRelayRapportPacket packet{};
                const HRESULT take = relay.TakePendingSidecarRelayPacket(
                    packet, expectedChannel);
                if (take == S_FALSE) return S_OK;
                if (FAILED(take))
                {
                    ClearNativeSidecarRelayPacket(packet);
                    return take;
                }
                const HRESULT hr = processPacket(packet);
                ClearNativeSidecarRelayPacket(packet);
                if (FAILED(hr)) return hr;
                if (stop.load(std::memory_order_acquire)) return S_OK;
            }
            return S_OK;
        };

        report.Pump = RunNativeNcmEstablishedSessionPumpWithEventPump(
            channel, relaySession, otherSession, stop, budgetMs,
            std::forward<RequestHandler>(requestHandler),
            NativeNcmEstablishedSessionNoEventHandler{}, eventPump, cancelEvent);

        try
        {
            for (const auto& event : relaySession.PendingRapportEvents())
            {
                if (event.Envelope.EventId != "com.apple.sidecar")
                {
                    ++report.OtherRapportEventsRetained;
                    continue;
                }
                SidecarRelayRapportPacket packet{};
                const HRESULT hr = DecodeSidecarRelayRapportEvent(
                    event.Envelope, event.FrameTag, packet);
                if (FAILED(hr) || !packet.Channel)
                    ++report.UncorrelatedRelayEventsRetained;
                else if (*packet.Channel != expectedChannel)
                    ++report.WrongChannelEventsRetained;
                ClearNativeSidecarRelayPacket(packet);
            }
        }
        catch (...) { ++report.UncorrelatedRelayEventsRetained; }
        completed.Clear();
        reassembler.Reset();
        return report;
    }

    template<class Channel, class RelaySession, class OtherSession,
        class RequestHandler, class CompletedGroupHandler>
    inline NativeSidecarRelayReceiveReport
    RunNativeSidecarRelayReceivePumpForTransfer(
        Channel& channel, RelaySession& relaySession,
        OtherSession& otherSession, uint32_t expectedChannel,
        uint32_t expectedRequestId, uint32_t expectedTransferId,
        const SidecarRelayRapportPacket* seedPacket, DWORD budgetMs,
        RequestHandler&& requestHandler, CompletedGroupHandler&& completedGroupHandler,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarRelayReceiveReport report{};
        report.TransferCorrelationEnabled = true;
        report.ExpectedRequestId = expectedRequestId;
        report.ExpectedTransferId = expectedTransferId;
        if (expectedTransferId == 0)
        {
            report.ExpectedChannel = expectedChannel;
            report.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
            report.Pump.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        size_t correlatedCount = 0;
        size_t nonmatchingCount = 0;
        auto correlatedHandler = [&](const SidecarCoreTransferReassembledGroup& group) -> HRESULT
        {
            if (group.RequestId != expectedRequestId || group.TransferId != expectedTransferId)
            {
                ++nonmatchingCount;
                return S_FALSE;
            }
            ++correlatedCount;
            return completedGroupHandler(group);
        };
        report = RunNativeSidecarRelayReceivePumpWithCompletedGroupHandler(
            channel, relaySession, otherSession, expectedChannel, seedPacket,
            budgetMs, std::forward<RequestHandler>(requestHandler),
            correlatedHandler, cancelEvent);
        report.TransferCorrelationEnabled = true;
        report.ExpectedRequestId = expectedRequestId;
        report.ExpectedTransferId = expectedTransferId;
        report.CorrelatedCompletedGroupCount = correlatedCount;
        report.NonmatchingCompletedGroupCount = nonmatchingCount;
        return report;
    }

    // AVC init replies reuse the request ID but are independent SidecarCore
    // transfers with their own randomly allocated transfer IDs. Correlate the
    // completed reply by request ID and initial message type; the decoder
    // validates and preserves the reply's transfer ID separately.
    template<class Channel, class RelaySession, class OtherSession,
        class RequestHandler, class CompletedGroupHandler>
    inline NativeSidecarRelayReceiveReport
    RunNativeSidecarRelayReceivePumpForRequestType(
        Channel& channel, RelaySession& relaySession,
        OtherSession& otherSession, uint32_t expectedChannel,
        uint32_t expectedRequestId, uint32_t expectedInitialMessageType,
        const SidecarRelayRapportPacket* seedPacket, DWORD budgetMs,
        RequestHandler&& requestHandler, CompletedGroupHandler&& completedGroupHandler,
        HANDLE cancelEvent = nullptr)
    {
        NativeSidecarRelayReceiveReport report{};
        report.TransferCorrelationEnabled = true;
        report.ExpectedChannel = expectedChannel;
        report.ExpectedRequestId = expectedRequestId;
        if (expectedRequestId == 0 || expectedInitialMessageType != 4)
        {
            report.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
            report.Pump.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        size_t correlatedCount = 0;
        size_t nonmatchingCount = 0;
        auto correlatedHandler = [&](const SidecarCoreTransferReassembledGroup& group) -> HRESULT
        {
            if (group.RequestId != expectedRequestId ||
                group.InitialMessageType != expectedInitialMessageType)
            {
                ++nonmatchingCount;
                return S_FALSE;
            }
            ++correlatedCount;
            return completedGroupHandler(group);
        };
        report = RunNativeSidecarRelayReceivePumpWithCompletedGroupHandler(
            channel, relaySession, otherSession, expectedChannel, seedPacket,
            budgetMs, std::forward<RequestHandler>(requestHandler),
            correlatedHandler, cancelEvent);
        report.TransferCorrelationEnabled = true;
        report.ExpectedChannel = expectedChannel;
        report.ExpectedRequestId = expectedRequestId;
        report.ExpectedTransferId = 0; // Reply transfer ID is peer-allocated.
        report.CorrelatedCompletedGroupCount = correlatedCount;
        report.NonmatchingCompletedGroupCount = nonmatchingCount;
        return report;
    }

    template<class Channel, class RelaySession, class OtherSession,
        class RequestHandler>
    inline NativeSidecarRelayReceiveReport RunNativeSidecarRelayReceivePump(
        Channel& channel, RelaySession& relaySession,
        OtherSession& otherSession, uint32_t expectedChannel,
        const SidecarRelayRapportPacket* seedPacket,
        DWORD budgetMs, RequestHandler&& requestHandler,
        HANDLE cancelEvent = nullptr)
    {
        return RunNativeSidecarRelayReceivePumpWithCompletedGroupHandler(
            channel, relaySession, otherSession, expectedChannel, seedPacket,
            budgetMs, std::forward<RequestHandler>(requestHandler),
            [](const SidecarCoreTransferReassembledGroup&) noexcept
            { return S_OK; }, cancelEvent);
    }
}
