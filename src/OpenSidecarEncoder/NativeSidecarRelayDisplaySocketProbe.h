#pragma once
#include "NativeCallbackSystemInfoSocketProbe.h"
#include "NativeSidecarDisplaySessionIdentity.h"
#include "RapportOpackStreamStart.h"
#include "SidecarAvcNegotiationAnswer.h"

namespace OpenSidecar
{
    // Diagnostic sequence only: sender-to-peer identity mapping and the correct
    // application event route are still live hypotheses. Never fabricate a
    // sender ID, identity proof, Relay acknowledgement or Display acceptance.
    class NativeSidecarRelayDisplaySocketProbe
    {
    public:
        explicit NativeSidecarRelayDisplaySocketProbe(
            const SidecarDisplayInit* displayInit = nullptr,
            uint8_t frameTag = 0x08,
            const SidecarSessionId* requestedSessionUuid = nullptr) noexcept
            : m_DisplayInit(displayInit), m_FrameTag(frameTag),
              m_RequestedSessionUuid(requestedSessionUuid)
        {
        }

        const NativeSidecarDisplaySessionIdentity& Identity() const noexcept
        {
            return m_Identity;
        }
        uint8_t CurrentPhase() const noexcept { return static_cast<uint8_t>(m_Phase); }

        template<class Session>
        HRESULT operator()(Session& session, NativeCallbackSystemInfoSocketReport& report,
            std::vector<uint8_t>& output, ULONGLONG now)
        {
            output.clear();
            if (m_Phase == Phase::OpenWrite && report.OutputPacketCount >= m_WriteTarget)
            { report.RelayOpenSent = true; m_Phase = Phase::OpenGrace; m_OpenAt = now; }
            if (m_Phase == Phase::DisplayWrite && report.OutputPacketCount >= m_WriteTarget)
            { report.DisplayRequestSent = true; m_Phase = Phase::DdispQueue; }
            if (m_Phase == Phase::DdispWrite && report.OutputPacketCount >= m_WriteTarget)
            {
                report.DdispSent = true;
                if ((m_RelayAckReceived || report.DisplayServiceAccepted) &&
                    m_DisplayInit && m_InitTransferId == 0)
                {
                    HRESULT initHr = m_Identity.GenerateTransferId(m_InitTransferId);
                    if (SUCCEEDED(initHr))
                        initHr = m_Identity.BuildInitTransferMessages(
                            *m_DisplayInit, m_InitTransferId, m_InitMessages);
                    if (FAILED(initHr) || m_InitMessages.empty()) return E_FAIL;
                    m_NextInitMessage = 0;
                    m_Phase = Phase::InitQueue;
                }
                else
                {
                    m_Phase = Phase::Observing;
                }
            }
            if (m_Phase == Phase::InitWrite && report.OutputPacketCount >= m_WriteTarget)
            {
                ++report.DisplayInitPacketsSent;
                if (m_NextInitMessage >= m_InitMessages.size())
                {
                    report.DisplayInitSent = true;
                    m_Phase = Phase::Observing;
                }
                else
                {
                    m_Phase = Phase::InitQueue;
                }
            }
            if (m_Phase == Phase::StartWrite && report.OutputPacketCount >= m_WriteTarget)
            {
                report.DisplayStartSent = true;
                m_Phase = Phase::Observing;
            }

            const auto& events = session.PendingRapportEvents();
            for (; m_SeenEvents < events.size(); ++m_SeenEvents)
            {
                const auto& event = events[m_SeenEvents];
                if (event.Envelope.EventId != "com.apple.sidecar") continue;
                SidecarRelayRapportPacket packet;
                struct Clear
                {
                    SidecarRelayRapportPacket& Packet;
                    ~Clear()
                    {
                        SecureClearRapportOpackValue(Packet.Header);
                        if (Packet.SidecarCoreOpackData && !Packet.SidecarCoreOpackData->empty())
                            SecureZeroMemory(Packet.SidecarCoreOpackData->data(), Packet.SidecarCoreOpackData->size());
                    }
                } clear{packet};
                if (FAILED(DecodeSidecarRelayRapportEvent(event.Envelope, event.FrameTag, packet)) ||
                    !packet.Channel || !m_Channel || *packet.Channel != m_Channel) continue;
                uint8_t type = 0;
                if (FAILED(ReadSidecarRelayPacketType(packet.Header, type))) continue;
                ++report.MatchingRelayPackets;
                if (type == 4)
                {
                    report.RelayPeerClosed = true;
                    report.RelayPeerErrorPresent = ReadSidecarRelayPeerErrorCode(packet.Header, report.RelayPeerErrorCode) == S_OK;
                    return E_ACCESSDENIED;
                }
                if (type == 1 || type == 2 || type == 5 || type == 6)
                {
                    m_RelayAckReceived = true;
                    if (report.DdispSent && m_DisplayInit && m_InitTransferId == 0)
                    {
                        HRESULT initHr = m_Identity.GenerateTransferId(m_InitTransferId);
                        if (SUCCEEDED(initHr))
                            initHr = m_Identity.BuildInitTransferMessages(
                                *m_DisplayInit, m_InitTransferId, m_InitMessages);
                        if (FAILED(initHr) || m_InitMessages.empty()) return E_FAIL;
                        m_NextInitMessage = 0;
                        m_Phase = Phase::InitQueue;
                    }
                }
                if (type == 7 && report.DisplayRequestSent && packet.SidecarCoreOpackData)
                {
                    bool handledAsAccept = false;
                    if (!report.DisplayServiceAccepted)
                    {
                        RapportOpackValue message;
                        RapportOpackValueClearGuard clearMessage(message);
                        if (SUCCEEDED(DecodeRapportOpack(packet.SidecarCoreOpackData->data(),
                                packet.SidecarCoreOpackData->size(), message)) &&
                            ParseCorrelatedSidecarCoreAcceptMessage(message, m_Identity.RequestId()) == S_OK)
                        {
                            handledAsAccept = true;
                            report.DisplayServiceAccepted = true;
                            if (m_DisplayInit && m_InitTransferId == 0)
                            {
                                HRESULT initHr = m_Identity.GenerateTransferId(m_InitTransferId);
                                if (SUCCEEDED(initHr))
                                    initHr = m_Identity.BuildInitTransferMessages(
                                        *m_DisplayInit, m_InitTransferId, m_InitMessages);
                                if (FAILED(initHr) || m_InitMessages.empty()) return E_FAIL;
                                m_NextInitMessage = 0;
                                m_Phase = Phase::InitQueue;
                            }
                        }
                    }
                    if (!handledAsAccept && m_InitTransferId != 0)
                    {
                        SidecarCoreTransferReassembledGroup completed{};
                        const HRESULT transferHr = AcceptSidecarCoreTransferRelayPacket(
                            packet, m_Channel, m_Reassembler, completed);
                        if (transferHr == S_OK)
                        {
                            ++report.CompletedTransferGroups;
                            report.LastTransferInitialType = completed.InitialMessageType;
                            report.LastTransferItemCount = completed.Items.size();
                            report.LastTransferFirstItemBytes = completed.Items.empty() ? 0 : completed.Items[0].Data.size();
                            if (!report.AvcAnswerCorrelated &&
                                completed.RequestId == m_Identity.RequestId() &&
                                (completed.InitialMessageType == 3 || completed.InitialMessageType == 4) &&
                                completed.TransferId != 0 && completed.TransferId <= 0x7FFFFFFF &&
                                !completed.Items.empty())
                            {
                                HRESULT answerHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                                SidecarAvcParsedAnswer candidateAnswer{};
                                bool foundAnswer = false;
                                for (const auto& item : completed.Items)
                                {
                                    if (item.Data.empty()) continue;
                                    SidecarAvcNegotiationAnswer payload{};
                                    const HRESULT itemHr = DecodeSidecarAvcNegotiationAnswerPayload(
                                        item.Data.data(), item.Data.size(), payload);
                                    if (FAILED(itemHr))
                                    {
                                        answerHr = itemHr;
                                        continue;
                                    }
                                    if (foundAnswer)
                                    {
                                        answerHr = E_INVALIDARG;
                                        foundAnswer = false;
                                        break;
                                    }
                                    foundAnswer = true;
                                    candidateAnswer.RequestId = completed.RequestId;
                                    candidateAnswer.TransferId = completed.TransferId;
                                    candidateAnswer.Payload.AvcAnswer = std::move(payload.AvcAnswer);
                                    candidateAnswer.Payload.Version = std::move(payload.Version);
                                    answerHr = S_OK;
                                }
                                report.LastAvcAnswerHr = answerHr;
                                if (foundAnswer && SUCCEEDED(answerHr))
                                {
                                    m_ParsedAnswer.RequestId = candidateAnswer.RequestId;
                                    m_ParsedAnswer.TransferId = candidateAnswer.TransferId;
                                    m_ParsedAnswer.Payload.AvcAnswer = std::move(candidateAnswer.Payload.AvcAnswer);
                                    m_ParsedAnswer.Payload.Version = std::move(candidateAnswer.Payload.Version);
                                    report.AvcAnswerCorrelated = true;
                                    report.AvcAnswerBytes = m_ParsedAnswer.Payload.AvcAnswer.size();
                                    report.DisplayRequestId = m_Identity.RequestId();
                                    try { report.AvcAnswerBlob = m_ParsedAnswer.Payload.AvcAnswer; }
                                    catch (...) { report.AvcAnswerBlob.clear(); }
                                    report.HasMediaSessionId = SUCCEEDED(
                                        m_Identity.CreateMediaSessionId(report.MediaSessionId));
                                    for (const auto& item : completed.Items)
                                    {
                                        RapportOpackValue rawAns{};
                                        RapportOpackValueClearGuard clearAns(rawAns);
                                        if (item.Data.empty() ||
                                            FAILED(DecodeRapportOpack(item.Data.data(), item.Data.size(), rawAns)) ||
                                            rawAns.Kind != RapportOpackValue::Type::Dictionary)
                                            continue;
                                        for (const auto& kv : rawAns.Dictionary)
                                        {
                                            uint64_t v = 0;
                                            if (kv.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                                                v = kv.second.Integer;
                                            else if (kv.second.Kind == RapportOpackValue::Type::Real && kv.second.Real > 0.0)
                                                v = static_cast<uint64_t>(kv.second.Real);
                                            if (v == 0) continue;
                                            if (kv.first == "width") report.AnswerWidth = v;
                                            else if (kv.first == "height") report.AnswerHeight = v;
                                            else if (kv.first == "scale") report.AnswerScale = v;
                                        }
                                    }
                                    report.StartWidth = (report.AnswerWidth >= 320 && report.AnswerWidth <= 1920)
                                        ? (report.AnswerWidth & ~uint64_t{ 1 }) : 1280;
                                    report.StartHeight = (report.AnswerHeight >= 240 && report.AnswerHeight <= 1440)
                                        ? (report.AnswerHeight & ~uint64_t{ 1 }) : 720;
                                    m_Phase = Phase::StartQueue;
                                }
                            }
                            completed.Clear();
                        }
                        else if (FAILED(transferHr))
                        {
                            completed.Clear();
                            return transferHr;
                        }
                    }
                }
            }
            if (!report.ResponseReceived || report.PeerClosed || report.PeerErrorPresent) return S_FALSE;
            if (m_Phase == Phase::AwaitSystemInfo)
            {
                if (!session.CanQueueRapportEvent()) return S_FALSE;
                if (!session.SendSidecarRelayOpen(m_Channel, m_FrameTag, output) || !m_Channel)
                    return E_FAIL;
                m_Phase = Phase::OpenWrite;
                m_WriteTarget = report.OutputPacketCount+1;
                return S_OK;
            }
            if (m_Phase == Phase::OpenGrace && now-m_OpenAt >= 1000)
            {
                if (!session.CanQueueRapportEvent()) return S_FALSE;
                if (!m_Identity.IsValid())
                {
                    const HRESULT identity = m_RequestedSessionUuid
                        ? m_Identity.Acquire(*m_RequestedSessionUuid,
                            NativeSidecarProcessSessionUuidRegistry())
                        : m_Identity.Acquire(NativeSidecarProcessSessionUuidRegistry());
                    if (FAILED(identity)) return identity;
                }
                RapportOpackValue message, header;
                RapportOpackValueClearGuard clearMessage(message), clearHeader(header);
                HRESULT hr = BuildSidecarCoreDisplayServiceRequestMessage(m_Identity.RequestId(), message);
                std::vector<uint8_t> encoded;
                if (SUCCEEDED(hr)) hr = EncodeRapportOpack(message, encoded);
                uint64_t timestamp = 0;
                if (SUCCEEDED(hr)) hr = GenerateSidecarRelayTimestamp(timestamp);
                if (SUCCEEDED(hr)) hr = BuildSidecarRelayDataHeader(m_Channel, timestamp, header);
                if (FAILED(hr)) return hr;
                const bool sent = session.SendSidecarRelayPacket(header, encoded, m_FrameTag, output);
                if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                if (!sent) return E_FAIL;
                m_Phase = Phase::DisplayWrite;
                m_WriteTarget = report.OutputPacketCount+1;
                return S_OK;
            }
            if (m_Phase == Phase::DdispQueue)
            {
                if (!session.CanQueueRapportEvent()) return S_FALSE;
                uint32_t ddispTransferId = 0;
                HRESULT hr = m_Identity.GenerateTransferId(ddispTransferId);
                RapportOpackValue ddispBody, ddispMessage, header;
                RapportOpackValueClearGuard clearBody(ddispBody), clearMsg(ddispMessage), clearHeader(header);
                std::vector<uint8_t> ddispPayload, encoded;
                if (SUCCEEDED(hr))
                {
                    ddispBody = RapportOpackValue::Map({
                        { "ddisp", RapportOpackValue::Bool(false) },
                    });
                    hr = EncodeRapportOpack(ddispBody, ddispPayload);
                }
                if (SUCCEEDED(hr))
                {
                    const std::vector<SidecarCoreTransferItemMetadata> items{
                        { 0, static_cast<uint32_t>(ddispPayload.size()), RapportOpackValue::String("ddisp") }
                    };
                    hr = BuildSidecarCoreTransferMessage(
                        false, m_Identity.RequestId(), ddispTransferId, items, 0, ddispPayload, ddispMessage);
                }
                if (SUCCEEDED(hr)) hr = EncodeRapportOpack(ddispMessage, encoded);
                uint64_t timestamp = 0;
                if (SUCCEEDED(hr)) hr = GenerateSidecarRelayTimestamp(timestamp);
                if (SUCCEEDED(hr)) hr = BuildSidecarRelayDataHeader(m_Channel, timestamp, header);
                if (FAILED(hr))
                {
                    if (!ddispPayload.empty()) SecureZeroMemory(ddispPayload.data(), ddispPayload.size());
                    if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                    return hr;
                }
                const bool sent = session.SendSidecarRelayPacket(header, encoded, m_FrameTag, output);
                if (!ddispPayload.empty()) SecureZeroMemory(ddispPayload.data(), ddispPayload.size());
                if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                if (!sent) return E_FAIL;
                m_Phase = Phase::DdispWrite;
                m_WriteTarget = report.OutputPacketCount+1;
                return S_OK;
            }
            if (m_Phase == Phase::InitQueue && m_NextInitMessage < m_InitMessages.size())
            {
                if (!session.CanQueueRapportEvent()) return S_FALSE;
                RapportOpackValue header;
                RapportOpackValueClearGuard clearHeader(header);
                std::vector<uint8_t> encoded;
                HRESULT hr = EncodeRapportOpack(m_InitMessages[m_NextInitMessage], encoded);
                uint64_t timestamp = 0;
                if (SUCCEEDED(hr)) hr = GenerateSidecarRelayTimestamp(timestamp);
                if (SUCCEEDED(hr)) hr = BuildSidecarRelayDataHeader(m_Channel, timestamp, header);
                if (FAILED(hr))
                {
                    if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                    return hr;
                }
                const bool sent = session.SendSidecarRelayPacket(header, encoded, m_FrameTag, output);
                if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                if (!sent) return E_FAIL;
                ++m_NextInitMessage;
                m_Phase = Phase::InitWrite;
                m_WriteTarget = report.OutputPacketCount+1;
                return S_OK;
            }
            if (m_Phase == Phase::StartQueue)
            {
                if (!session.CanQueueRapportEvent()) return S_FALSE;
                uint32_t startTransferId = 0;
                HRESULT hr = m_Identity.GenerateTransferId(startTransferId);
                RapportOpackValue startBody, startMessage, header;
                RapportOpackValueClearGuard clearBody(startBody), clearMsg(startMessage), clearHeader(header);
                std::vector<uint8_t> startPayload, encoded;
                if (SUCCEEDED(hr))
                {
                    const uint64_t w = report.StartWidthOverride ? report.StartWidthOverride
                        : (report.StartWidth ? report.StartWidth : 1280);
                    const uint64_t h = report.StartHeightOverride ? report.StartHeightOverride
                        : (report.StartHeight ? report.StartHeight : 720);
                    // The answer is 1288x1024/1366x1024 points at scale 2. The
                    // native mode overrides this with the virtual display's
                    // half-size so the stream is 1:1 with the captured monitor.
                    const uint64_t scale = report.StartScaleOverride ? report.StartScaleOverride
                        : (report.AnswerScale ? report.AnswerScale : 1);
                    startBody = RapportOpackValue::Map({
                        { "height", RapportOpackValue::UInt(h) },
                        { "scale", RapportOpackValue::UInt(scale) },
                        { "width", RapportOpackValue::UInt(w) },
                    });
                    hr = EncodeRapportOpack(startBody, startPayload);
                }
                if (SUCCEEDED(hr))
                {
                    const std::vector<SidecarCoreTransferItemMetadata> items{
                        { 0, static_cast<uint32_t>(startPayload.size()), RapportOpackValue::String("start") }
                    };
                    hr = BuildSidecarCoreTransferMessage(
                        false, m_Identity.RequestId(), startTransferId, items, 0, startPayload, startMessage);
                }
                if (SUCCEEDED(hr)) hr = EncodeRapportOpack(startMessage, encoded);
                uint64_t timestamp = 0;
                if (SUCCEEDED(hr)) hr = GenerateSidecarRelayTimestamp(timestamp);
                if (SUCCEEDED(hr)) hr = BuildSidecarRelayDataHeader(m_Channel, timestamp, header);
                if (FAILED(hr))
                {
                    if (!startPayload.empty()) SecureZeroMemory(startPayload.data(), startPayload.size());
                    if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                    return hr;
                }
                const bool sent = session.SendSidecarRelayPacket(header, encoded, m_FrameTag, output);
                if (!startPayload.empty()) SecureZeroMemory(startPayload.data(), startPayload.size());
                if (!encoded.empty()) SecureZeroMemory(encoded.data(), encoded.size());
                if (!sent) return E_FAIL;
                m_Phase = Phase::StartWrite;
                m_WriteTarget = report.OutputPacketCount + 1;
                return S_OK;
            }
            return S_FALSE;
        }

    private:
        enum class Phase { AwaitSystemInfo, OpenWrite, OpenGrace, DisplayWrite, DdispQueue, DdispWrite, InitQueue, InitWrite, StartQueue, StartWrite, Observing };
        Phase m_Phase = Phase::AwaitSystemInfo;
        const SidecarDisplayInit* m_DisplayInit = nullptr;
        uint8_t m_FrameTag = 0x08;
        uint32_t m_Channel = 0;
        uint32_t m_InitTransferId = 0;
        bool m_RelayAckReceived = false;
        ULONGLONG m_OpenAt = 0;
        size_t m_WriteTarget = 0, m_SeenEvents = 0, m_NextInitMessage = 0;
        std::vector<RapportOpackValue> m_InitMessages;
        SidecarCoreTransferReassembler m_Reassembler{};
        SidecarAvcParsedAnswer m_ParsedAnswer{};
        NativeSidecarDisplaySessionIdentity m_Identity;
        const SidecarSessionId* m_RequestedSessionUuid = nullptr;
    };
}
