#pragma once

#include "CompanionPairVerify.h"
#include "NcmIpv6TcpRequestStream.h"
#include "NcmIpv6TcpDuplexStream.h"
#include "RapportAead.h"
#include "ReferenceHostIdentity.h"
#include "RapportFraming.h"
#include "RapportOpack.h"
#include "RapportErrorSummary.h"
#include "RapportOpackStreamStart.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    // Drives Companion Pair-Verify over one persistent TCP/NCM byte stream.
    // The owner supplies a preinitialized Pair-Verify client (and its trusted
    // credentials), and performs the actual bulk USB reads/writes.
    template<class TcpLink = NcmIpv6TcpRequestStream>
    class CompanionNcmPairVerifyImpl
    {
        struct UnansweredRapportRequest
        {
            uint32_t Xid = 0;
            std::string RequestId;
            bool BluetoothHighPriority = false;
        };

    public:
        enum class State { Empty, TcpHandshake, WaitingM1, WaitingM2, WaitingM3, WaitingM4,
            PendingM4Write, Verified, WaitingRapport,
            RapportResponseReceived, RapportSessionOpen, SendingRapportResponse,
            SendingRapportEvent, Failed };

        struct PendingRapportRequest
        {
            RapportRequestEnvelope Envelope;
            uint8_t FrameTag = 0;
        };

        using PendingRapportEvent = SidecarRelayPendingEvent;

        CompanionNcmPairVerifyImpl(CompanionPairVerifyClient& verifier,
            TcpLink& link, bool createClientIdentityProof,
            uint32_t lastRapportXid = 0)
            : m_Verifier(&verifier), m_Link(link),
              m_CreateIdentityProof(createClientIdentityProof), m_FrameDecoder(8192),
              m_RapportFrameDecoder(static_cast<uint32_t>(RapportOpackMaximumSize + RapportAeadTagSize)),
              m_LastRapportXid(lastRapportXid) {}

        CompanionNcmPairVerifyImpl(CompanionPairVerifyServer& verifier,
            TcpLink& link, bool createServerIdentityProof,
            uint32_t lastRapportXid = 0)
            : m_ServerVerifier(&verifier), m_Link(link),
              m_CreateIdentityProof(createServerIdentityProof), m_FrameDecoder(8192),
              m_RapportFrameDecoder(static_cast<uint32_t>(RapportOpackMaximumSize + RapportAeadTagSize)),
              m_LastRapportXid(lastRapportXid) {}

        ~CompanionNcmPairVerifyImpl()
        {
            SecureClearRapportResponseDataField(m_RapportResponse, "_streamKey");
        }

        State CurrentState() const { return m_State; }
        // Diagnostic: records why the pre-M2 link/frame layer failed, so a
        // Pair-Verify rejection can be attributed to transport/framing versus
        // a peer close versus the M2 crypto handler itself.
        enum class LinkStage : uint32_t {
            None = 0, FeedReject, PeerClosedPending, M2FrameRejected,
            M4FrameRejected, Other
        };
        const wchar_t* LastLinkStageLabel() const noexcept
        {
            switch (m_LastLinkStage)
            {
            case LinkStage::None: return L"none";
            case LinkStage::FeedReject: return L"frame_feed_reject";
            case LinkStage::PeerClosedPending: return L"peer_closed_pending_bytes";
            case LinkStage::M2FrameRejected: return L"m2_frame_rejected";
            case LinkStage::M4FrameRejected: return L"m4_frame_rejected";
            case LinkStage::Other: return L"other";
            }
            return L"unknown";
        }
        unsigned long long LinkDrainBytes() const noexcept { return m_LastDrainBytes; }
        unsigned long long LinkDecodedFrames() const noexcept { return m_LastDecodedFrames; }
        unsigned long long LinkDecoderPending() const noexcept { return m_LastDecoderPending; }
        bool LinkPeerClosed() const noexcept { return m_LastPeerClosed; }
        LinkStage m_LastLinkStage = LinkStage::None;
        size_t m_LastDrainBytes = 0;
        size_t m_LastDecodedFrames = 0;
        size_t m_LastDecoderPending = 0;
        bool m_LastPeerClosed = false;
        HRESULT m_LastServerHr = S_OK;
        size_t m_LastServerFrameSize = 0;
        int m_LastServerFirstByte = -1;
        uint8_t m_LastServerExpectedAuthType = 0;
        uint32_t m_LastServerM1Stage = 0;
        uint32_t m_LastServerM1Info = 0;
        const char* StateLabel() const noexcept
        {
            switch (m_State)
            {
            case State::Empty: return "empty";
            case State::TcpHandshake: return "tcp_handshake";
            case State::WaitingM1: return "waiting_m1";
            case State::WaitingM2: return "waiting_m2";
            case State::WaitingM3: return "waiting_m3";
            case State::WaitingM4: return "waiting_m4";
            case State::PendingM4Write: return "pending_m4_write";
            case State::Verified: return "verified";
            case State::WaitingRapport: return "waiting_rapport";
            case State::SendingRapportResponse: return "sending_rapport_response";
            case State::SendingRapportEvent: return "sending_rapport_event";
            case State::RapportResponseReceived: return "rapport_response_received";
            case State::RapportSessionOpen: return "rapport_session_open";
            case State::Failed: return "failed";
            }
            return "unknown";
        }
        uint8_t AuthType() const noexcept
        {
            if (m_AuthType != 0) return m_AuthType;
            return m_Verifier ? m_Verifier->AuthType() :
                (m_ServerVerifier ? m_ServerVerifier->AuthType() : 0);
        }
        const std::vector<uint8_t>* VerifiedPeerIdentifier() const noexcept
        {
            return m_Verifier ? m_Verifier->VerifiedPeerIdentifier() :
                (m_ServerVerifier ? m_ServerVerifier->VerifiedPeerIdentifier() : nullptr);
        }
        const std::array<uint8_t, 32>* VerifiedPeerSigningKey() const noexcept
        {
            return m_Verifier ? m_Verifier->VerifiedPeerSigningKey() :
                (m_ServerVerifier ? m_ServerVerifier->VerifiedPeerSigningKey() : nullptr);
        }
        NcmNtb16Receiver CloneInputReceiver() const
        { return m_Link.CloneInputReceiver(); }
        size_t RapportReceivedBytes() const noexcept { return m_RapportReceivedBytes; }
        size_t RapportEncryptedFrameCount() const noexcept { return m_RapportFrameCount; }
        size_t RapportDecryptedFrameCount() const noexcept { return m_RapportDecryptedFrames; }
        const char* RapportDecodeStage() const noexcept { return m_RapportDecodeStage; }
        bool RapportErrorCodePresent() const noexcept { return m_RapportErrorCodePresent; }
        uint64_t RapportErrorCode() const noexcept { return m_RapportErrorCode; }
        bool RapportErrorMessagePresent() const noexcept { return m_RapportErrorMessagePresent; }
        uint32_t RapportErrorTermMask() const noexcept { return m_RapportErrorTermMask; }
        size_t UnmatchedRapportResponseCount() const noexcept { return m_UnmatchedRapportResponses; }
        uint32_t LastUnmatchedResponseXid() const noexcept { return m_LastUnmatchedResponseXid; }
        bool UnmatchedErrorCodePresent() const noexcept { return m_UnmatchedErrorCodePresent; }
        uint64_t UnmatchedErrorCode() const noexcept { return m_UnmatchedErrorCode; }
        bool UnmatchedErrorMessagePresent() const noexcept { return m_UnmatchedErrorMessagePresent; }
        uint32_t UnmatchedErrorTermMask() const noexcept { return m_UnmatchedErrorTermMask; }
        void Cancel() { (void)Fail(); }
        const RapportX25519Key& ClientSendKey() const { return m_SendKey; }
        const RapportX25519Key& ClientReceiveKey() const { return m_ReceiveKey; }
        const std::array<uint8_t, 64>& IdentityProofSignature() const { return m_IdentityProof; }
        const RapportOpackValue& RapportResponse() const { return m_RapportResponse; }
        void ClearRapportResponseDataField(std::string_view fieldName) noexcept
        {
            SecureClearRapportResponseDataField(m_RapportResponse, fieldName);
        }
        uint32_t RapportRequestXid() const { return m_RapportRequestXid; }
        uint32_t ExpectedNextRapportXid() const { return NextRapportXid(m_LastRapportXid); }
        size_t PendingRapportRequestCount() const noexcept { return m_PendingRapportRequests.size(); }
        size_t UnansweredRapportRequestCount() const noexcept { return m_UnansweredRapportRequests.size(); }
        size_t PendingRapportEventCount() const noexcept { return m_PendingRapportEvents.size(); }
        const std::vector<PendingRapportEvent>& PendingRapportEvents() const noexcept
        { return m_PendingRapportEvents; }
        bool SidecarRelayOpenAttempted() const noexcept { return m_SidecarRelayOpenAttempted; }

        bool PeekPendingRapportRequest(const PendingRapportRequest*& request) const noexcept
        {
            request = m_PendingRapportRequests.empty() ? nullptr : &m_PendingRapportRequests.front();
            return request != nullptr;
        }

        bool TakePendingRapportRequest(PendingRapportRequest& request)
        {
            request = {};
            if (m_PendingRapportRequests.empty()) return false;
            request = std::move(m_PendingRapportRequests.front());
            m_PendingRapportRequests.erase(m_PendingRapportRequests.begin());
            return true;
        }

        bool PeekPendingRapportEvent(const PendingRapportEvent*& event) const noexcept
        {
            return PeekPendingRapportEventAt(0, event);
        }

        bool PeekPendingRapportEventAt(size_t index,
            const PendingRapportEvent*& event) const noexcept
        {
            event = index < m_PendingRapportEvents.size()
                ? &m_PendingRapportEvents[index] : nullptr;
            return event != nullptr;
        }

        bool TakePendingRapportEvent(PendingRapportEvent& event)
        {
            return TakePendingRapportEventAt(0, event);
        }

        bool TakePendingRapportEventAt(size_t index, PendingRapportEvent& event)
        {
            event = {};
            if (index >= m_PendingRapportEvents.size()) return false;
            event = std::move(m_PendingRapportEvents[index]);
            m_PendingRapportEvents.erase(m_PendingRapportEvents.begin() + index);
            return true;
        }

        // Take the first authenticated com.apple.sidecar event after applying
        // the structural SidecarRelay envelope decoder. Unrelated Rapport
        // events remain queued. This does not decide whether an open was
        // admitted or whether the packet belongs to a bound peer session.
        HRESULT TakePendingSidecarRelayPacket(SidecarRelayRapportPacket& packet,
            std::optional<uint32_t> expectedChannel = std::nullopt)
        {
            return TakeSidecarRelayPacketForChannel(
                m_PendingRapportEvents, packet, expectedChannel);
        }

        bool Start(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!PrepareStart() || !m_Link.Start(outputNtb)) return Fail();
            return true;
        }

        // Continue a connection established by the native USB discovery
        // pump, preserving the exact same TCP sequence and NCM stream.
        bool StartOnEstablishedTcp(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_Link.IsConnected() || !PrepareStart()) return Fail();
            return AdvanceAfterWrite(outputNtb);
        }

        // Begin the server role on an already accepted, established TCP flow.
        // The first Companion M1 arrives from the peer; no credential or
        // identity is learned from that request.
        bool StartAsServerOnEstablishedTcp(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_ServerVerifier || !m_Link.IsConnected() ||
                m_ServerVerifier->State() != CompanionPairVerifyServerState::Ready ||
                (m_CreateIdentityProof && m_ServerVerifier->AuthType() != 8)) return Fail();
            m_AuthType = m_ServerVerifier->AuthType();
            m_State = State::WaitingM1;
            return true;
        }

        bool ReadCompleted(const uint8_t* bytes, size_t size, bool usbShortPacket,
            std::vector<uint8_t>& outputNtb)
        {
            if (m_State == State::Failed) return false;
            if (!m_Link.ReadCompleted(bytes, size, usbShortPacket, outputNtb)) return Fail();
            return true;
        }

        // Receive peer-initiated control traffic without sending an application
        // request. Preserve frames (including a partial frame) coalesced with M4.
        bool BeginRapportReceive()
        {
            if (m_State != State::Verified || m_RapportStreamReady) return false;
            if (FAILED(m_RapportStream.Initialize(m_SendKey.data(), m_ReceiveKey.data(), m_SendKey.size())))
                return Fail();
            m_RapportFrameDecoder = std::move(m_FrameDecoder);
            m_RapportStreamReady = true;
            m_State = State::RapportSessionOpen;
            return AdvanceRapportMessages(false);
        }

        // Add one real Rapport request after Companion Pair-Verify has
        // completed. Sequential requests keep the same TCP and AEAD counters.
        // XIDs follow the native unsigned 32-bit counter and skip zero. The
        // initial counter can be seeded from a previously observed session
        // state; otherwise the first request is xid 1. For _systemInfo, the
        // body must come from measured local identity sources and the M4 proof
        // is inserted here.
        bool BeginRapportRequest(uint32_t xid, std::string_view requestId,
            const RapportOpackValue& body, bool bluetoothHighPriority,
            uint8_t frameTag, std::vector<uint8_t>& outputNtb)
        {
            return BeginRapportRequestImpl(xid, requestId, body,
                bluetoothHighPriority, frameTag, outputNtb, false);
        }

        // Explicit diagnostic for the authenticated callback/signature-only
        // profile, which has no auth-8 identity proof. Native _systeminfo adds
        // proofs conditionally; receiver compatibility here is still untested.
        // No caller-supplied identity/account/proof fields are accepted.
        bool BeginDiagnosticCallbackSystemInfo(uint32_t xid,
            std::string_view localName, std::vector<uint8_t>& outputNtb,
            bool includeRdLinkService = true)
        {
            outputNtb.clear();
            if (!m_Verifier || m_Verifier->AuthTypePresent() || m_AuthType != 0 ||
                m_Verifier->M3Profile() != CompanionM3ProofProfile::SignatureOnly ||
                m_CreateIdentityProof || localName.empty() || localName.size() > 128 ||
                std::any_of(localName.begin(), localName.end(),
                    [](unsigned char c) { return c < 0x20 || c > 0x7e; })) return false;
            auto body = RapportOpackValue::Map({
                { "name", RapportOpackValue::String(std::string(localName)) }
            });
            if (includeRdLinkService)
                body.Dictionary.emplace_back("_clSrv", RapportOpackValue::String("_rdlink._tcp"));
            return BeginRapportRequestImpl(xid, "_systemInfo", body, false, 0x08,
                outputNtb, true);
        }

        // Send RDLink `_systemInfo` with authentic cloned Mac identity fields
        // (`_idsID`, `model`, `osVer`) so `rapportd` / `RPRemoteDisplayDaemon`
        // populates `RPRemoteDisplayDevice.idsDeviceIdentifier` and `SidecarRelay`
        // resolves `senderID` + `destinationDevice`.
        bool BeginRdlinkSystemInfo(uint32_t xid,
            std::string_view localName, std::string_view idsDeviceId,
            std::vector<uint8_t>& outputNtb)
        {
            if (idsDeviceId.empty())
                return BeginDiagnosticCallbackSystemInfo(xid, localName, outputNtb);
            outputNtb.clear();
            if (!m_Verifier || m_Verifier->AuthTypePresent() || m_AuthType != 0 ||
                m_Verifier->M3Profile() != CompanionM3ProofProfile::SignatureOnly ||
                m_CreateIdentityProof || localName.empty() || localName.size() > 128 ||
                std::any_of(localName.begin(), localName.end(),
                    [](unsigned char c) { return c < 0x20 || c > 0x7e; })) return false;
            const auto body = RapportOpackValue::Map({
                { "name", RapportOpackValue::String(std::string(localName)) },
                { "model", RapportOpackValue::String(ReferenceHostModel()) },
                { "osVer", RapportOpackValue::String("14.8.9") },
                { "_i", RapportOpackValue::String(std::string(idsDeviceId)) },
                { "_idsID", RapportOpackValue::String(std::string(idsDeviceId)) },
                { "_clSrv", RapportOpackValue::String("_rdlink._tcp") }
            });
            return BeginRapportRequestImpl(xid, "_systemInfo", body, false, 0x08,
                outputNtb, true);
        }

    private:
        bool BeginRapportRequestImpl(uint32_t xid, std::string_view requestId,
            const RapportOpackValue& body, bool bluetoothHighPriority,
            uint8_t frameTag, std::vector<uint8_t>& outputNtb,
            bool diagnosticCallbackSystemInfo)
        {
            outputNtb.clear();
            if ((m_State != State::Verified && m_State != State::RapportResponseReceived &&
                    m_State != State::RapportSessionOpen) ||
                xid == 0 || requestId.empty() ||
                (frameTag != 0x08 && frameTag != 0x0C) ||
                body.Kind != RapportOpackValue::Type::Dictionary) return false;
            if (xid != NextRapportXid(m_LastRapportXid)) return false;
            RapportOpackValue requestBody = body;
            if (requestId == "_systemInfo" && !diagnosticCallbackSystemInfo)
            {
                if (m_AuthType != 8 || !m_CreateIdentityProof || !m_IdentityProofReady ||
                    std::any_of(requestBody.Dictionary.begin(), requestBody.Dictionary.end(),
                        [](const auto& entry) { return entry.first == "_sigRP"; })) return false;
                requestBody.Dictionary.emplace_back("_sigRP",
                    RapportOpackValue::Data(std::vector<uint8_t>(m_IdentityProof.begin(), m_IdentityProof.end())));
            }
            std::vector<uint8_t> plaintext, encrypted;
            if ((!m_RapportStreamReady &&
                    FAILED(m_RapportStream.Initialize(m_SendKey.data(), m_ReceiveKey.data(), m_SendKey.size()))) ||
                FAILED(EncodeRapportRequestEnvelope(xid, requestId, requestBody,
                    bluetoothHighPriority, plaintext)) ||
                FAILED(m_RapportStream.EncryptFrame(frameTag, plaintext.data(), plaintext.size(), encrypted)) ||
                !m_Link.AppendRequest(encrypted.data(), encrypted.size(), outputNtb)) return Fail();
            SecureZeroMemory(plaintext.data(), plaintext.size());
            m_RapportRequestXid = xid;
            m_RapportDecodeStage = "awaiting_frame";
            m_RapportErrorCodePresent = false;
            m_RapportErrorCode = 0;
            m_RapportErrorMessagePresent = false;
            m_RapportErrorTermMask = 0;
            m_LastRapportXid = xid;
            m_RapportStreamReady = true;
            ClearRapportResponseDataField("_streamKey");
            m_RapportResponse = {};
            m_RapportFrameCount = 0;
            m_State = State::WaitingRapport;
            return true;
        }

    public:
        // Reply to a peer-originated request on this verified Rapport stream.
        // The peer's xid is echoed; our outbound request counter is unchanged.
        // `_systemInfo` responses include this Pair-Verify session's auth-8
        // identity proof, and reject caller-supplied duplicate signatures.
        bool SendRapportResponse(const PendingRapportRequest& request,
            const RapportOpackValue& body, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!CanSendRapportResponse() || request.Envelope.Xid == 0 ||
                request.Envelope.RequestId.empty() ||
                body.Kind != RapportOpackValue::Type::Dictionary) return false;
            const auto awaiting = std::find_if(m_UnansweredRapportRequests.begin(),
                m_UnansweredRapportRequests.end(), [&](const auto& item) {
                    return item.Xid == request.Envelope.Xid &&
                        item.RequestId == request.Envelope.RequestId &&
                        item.BluetoothHighPriority == request.Envelope.BluetoothHighPriority;
                });
            if (awaiting == m_UnansweredRapportRequests.end()) return false;

            const RapportOpackValue* responseBody = &body;
            RapportOpackValue signedSystemInfo;
            if (request.Envelope.RequestId == "_systemInfo")
            {
                if (m_AuthType != 8 || !m_CreateIdentityProof || !m_IdentityProofReady ||
                    std::any_of(body.Dictionary.begin(), body.Dictionary.end(),
                        [](const auto& entry) { return entry.first == "_sigRP"; })) return false;
                try
                {
                    signedSystemInfo = body;
                    signedSystemInfo.Dictionary.emplace_back("_sigRP",
                        RapportOpackValue::Data(std::vector<uint8_t>(
                            m_IdentityProof.begin(), m_IdentityProof.end())));
                }
                catch (...) { return false; }
                responseBody = &signedSystemInfo;
            }

            std::vector<uint8_t> plaintext, encrypted;
            const uint8_t frameTag = request.Envelope.BluetoothHighPriority ? 0x0C : 0x08;
            if (FAILED(EncodeRapportResponseEnvelope(request.Envelope.Xid, *responseBody, plaintext)) ||
                FAILED(m_RapportStream.EncryptFrame(frameTag, plaintext.data(), plaintext.size(), encrypted)) ||
                encrypted.empty() || !m_Link.AppendRequest(encrypted.data(), encrypted.size(), outputNtb))
            {
                if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
                return Fail();
            }
            if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
            m_UnansweredRapportRequests.erase(awaiting);
            m_RapportRequestXid = 0;
            m_RapportFrameCount = 0;
            m_State = State::SendingRapportResponse;
            return true;
        }

        bool CanSendRapportResponse() const noexcept
        {
            return m_RapportStreamReady &&
                (m_State == State::RapportResponseReceived ||
                    m_State == State::RapportSessionOpen);
        }

        // Queue one unsolicited event on the established authenticated
        // Rapport stream. Each event carries a per-connection monotonic XID
        // (the macOS Rapport event envelope always includes _x; see
        // EncodeRapportEventEnvelope), and uses the same AEAD nonce sequence
        // and TCP/NCM stream as requests and responses.
        bool SendRapportEvent(std::string_view eventId,
            const RapportOpackValue& body, uint8_t frameTag,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_RapportStreamReady ||
                (m_State != State::RapportSessionOpen &&
                    m_State != State::RapportResponseReceived) ||
                eventId.empty() || (frameTag != 0x08 && frameTag != 0x0C) ||
                (body.Kind != RapportOpackValue::Type::Dictionary &&
                    body.Kind != RapportOpackValue::Type::IntegerDictionary) ||
                !m_UnansweredRapportRequests.empty() ||
                !m_PendingRapportRequests.empty())
                return false;

            const uint32_t eventXid = NextRapportXid(m_LastRapportXid);
            std::vector<uint8_t> plaintext, encrypted;
            if (FAILED(EncodeRapportEventEnvelope(eventXid, eventId, body, plaintext)))
                return false;
            if (FAILED(m_RapportStream.EncryptFrame(frameTag, plaintext.data(),
                    plaintext.size(), encrypted)) || encrypted.empty() ||
                !m_Link.AppendRequest(encrypted.data(), encrypted.size(), outputNtb) ||
                outputNtb.empty())
            {
                if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
                if (!encrypted.empty()) SecureZeroMemory(encrypted.data(), encrypted.size());
                outputNtb.clear();
                return Fail();
            }
            SecureZeroMemory(plaintext.data(), plaintext.size());
            SecureZeroMemory(encrypted.data(), encrypted.size());
            m_LastRapportXid = eventXid;
            m_OutgoingEventXid = eventXid;
            m_RapportRequestXid = 0;
            m_RapportFrameCount = 0;
            ClearRapportResponseDataField("_streamKey");
            m_RapportResponse = {};
            m_State = State::SendingRapportEvent;
            return true;
        }

        template<class T, class = void> struct HasCanAppend : std::false_type {};
        template<class T> struct HasCanAppend<T,
            std::void_t<decltype(std::declval<const T&>().CanAppend())>> : std::true_type {};

        bool CanQueueRapportEvent() const noexcept
        {
            if constexpr (HasCanAppend<TcpLink>::value)
            {
                if (!m_Link.CanAppend()) return false;
            }
            return m_RapportStreamReady &&
                (m_State == State::RapportSessionOpen ||
                    m_State == State::RapportResponseReceived) &&
                m_UnansweredRapportRequests.empty() &&
                m_PendingRapportRequests.empty();
        }

        // Send one SidecarRelay packet as the com.apple.sidecar Rapport event.
        // Header fields remain caller-supplied because the service/channel
        // values are session-specific and must come from a verified source.
        bool SendSidecarRelayPacket(const RapportOpackValue& header,
            const std::optional<std::vector<uint8_t>>& sidecarCoreOpackData,
            uint8_t frameTag, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            RapportOpackValue packetEnvelope;
            if (FAILED(BuildSidecarRelayPacketEnvelope(header,
                    sidecarCoreOpackData, packetEnvelope)))
                return false;
            return SendRapportEvent("com.apple.sidecar", packetEnvelope,
                frameTag, outputNtb);
        }

        // Begin the Sidecar display relay session using the observed local
        // service name and a fresh random 31-bit channel. The channel is
        // returned only after the event has been queued successfully.
        bool SendSidecarRelayOpen(uint32_t& channel, uint8_t frameTag,
            std::vector<uint8_t>& outputNtb)
        {
            channel = 0;
            outputNtb.clear();
            if (m_SidecarRelayOpenAttempted) return false;
            uint32_t candidateChannel = 0;
            // A reconnect must reuse the existing SidecarRelay channel
            // (macOS logs "Reconnecting to IDS ... (<channel>)"). A fresh
            // channel for an existing display session makes iPadOS close the
            // Sidecar app.
            wchar_t requestedChannel[32]{};
            bool hasRequestedChannel = false;
            if (GetEnvironmentVariableW(L"OPENSIDECAR_RELAY_CHANNEL",
                    requestedChannel,
                    static_cast<DWORD>(std::size(requestedChannel))) > 0)
            {
                const unsigned long parsed = wcstoul(requestedChannel, nullptr, 10);
                if (parsed > 0 && parsed <= 0x7FFFFFFFul)
                {
                    candidateChannel = static_cast<uint32_t>(parsed);
                    hasRequestedChannel = true;
                }
            }
            if (!hasRequestedChannel &&
                FAILED(GenerateSidecarRelayChannel(candidateChannel)))
                return false;
            uint64_t timestamp = 0;
            if (FAILED(GenerateSidecarRelayTimestamp(timestamp)))
                return false;
            RapportOpackValue header;
            if (FAILED(BuildSidecarRelayOpenHeader(candidateChannel, timestamp, header)))
                return false;
            const std::optional<std::vector<uint8_t>> noBody = std::nullopt;
            if (!SendSidecarRelayPacket(header, noBody, frameTag, outputNtb))
                return false;
            channel = candidateChannel;
            m_SidecarRelayChannel = candidateChannel;
            m_SidecarRelayOpenAttempted = true;
            return true;
        }

        uint32_t ActiveSidecarRelayChannel() const noexcept { return m_SidecarRelayChannel; }

        // Encode one SidecarCore type-3/type-4 message and carry it in the
        // observed SidecarRelay type-7 data packet. Caller owns transfer
        // ordering, retransmission policy, and response correlation.
        bool SendSidecarCoreTransferMessage(const RapportOpackValue& message,
            uint8_t frameTag, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (FAILED(ValidateSidecarCoreTransferMessage(message)))
                return false;
            std::vector<uint8_t> messageData;
            if (FAILED(EncodeRapportOpack(message, messageData)))
                return false;
            RapportOpackValue header;
            uint64_t timestamp = 0;
            if (!m_SidecarRelayOpenAttempted ||
                FAILED(GenerateSidecarRelayTimestamp(timestamp)) ||
                FAILED(BuildSidecarRelayDataHeader(m_SidecarRelayChannel,
                    timestamp, header)))
            {
                if (!messageData.empty()) SecureZeroMemory(messageData.data(), messageData.size());
                return false;
            }
            std::optional<std::vector<uint8_t>> body(std::move(messageData));
            const bool sent = SendSidecarRelayPacket(header, body, frameTag, outputNtb);
            if (body && !body->empty()) SecureZeroMemory(body->data(), body->size());
            return sent;
        }

        bool PrepareRetransmission(std::vector<uint8_t>& outputNtb)
        {
            if (m_State == State::Failed || m_State == State::Verified) return false;
            return m_Link.PrepareRetransmission(outputNtb);
        }

        // Call after a returned NTB completed bulk OUT successfully.
        void OutputWriteCompleted() { m_Link.OutputWriteCompleted(); }

        // Advance app framing after the corresponding TCP ACK/response has
        // been written. A nonempty output NTB is the next bulk OUT transfer.
        bool AdvanceAfterWrite(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State == State::WaitingRapport) return AdvanceRapportMessages(true);
            if (m_State == State::SendingRapportResponse ||
                m_State == State::SendingRapportEvent ||
                m_State == State::RapportSessionOpen ||
                m_State == State::RapportResponseReceived) return AdvanceRapportMessages(false);
            if (m_ServerVerifier && (m_State == State::WaitingM1 || m_State == State::WaitingM3))
                return AdvanceServerPairVerify(outputNtb);
            if (m_ServerVerifier && m_State == State::PendingM4Write)
            {
                const HRESULT hr = m_ServerVerifier->FinishM4Write(m_CreateIdentityProof,
                    m_SendKey, m_ReceiveKey, m_IdentityProof);
                if (FAILED(hr)) return Fail();
                m_IdentityProofReady = m_CreateIdentityProof;
                m_State = State::Verified;
                return true;
            }
            if (m_State == State::TcpHandshake && m_Link.IsConnected())
            {
                if (!m_Link.AppendRequest(m_M1.data(), m_M1.size(), outputNtb)) return Fail();
                m_M1.clear();
                m_State = State::WaitingM2;
                return true;
            }
            if (m_State == State::TcpHandshake) return true;
            if (m_State != State::WaitingM2 && m_State != State::WaitingM4) return false;

            std::vector<uint8_t> received;
            m_Link.DrainResponse(received);
            m_LastDrainBytes += received.size();
            std::vector<std::vector<uint8_t>> decoded;
            if (m_FrameDecoder.Feed(received.data(), received.size(), decoded) !=
                RapportFrameFeedResult::Accepted) { m_LastLinkStage = LinkStage::FeedReject; return Fail(); }
            m_LastDecodedFrames += decoded.size();
            try
            {
                for (auto& frame : decoded) m_PendingFrames.push_back(std::move(frame));
            }
            catch (...) { m_LastLinkStage = LinkStage::Other; return Fail(); }
            if (m_PendingFrames.empty())
            {
                m_LastPeerClosed = m_Link.IsPeerClosed();
                m_LastDecoderPending = m_FrameDecoder.PendingBytes();
                if (m_LastPeerClosed &&
                    m_FrameDecoder.PendingBytes() != 0) { m_LastLinkStage = LinkStage::PeerClosedPending; return Fail(); }
                return true;
            }

            std::vector<uint8_t> frame = std::move(m_PendingFrames.front());
            m_PendingFrames.erase(m_PendingFrames.begin());
            if (m_State == State::WaitingM2)
            {
                std::vector<uint8_t> m3;
                if (!m_Verifier || FAILED(m_Verifier->ReceiveM2Frame(frame.data(), frame.size(), m3)) || m3.empty() ||
                    !m_Link.AppendRequest(m3.data(), m3.size(), outputNtb)) { m_LastLinkStage = LinkStage::M2FrameRejected; return Fail(); }
                m_State = State::WaitingM4;
                return true;
            }

                if (!m_Verifier || FAILED(m_Verifier->FinishM4Frame(frame.data(), frame.size(),
                    m_CreateIdentityProof, m_SendKey, m_ReceiveKey, m_IdentityProof))) { m_LastLinkStage = LinkStage::M4FrameRejected; return Fail(); }
            m_IdentityProofReady = m_CreateIdentityProof;
            m_State = State::Verified;
            return true;
        }

    private:
        bool PrepareStart()
        {
            if (!m_Verifier || m_State != State::Empty) return false;
            CompanionPairVerifyM1 m1{};
            if (FAILED(m_Verifier->Start(m1)) || m1.WireFrame.empty()) return false;
            m_AuthType = m1.AuthType;
            m_M1 = std::move(m1.WireFrame);
            m_State = State::TcpHandshake;
            return true;
        }

        bool Fail()
        {
            m_IdentityProof.fill(0);
            m_SendKey.fill(0);
            m_ReceiveKey.fill(0);
            m_RapportStream.Clear();
            m_RapportStreamReady = false;
            m_RapportFrameDecoder.Reset();
            ClearRapportResponseDataField("_streamKey");
            m_RapportResponse = {};
            m_RapportRequestXid = 0;
            m_PendingRapportRequests.clear();
            m_PendingRapportEvents.clear();
            m_UnansweredRapportRequests.clear();
            m_IdentityProofReady = false;
            if (m_Verifier) m_Verifier->Cancel();
            if (m_ServerVerifier) m_ServerVerifier->Cancel();
            if (!m_M1.empty()) SecureZeroMemory(m_M1.data(), m_M1.size());
            m_M1.clear();
            for (auto& frame : m_PendingFrames)
                if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
            m_PendingFrames.clear();
            m_FrameDecoder.Reset();
            m_State = State::Failed;
            return false;
        }

        bool AdvanceServerPairVerify(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            std::vector<uint8_t> received;
            m_Link.DrainResponse(received);
            m_LastDrainBytes += received.size();
            std::vector<std::vector<uint8_t>> decoded;
            if (m_FrameDecoder.Feed(received.data(), received.size(), decoded) !=
                RapportFrameFeedResult::Accepted) { m_LastLinkStage = LinkStage::FeedReject; return Fail(); }
            m_LastDecodedFrames += decoded.size();
            for (auto& frame : decoded) m_PendingFrames.push_back(std::move(frame));
            if (m_PendingFrames.empty())
            {
                m_LastPeerClosed = m_Link.IsPeerClosed();
                m_LastDecoderPending = m_FrameDecoder.PendingBytes();
                if (m_LastPeerClosed && m_FrameDecoder.PendingBytes() != 0) { m_LastLinkStage = LinkStage::PeerClosedPending; return Fail(); }
                return true;
            }
            std::vector<uint8_t> reply;
            HRESULT hr = E_UNEXPECTED;
            auto frame = std::move(m_PendingFrames.front());
            m_PendingFrames.erase(m_PendingFrames.begin());
            m_LastServerFrameSize = frame.size();
            m_LastServerFirstByte = frame.empty() ? -1 : static_cast<int>(frame[0]);
            m_LastServerExpectedAuthType = m_ServerVerifier->AuthType();
            if (m_State == State::WaitingM1)
            {
                hr = m_ServerVerifier->ReceiveM1Frame(frame.data(), frame.size(), reply,
                    &m_LastServerM1Stage, &m_LastServerM1Info);
                m_LastServerHr = hr;
                if (SUCCEEDED(hr)) m_State = State::WaitingM3;
                else m_LastLinkStage = LinkStage::M2FrameRejected;
            }
            else if (m_State == State::WaitingM3)
            {
                hr = m_ServerVerifier->ReceiveM3Frame(frame.data(), frame.size(), reply);
                m_LastServerHr = hr;
                if (SUCCEEDED(hr)) m_State = State::PendingM4Write;
                else m_LastLinkStage = LinkStage::M4FrameRejected;
            }
            if (FAILED(hr) || reply.empty() ||
                !m_Link.AppendRequest(reply.data(), reply.size(), outputNtb)) return Fail();
            return true;
        }

        bool AdvanceRapportMessages(bool awaitingResponse)
        {
            std::vector<uint8_t> received;
            m_Link.DrainResponse(received);
            m_RapportReceivedBytes += received.size();
            std::vector<std::vector<uint8_t>> frames;
            if (m_RapportFrameDecoder.Feed(received.data(), received.size(), frames) !=
                RapportFrameFeedResult::Accepted) return Fail();
            if (!m_PendingFrames.empty())
            {
                // These complete frames precede any bytes still on the TCP flow.
                try
                {
                    m_PendingFrames.insert(m_PendingFrames.end(),
                        std::make_move_iterator(frames.begin()), std::make_move_iterator(frames.end()));
                }
                catch (...) { return Fail(); }
                frames.swap(m_PendingFrames);
                m_PendingFrames.clear();
            }
            bool matchedResponse = false;
            for (const auto& frame : frames)
            {
                if (++m_RapportFrameCount > 64) return Fail();
                std::vector<uint8_t> plaintext;
                uint8_t tag = 0;
                if (FAILED(m_RapportStream.DecryptFrame(frame.data(), frame.size(), tag, plaintext)))
                    return Fail();
                ++m_RapportDecryptedFrames;
                m_RapportDecodeStage = "opack_decode";
                RapportOpackValue envelope;
                uint8_t messageType = 0;
                const HRESULT decodeResult = DecodeRapportOpack(plaintext.data(), plaintext.size(), envelope);
                SecureZeroMemory(plaintext.data(), plaintext.size());
                if (FAILED(decodeResult))
                {
                    SecureClearRapportResponseDataField(envelope, "_streamKey");
                    return Fail();
                }
                m_RapportDecodeStage = "envelope_type";
                if (FAILED(ReadRapportEnvelopeType(envelope, messageType)))
                {
                    SecureClearRapportResponseDataField(envelope, "_streamKey");
                    return Fail();
                }
                if (messageType == RapportEnvelopeEventType)
                {
                    RapportEventEnvelope event;
                    if (m_PendingRapportEvents.size() >= 64 ||
                        FAILED(ReadRapportEventEnvelope(envelope, event)))
                    {
                        SecureClearRapportResponseDataField(envelope, "_streamKey");
                        return Fail();
                    }
                    try { m_PendingRapportEvents.push_back({ std::move(event), tag }); }
                    catch (...) { return Fail(); }
                    continue;
                }
                uint32_t xid = 0;
                m_RapportDecodeStage = "envelope_xid";
                if (FAILED(ReadRapportEnvelopeXid(envelope, xid)) || xid == 0)
                {
                    SecureClearRapportResponseDataField(envelope, "_streamKey");
                    return Fail();
                }
                if (messageType == RapportEnvelopeRequestType)
                {
                    RapportRequestEnvelope request;
                    if (m_PendingRapportRequests.size() >= 16 ||
                        m_UnansweredRapportRequests.size() >= 16 ||
                        FAILED(ReadRapportRequestEnvelope(envelope, request))) return Fail();
                    if (std::any_of(m_UnansweredRapportRequests.begin(), m_UnansweredRapportRequests.end(),
                            [&](const auto& item) { return item.Xid == request.Xid; })) return Fail();
                    try
                    {
                        PendingRapportRequest pending{};
                        pending.Envelope = std::move(request);
                        pending.FrameTag = tag;
                        m_UnansweredRapportRequests.push_back({ pending.Envelope.Xid,
                            pending.Envelope.RequestId, pending.Envelope.BluetoothHighPriority });
                        m_PendingRapportRequests.push_back(std::move(pending));
                    }
                    catch (...) { return Fail(); }
                    continue;
                }
                const RapportResponseDataFieldClearGuard clearStreamKey(
                    envelope, "_streamKey");
                m_RapportDecodeStage = "response_type";
                if (messageType != RapportEnvelopeResponseType) return Fail();
                m_RapportDecodeStage = "unmatched_response";
                if (awaitingResponse && xid == m_RapportRequestXid && !matchedResponse)
                {
                    for (const auto& entry : envelope.Dictionary)
                    {
                        if (entry.first == "_ec" &&
                            entry.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                        {
                            m_RapportErrorCodePresent = true;
                            m_RapportErrorCode = entry.second.Integer;
                        }
                        if (entry.first == "_em")
                        {
                            m_RapportErrorMessagePresent = true;
                            if (entry.second.Kind == RapportOpackValue::Type::String)
                                m_RapportErrorTermMask |= SummarizeRapportErrorTerms(entry.second.Text);
                            else if (entry.second.Kind == RapportOpackValue::Type::Data && !entry.second.Bytes.empty())
                                m_RapportErrorTermMask |= SummarizeRapportErrorTerms(std::string_view(
                                    reinterpret_cast<const char*>(entry.second.Bytes.data()), entry.second.Bytes.size()));
                        }
                    }
                    bool rejected = false;
                    m_RapportDecodeStage = "response_error_schema";
                    if (FAILED(ReadRapportResponseError(envelope, rejected))) return Fail();
                    if (rejected)
                    {
                        m_RapportDecodeStage = "peer_rejected";
                        return Fail();
                    }
                    m_RapportDecodeStage = "response_accepted";
                    m_RapportResponse = std::move(envelope);
                    matchedResponse = true;
                }
                else
                {
                    ++m_UnmatchedRapportResponses;
                    m_LastUnmatchedResponseXid = xid;
                    for (const auto& entry : envelope.Dictionary)
                    {
                        if (entry.first == "_ec" &&
                            entry.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                        {
                            m_UnmatchedErrorCodePresent = true;
                            m_UnmatchedErrorCode = entry.second.Integer;
                        }
                        if (entry.first == "_em")
                        {
                            m_UnmatchedErrorMessagePresent = true;
                            if (entry.second.Kind == RapportOpackValue::Type::String)
                                m_UnmatchedErrorTermMask |= SummarizeRapportErrorTerms(entry.second.Text);
                            else if (entry.second.Kind == RapportOpackValue::Type::Data && !entry.second.Bytes.empty())
                                m_UnmatchedErrorTermMask |= SummarizeRapportErrorTerms(std::string_view(
                                    reinterpret_cast<const char*>(entry.second.Bytes.data()), entry.second.Bytes.size()));
                        }
                    }
                }
            }
            if (matchedResponse)
            {
                m_State = State::RapportResponseReceived;
                return true;
            }
            if (!awaitingResponse && (m_State == State::SendingRapportResponse ||
                    m_State == State::SendingRapportEvent))
            {
                m_State = State::RapportSessionOpen;
            }
            if (m_Link.IsPeerClosed()) return Fail();
            return true;
        }

        CompanionPairVerifyClient* m_Verifier = nullptr;
        CompanionPairVerifyServer* m_ServerVerifier = nullptr;
        TcpLink& m_Link;
        bool m_CreateIdentityProof;
        State m_State = State::Empty;
        RapportFrameDecoder m_FrameDecoder;
        RapportFrameDecoder m_RapportFrameDecoder;
        RapportAeadStream m_RapportStream;
        RapportX25519Key m_SendKey{};
        RapportX25519Key m_ReceiveKey{};
        std::array<uint8_t, 64> m_IdentityProof{};
        std::vector<uint8_t> m_M1;
        std::vector<std::vector<uint8_t>> m_PendingFrames;
        std::vector<PendingRapportRequest> m_PendingRapportRequests;
        std::vector<PendingRapportEvent> m_PendingRapportEvents;
        std::vector<UnansweredRapportRequest> m_UnansweredRapportRequests;
        RapportOpackValue m_RapportResponse;
        uint32_t m_RapportRequestXid = 0;
        uint32_t m_LastRapportXid = 0;
        uint32_t m_OutgoingEventXid = 0;
        size_t m_RapportReceivedBytes = 0;
        size_t m_RapportDecryptedFrames = 0;
        const char* m_RapportDecodeStage = "not_started";
        bool m_RapportErrorCodePresent = false;
        uint64_t m_RapportErrorCode = 0;
        bool m_RapportErrorMessagePresent = false;
        uint32_t m_RapportErrorTermMask = 0;
        size_t m_UnmatchedRapportResponses = 0;
        uint32_t m_LastUnmatchedResponseXid = 0;
        bool m_UnmatchedErrorCodePresent = false;
        uint64_t m_UnmatchedErrorCode = 0;
        bool m_UnmatchedErrorMessagePresent = false;
        uint32_t m_UnmatchedErrorTermMask = 0;
        uint32_t m_RapportFrameCount = 0;
        uint8_t m_AuthType = 0;
        bool m_IdentityProofReady = false;
        bool m_RapportStreamReady = false;
        bool m_SidecarRelayOpenAttempted = false;
        uint32_t m_SidecarRelayChannel = 0;
    };

    using CompanionNcmPairVerify = CompanionNcmPairVerifyImpl<NcmIpv6TcpRequestStream>;
    using CompanionNcmDuplexPairVerify = CompanionNcmPairVerifyImpl<NcmIpv6TcpDuplexStream>;
}
