#pragma once

#include "RapportOpackStreamStart.h"
#include "SidecarAvcAnswerBinaryPlistValidator.h"

#include <string>
#include <utility>

namespace OpenSidecar
{
    // The iPadOS 18.7.8 ContinuityDisplay answer item contains `avc` Data and
    // `vers` String. The AVC bytes are the AVConference answer blob (itself a
    // binary plist); this parser only unwraps the SidecarCore item payload.
    // Successful parsing does not mean that Windows has accepted the answer
    // or that a video stream is ready.
    struct SidecarAvcNegotiationAnswer final
    {
        std::vector<uint8_t> AvcAnswer;
        std::string Version;

        SidecarAvcNegotiationAnswer() = default;
        ~SidecarAvcNegotiationAnswer() { Clear(); }
        SidecarAvcNegotiationAnswer(const SidecarAvcNegotiationAnswer&) = delete;
        SidecarAvcNegotiationAnswer& operator=(const SidecarAvcNegotiationAnswer&) = delete;

        void Clear() noexcept
        {
            if (!AvcAnswer.empty())
                SecureZeroMemory(AvcAnswer.data(), AvcAnswer.size());
            AvcAnswer.clear();
            if (!Version.empty())
                SecureZeroMemory(Version.data(), Version.size());
            Version.clear();
        }
    };

    // Parsing an AVC answer is a payload result only. It does not represent
    // Sidecar admission, successful negotiation, or video readiness.
    struct SidecarAvcParsedAnswer final
    {
        uint32_t RequestId = 0;
        uint32_t TransferId = 0;
        SidecarAvcNegotiationAnswer Payload{};

        SidecarAvcParsedAnswer() = default;
        SidecarAvcParsedAnswer(const SidecarAvcParsedAnswer&) = delete;
        SidecarAvcParsedAnswer& operator=(const SidecarAvcParsedAnswer&) = delete;
        void Clear() noexcept
        {
            RequestId = 0;
            TransferId = 0;
            Payload.Clear();
        }
    };

    inline HRESULT ParseSidecarAvcNegotiationAnswer(
        const RapportOpackValue& body,
        SidecarAvcNegotiationAnswer& answer) noexcept
    {
        answer.Clear();
        if (body.Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;

        const RapportOpackValue* avc = nullptr;
        const RapportOpackValue* version = nullptr;
        for (const auto& field : body.Dictionary)
        {
            const RapportOpackValue** slot = nullptr;
            if (field.first == "avc") slot = &avc;
            else if (field.first == "vers") slot = &version;
            if (slot)
            {
                if (*slot) return E_INVALIDARG;
                *slot = &field.second;
            }
        }
        if (!avc || avc->Kind != RapportOpackValue::Type::Data ||
            avc->Bytes.empty() || avc->Bytes.size() > RapportOpackMaximumSize ||
            !version || version->Kind != RapportOpackValue::Type::String ||
            version->Text.empty() || version->Text.size() > 32 ||
            version->Text.find('\0') != std::string::npos)
            return E_INVALIDARG;

        SidecarAvcAnswerBinaryPlistView plist{};
        if (FAILED(ValidateSidecarAvcAnswerBinaryPlist(
                avc->Bytes.data(), avc->Bytes.size(), plist)))
            return E_INVALIDARG;

        try
        {
            answer.AvcAnswer = avc->Bytes;
            answer.Version = version->Text;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            answer.Clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            answer.Clear();
            return E_FAIL;
        }
    }

    // Decode a completed SidecarCore answer item's already-reassembled data.
    // Callers remain responsible for authenticating the Rapport session and
    // correlating the enclosing transfer with the outstanding init request.
    inline HRESULT DecodeSidecarAvcNegotiationAnswerPayload(
        const uint8_t* payload, size_t payloadSize,
        SidecarAvcNegotiationAnswer& answer) noexcept
    {
        answer.Clear();
        if (!payload || payloadSize == 0 ||
            payloadSize > RapportOpackMaximumSize)
            return E_INVALIDARG;

        RapportOpackValue body{};
        RapportOpackValueClearGuard clearBody(body);
        const HRESULT decodeResult = DecodeRapportOpack(payload, payloadSize, body);
        if (FAILED(decodeResult)) return decodeResult;
        return ParseSidecarAvcNegotiationAnswer(body, answer);
    }

    // Accept only the completed type-4 reply to this request. The peer
    // allocates the response transfer ID independently from the init transfer.
    // preserved sources do not establish a reply SidecarItem type literal or
    // exact item count, so inspect completed item payloads for the documented
    // avc+vers shape and reject ambiguity instead of guessing those fields.
    // The returned value is parsed payload data, never an admission signal.
    inline HRESULT DecodeCorrelatedSidecarAvcAnswerGroup(
        const SidecarCoreTransferReassembledGroup& group,
        uint32_t expectedRequestId,
        SidecarAvcParsedAnswer& result) noexcept
    {
        result.Clear();
        if (expectedRequestId == 0 || group.RequestId != expectedRequestId)
            return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        if (group.TransferId == 0 || group.TransferId > 0x7FFFFFFF ||
            group.InitialMessageType != 4 || group.Items.empty())
            return E_INVALIDARG;

        SidecarAvcNegotiationAnswer parsed{};
        bool found = false;
        for (const auto& item : group.Items)
        {
            if (item.Data.empty()) continue;
            SidecarAvcNegotiationAnswer candidate{};
            const HRESULT hr = DecodeSidecarAvcNegotiationAnswerPayload(
                item.Data.data(), item.Data.size(), candidate);
            if (FAILED(hr)) continue;
            if (found) return E_INVALIDARG;
            found = true;
            parsed.AvcAnswer = std::move(candidate.AvcAnswer);
            parsed.Version = std::move(candidate.Version);
        }
        if (!found) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        result.RequestId = group.RequestId;
        result.TransferId = group.TransferId;
        result.Payload.AvcAnswer = std::move(parsed.AvcAnswer);
        result.Payload.Version = std::move(parsed.Version);
        return S_OK;
    }
}
