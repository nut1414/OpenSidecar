#include "RapportSessionStart.h"
#include "RapportErrorSummary.h"
#include "RapportOpackStreamStart.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <vector>

namespace
{
    bool Check(bool condition, const char* name)
    {
        if (condition) return true;
        std::fprintf(stderr, "FAIL: %s\n", name);
        return false;
    }

    bool TestSidecarCoreTransferTypeConsistency()
    {
        using namespace OpenSidecar;
        RapportOpackValue itemType{};
        itemType.Kind = RapportOpackValue::Type::String;
        itemType.Text = "init";
        const std::vector<SidecarCoreTransferItemMetadata> metadata{
            { 0, 3, std::move(itemType) }
        };
        const std::vector<uint8_t> firstBytes{ 'a' };
        const std::vector<uint8_t> remainingBytes{ 'b', 'c' };
        const std::vector<uint8_t> retryBytes{ 'x', 'y', 'z' };
        RapportOpackValue first{};
        RapportOpackValue mixedType{};
        RapportOpackValue conflictingMetadata{};
        RapportOpackValue continuation{};
        RapportOpackValue retry{};
        if (FAILED(BuildSidecarCoreTransferMessage(false, 0x10203040, 77,
                metadata, 0, firstBytes, first)) ||
            FAILED(BuildSidecarCoreTransferMessage(true, 0x10203040, 77,
                metadata, 0, remainingBytes, mixedType)) ||
            FAILED(BuildSidecarCoreTransferMessage(false, 0x10203040, 77,
                { { 0, 3, RapportOpackValue::String("other") } }, 0,
                remainingBytes, conflictingMetadata)) ||
            FAILED(BuildSidecarCoreTransferMessage(false, 0x10203040, 77,
                {}, 0, remainingBytes, continuation)) ||
            FAILED(BuildSidecarCoreTransferMessage(false, 0x10203040, 77,
                metadata, 0, retryBytes, retry)))
            return false;

        SidecarCoreTransferReassemblerLimits limits{};
        limits.MaximumBytesPerGroup = retryBytes.size();
        limits.MaximumAggregateBytes = retryBytes.size();
        SidecarCoreTransferReassembler reassembler(limits);
        SidecarCoreTransferReassembledGroup completed{};
        if (reassembler.Accept(first, completed) != S_FALSE ||
            reassembler.Accept(conflictingMetadata, completed) != E_INVALIDARG ||
            reassembler.Accept(continuation, completed) != E_INVALIDARG ||
            reassembler.Accept(retry, completed) != S_OK)
            return false;

        // Conflicting metadata discards and wipes the keyed group, releases
        // its full reservation, and permits a fresh same-ID attempt.
        if (completed.Items.empty() ||
            completed.RequestId != 0x10203040 || completed.TransferId != 77 ||
            completed.InitialMessageType != 3 || completed.Items.size() != 1 ||
            completed.Items[0].ItemId != 0 || completed.Items[0].Type != "init" ||
            completed.Items[0].Data != retryBytes)
            return false;

        reassembler.Reset();
        if (reassembler.Accept(first, completed) != S_FALSE ||
            reassembler.Accept(mixedType, completed) != E_INVALIDARG ||
            reassembler.Accept(continuation, completed) != E_INVALIDARG ||
            reassembler.Accept(retry, completed) != S_OK || completed.Items.size() != 1)
            return false;
        return true;
    }
}

int wmain()
{
    using namespace OpenSidecar;
    bool ok = true;

    ok &= Check(SummarizeRapportErrorTerms("No REQUEST handler for com.example.synthetic") ==
        ((uint32_t{1} << 24) | (uint32_t{1} << 3) | (uint32_t{1} << 1)),
        "error summary returns only allowlisted case-insensitive terms");
    ok &= Check(SummarizeRapportErrorTerms("servicex identityx requestx private-token-123") == 0 &&
        SummarizeRapportErrorTerms("") == 0,
        "error summary does not match partial words or retain unknown text");
    const std::string binaryError("Missing\0_sid", 12);
    ok &= Check(SummarizeRapportErrorTerms(binaryError) ==
        ((uint32_t{1} << 7) | (uint32_t{1} << 21)),
        "error summary handles bounded data with embedded zero");
    ok &= Check(SummarizeRapportErrorTerms(std::string(4097, 'a') + " denied") == 0,
        "error summary bounds diagnostic work");

    ok &= Check(TestSidecarCoreTransferTypeConsistency(),
        "SidecarCore transfer slices keep one message type and discard mixed groups");

    const NativeRapportSessionStart request{
        "com.example.synthetic", 42, true
    };
    constexpr std::array<uint8_t, 79> expected{
        0xe5,0x42,0x5f,0x63,0xe3,0x45,0x5f,0x73,0x72,0x76,0x54,0x55,
        0x63,0x6f,0x6d,0x2e,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x2e,
        0x73,0x79,0x6e,0x74,0x68,0x65,0x74,0x69,0x63,0x44,0x5f,0x73,
        0x69,0x64,0x30,0x2a,0x45,0x5f,0x62,0x74,0x48,0x50,0x01,0x42,
        0x5f,0x69,0x4d,0x5f,0x73,0x65,0x73,0x73,0x69,0x6f,0x6e,0x53,
        0x74,0x61,0x72,0x74,0x42,0x5f,0x74,0x0a,0x42,0x5f,0x78,0x0f,
        0x45,0x5f,0x62,0x74,0x48,0x50,0x02
    };
    std::vector<uint8_t> payload;
    ok &= Check(SUCCEEDED(EncodeNativeRapportSessionStart(request, 7, false, payload)),
        "encode generic native session-start request");
    ok &= Check(payload.size() == expected.size() &&
        std::equal(payload.begin(), payload.end(), expected.begin()),
        "matches independently generated Python OPACK fixture");

    RapportOpackValue body;
    ok &= Check(SUCCEEDED(BuildNativeRapportSessionStartBody(request, body)) &&
        body.Kind == RapportOpackValue::Type::Dictionary && body.Dictionary.size() == 3,
        "body has exact generic native fields");

    const auto sidecarRequest = MakeNativeSidecarRapportSessionStart(9, false);
    ok &= Check(sidecarRequest.ServiceType == "com.apple.sidecar" &&
        sidecarRequest.SessionId == 9 && !sidecarRequest.SessionBluetoothHighPriority,
        "Sidecar helper uses the exact CompanionLink service type");
    ok &= Check(SidecarRemoteDisplayServiceIdentifier == "com.apple.sidecar.display" &&
        SidecarRemoteDisplayServiceIdentifier != SidecarCompanionLinkServiceType,
        "local Relay service identifier remains distinct from Companion _srvT");
    ok &= Check(SUCCEEDED(BuildNativeRapportSessionStartBody(sidecarRequest, body)) &&
        std::any_of(body.Dictionary.begin(), body.Dictionary.end(), [](const auto& entry) {
            return entry.first == "_srvT" &&
                entry.second.Kind == RapportOpackValue::Type::String &&
                entry.second.Text == "com.apple.sidecar";
        }), "Sidecar helper serializes the observed service type into _srvT");

    payload = { 1, 2, 3 };
    auto invalid = request;
    invalid.SessionId = 0;
    ok &= Check(FAILED(EncodeNativeRapportSessionStart(invalid, 7, false, payload)) &&
        payload.empty(), "rejects zero session ID and clears output");
    ok &= Check(FAILED(EncodeNativeRapportSessionStart(request, 0, false, payload)) &&
        payload.empty(), "rejects zero xid and clears output");

    ok &= Check(NextNativeRapportSessionId(0) == 1, "session counter starts at one");
    ok &= Check(NextNativeRapportSessionId(41) == 42, "session counter increments");
    ok &= Check(NextNativeRapportSessionId(UINT32_MAX) == 1, "session counter skips zero on wrap");

    auto responseEnvelope = [](RapportOpackValue content) {
        return RapportOpackValue::Map({
            { "_t", RapportOpackValue::UInt(RapportEnvelopeResponseType) },
            { "_x", RapportOpackValue::UInt(7) }, { "_c", std::move(content) }
        });
    };
    const auto validResponse = responseEnvelope(RapportOpackValue::Map({
        { "_sid", RapportOpackValue::UInt(0x12345678) }
    }));
    NativeRapportSessionStartResponse parsed{};
    ok &= Check(SUCCEEDED(ParseNativeRapportSessionStartResponse(validResponse, 7, 42, parsed)) &&
        parsed.PeerSessionId == 0x12345678 && parsed.CombinedSessionId == 0x123456780000002AULL,
        "native response combines responder high and requester low counters");
    for (const auto& sid : { RapportOpackValue::UInt(0), RapportOpackValue::UInt(0x100000000ULL),
            RapportOpackValue::Bool(true), RapportOpackValue::String("1") })
    {
        const auto invalidResponse = responseEnvelope(RapportOpackValue::Map({ { "_sid", sid } }));
        parsed = { 1, 1 };
        ok &= Check(FAILED(ParseNativeRapportSessionStartResponse(invalidResponse, 7, 42, parsed)) &&
            parsed.PeerSessionId == 0 && parsed.CombinedSessionId == 0,
            "rejects malformed/zero/oversized peer counter and clears state");
    }
    const auto missingSid = responseEnvelope(RapportOpackValue::Map({}));
    const auto duplicateSid = responseEnvelope(RapportOpackValue::Map({
        { "_sid", RapportOpackValue::UInt(1) }, { "_sid", RapportOpackValue::UInt(2) }
    }));
    auto duplicateContent = validResponse;
    duplicateContent.Dictionary.emplace_back("_c", RapportOpackValue::Map({}));
    auto errorResponse = validResponse;
    errorResponse.Dictionary.emplace_back("_ec", RapportOpackValue::UInt(50));
    for (const auto& invalidResponse : { missingSid, duplicateSid, duplicateContent, errorResponse,
            responseEnvelope(RapportOpackValue::String("not a dictionary")) })
        ok &= Check(FAILED(ParseNativeRapportSessionStartResponse(invalidResponse, 7, 42, parsed)),
            "rejects missing/duplicate session fields and error responses");
    ok &= Check(FAILED(ParseNativeRapportSessionStartResponse(validResponse, 8, 42, parsed)) &&
        FAILED(ParseNativeRapportSessionStartResponse(validResponse, 7, 0, parsed)),
        "rejects uncorrelated replies and invalid local session state");

    // Responder (source/host) side: parse an inbound sidecar session-start
    // request, reply with our counter, and confirm the requester parser derives
    // the same combined handle. Exercises the exact mirror of the client path.
    const auto inboundRequest = MakeNativeSidecarRapportSessionStart(0x55, true);
    std::vector<uint8_t> inboundPayload;
    ok &= Check(SUCCEEDED(EncodeNativeRapportSessionStart(inboundRequest, 11, true, inboundPayload)),
        "encode inbound request fixture");
    RapportOpackValue inboundEnvelope;
    ok &= Check(SUCCEEDED(DecodeRapportOpack(inboundPayload.data(), inboundPayload.size(),
        inboundEnvelope)), "decode inbound request envelope");
    NativeRapportSessionStartRequest hostParsed{};
    ok &= Check(SUCCEEDED(ParseNativeRapportSessionStartRequest(inboundEnvelope, hostParsed)) &&
        hostParsed.Xid == 11 && hostParsed.ServiceType == "com.apple.sidecar" &&
        hostParsed.SessionId == 0x55 && hostParsed.SessionBluetoothHighPriority,
        "responder parses inbound sidecar session-start request fields");

    std::vector<uint8_t> responsePayload;
    ok &= Check(SUCCEEDED(EncodeNativeRapportSessionStartResponse(
        hostParsed.Xid, 0x9900, responsePayload)),
        "responder encodes session-start response with its counter");
    RapportOpackValue hostResponseEnvelope;
    NativeRapportSessionStartResponse clientSees{};
    ok &= Check(SUCCEEDED(DecodeRapportOpack(responsePayload.data(), responsePayload.size(),
            hostResponseEnvelope)) &&
        SUCCEEDED(ParseNativeRapportSessionStartResponse(hostResponseEnvelope, hostParsed.Xid,
            hostParsed.SessionId, clientSees)) &&
        clientSees.PeerSessionId == 0x9900 &&
        clientSees.CombinedSessionId == CombineNativeRapportSessionId(0x9900, hostParsed.SessionId) &&
        clientSees.CombinedSessionId == 0x0000990000000055ULL,
        "responder response round-trips to the requester parser with matching combined handle");

    ok &= Check(CombineNativeRapportSessionId(0x9900, 0x55) == 0x0000990000000055ULL,
        "combined handle places responder high and requester low");
    ok &= Check(FAILED(EncodeNativeRapportSessionStartResponse(0, 1, responsePayload)) &&
        responsePayload.empty() &&
        FAILED(EncodeNativeRapportSessionStartResponse(1, 0, responsePayload)) &&
        responsePayload.empty(), "responder rejects zero xid or zero counter and clears output");
    ok &= Check(FAILED(ParseNativeRapportSessionStartRequest(validResponse, hostParsed)),
        "responder parser rejects a response envelope");

    // Requester with an extra body field is tolerated (unknown fields ignored),
    // but a duplicate required field or missing _sid is rejected.
    const auto extraFieldRequest = RapportOpackValue::Map({
        { "_c", RapportOpackValue::Map({
            { "_srvT", RapportOpackValue::String("com.apple.sidecar") },
            { "_sid", RapportOpackValue::UInt(3) },
            { "_btHP", RapportOpackValue::Bool(false) },
            { "_extra", RapportOpackValue::UInt(1) } }) },
        { "_i", RapportOpackValue::String("_sessionStart") },
        { "_t", RapportOpackValue::UInt(RapportEnvelopeRequestType) },
        { "_x", RapportOpackValue::UInt(5) } });
    NativeRapportSessionStartRequest extraParsed{};
    ok &= Check(SUCCEEDED(ParseNativeRapportSessionStartRequest(extraFieldRequest, extraParsed)) &&
        extraParsed.SessionId == 3 && extraParsed.Xid == 5,
        "responder ignores unknown request body fields");
    const auto duplicateSidRequest = RapportOpackValue::Map({
        { "_c", RapportOpackValue::Map({
            { "_srvT", RapportOpackValue::String("com.apple.sidecar") },
            { "_sid", RapportOpackValue::UInt(3) },
            { "_sid", RapportOpackValue::UInt(4) } }) },
        { "_i", RapportOpackValue::String("_sessionStart") },
        { "_t", RapportOpackValue::UInt(RapportEnvelopeRequestType) },
        { "_x", RapportOpackValue::UInt(5) } });
    const auto missingSidRequest = RapportOpackValue::Map({
        { "_c", RapportOpackValue::Map({
            { "_srvT", RapportOpackValue::String("com.apple.sidecar") } }) },
        { "_i", RapportOpackValue::String("_sessionStart") },
        { "_t", RapportOpackValue::UInt(RapportEnvelopeRequestType) },
        { "_x", RapportOpackValue::UInt(5) } });
    ok &= Check(FAILED(ParseNativeRapportSessionStartRequest(duplicateSidRequest, extraParsed)) &&
        FAILED(ParseNativeRapportSessionStartRequest(missingSidRequest, extraParsed)),
        "responder rejects duplicate or missing required request fields");

    if (!ok) return 1;
    std::puts("Native Rapport session-start serializer tests passed.");
    return 0;
}
