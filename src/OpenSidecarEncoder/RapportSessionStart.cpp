#include "RapportSessionStart.h"

#include <new>
#include <limits>

namespace OpenSidecar
{
    HRESULT ParseNativeRapportSessionStartResponse(const RapportOpackValue& envelope,
        uint32_t expectedXid, uint32_t localSessionId,
        NativeRapportSessionStartResponse& response)
    {
        response = {};
        uint32_t xid = 0;
        bool rejected = false;
        if (expectedXid == 0 || localSessionId == 0 ||
            FAILED(ReadRapportEnvelopeXid(envelope, xid)) || xid != expectedXid ||
            FAILED(ReadRapportResponseError(envelope, rejected)) || rejected)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const RapportOpackValue* body = nullptr;
        for (const auto& entry : envelope.Dictionary)
        {
            if (entry.first != "_c") continue;
            if (body) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            body = &entry.second;
        }
        if (!body || body->Kind != RapportOpackValue::Type::Dictionary)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const RapportOpackValue* sid = nullptr;
        for (const auto& entry : body->Dictionary)
        {
            if (entry.first != "_sid") continue;
            if (sid) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            sid = &entry.second;
        }
        if (!sid || sid->Kind != RapportOpackValue::Type::UnsignedInteger ||
            sid->Integer == 0 || sid->Integer > std::numeric_limits<uint32_t>::max())
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        response.PeerSessionId = static_cast<uint32_t>(sid->Integer);
        response.CombinedSessionId = (sid->Integer << 32) | localSessionId;
        return S_OK;
    }

    NativeRapportSessionStart MakeNativeSidecarRapportSessionStart(
        uint32_t sessionId, bool sessionBluetoothHighPriority) noexcept
    {
        return { SidecarCompanionLinkServiceType, sessionId,
            sessionBluetoothHighPriority };
    }

    HRESULT BuildNativeRapportSessionStartBody(
        const NativeRapportSessionStart& request,
        RapportOpackValue& body)
    {
        body = {};
        if (request.ServiceType.empty() || request.ServiceType.size() > 1024 ||
            request.ServiceType.find('\0') != std::string_view::npos || request.SessionId == 0)
            return E_INVALIDARG;

        try
        {
            body = RapportOpackValue::Map({
                { "_srvT", RapportOpackValue::String(std::string(request.ServiceType)) },
                { "_sid", RapportOpackValue::UInt(request.SessionId) },
                { "_btHP", RapportOpackValue::Bool(request.SessionBluetoothHighPriority) }
            });
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            body = {};
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            body = {};
            return E_FAIL;
        }
    }

    HRESULT EncodeNativeRapportSessionStart(
        const NativeRapportSessionStart& request,
        uint32_t xid,
        bool envelopeBluetoothHighPriority,
        std::vector<uint8_t>& payload)
    {
        payload.clear();
        if (xid == 0) return E_INVALIDARG;

        RapportOpackValue body;
        const HRESULT hr = BuildNativeRapportSessionStartBody(request, body);
        if (FAILED(hr)) return hr;
        return EncodeRapportRequestEnvelope(xid, "_sessionStart", body,
            envelopeBluetoothHighPriority, payload);
    }

    uint32_t NextNativeRapportSessionId(uint32_t previous) noexcept
    {
        const uint32_t next = previous + 1;
        return next == 0 ? 1 : next;
    }

    HRESULT ParseNativeRapportSessionStartRequest(const RapportOpackValue& envelope,
        NativeRapportSessionStartRequest& request)
    {
        request = {};
        RapportRequestEnvelope parsed{};
        if (FAILED(ReadRapportRequestEnvelope(envelope, parsed)) || parsed.Xid == 0 ||
            parsed.RequestId != "_sessionStart" ||
            parsed.Body.Kind != RapportOpackValue::Type::Dictionary)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const RapportOpackValue* serviceType = nullptr;
        const RapportOpackValue* sessionId = nullptr;
        const RapportOpackValue* highPriority = nullptr;
        for (const auto& entry : parsed.Body.Dictionary)
        {
            const RapportOpackValue** slot = nullptr;
            if (entry.first == "_srvT") slot = &serviceType;
            else if (entry.first == "_sid") slot = &sessionId;
            else if (entry.first == "_btHP") slot = &highPriority;
            else continue; // ignore fields outside the known request schema
            if (*slot) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); // duplicate
            *slot = &entry.second;
        }
        if (!serviceType || serviceType->Kind != RapportOpackValue::Type::String ||
            serviceType->Text.empty() || serviceType->Text.size() > 1024 ||
            serviceType->Text.find('\0') != std::string::npos ||
            !sessionId || sessionId->Kind != RapportOpackValue::Type::UnsignedInteger ||
            sessionId->Integer == 0 ||
            sessionId->Integer > std::numeric_limits<uint32_t>::max())
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        bool sessionBluetoothHighPriority = false;
        if (highPriority)
        {
            if (highPriority->Kind != RapportOpackValue::Type::Boolean)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            sessionBluetoothHighPriority = highPriority->Boolean;
        }
        try { request.ServiceType.assign(serviceType->Text); }
        catch (...) { request = {}; return E_OUTOFMEMORY; }
        request.Xid = parsed.Xid;
        request.SessionId = static_cast<uint32_t>(sessionId->Integer);
        request.SessionBluetoothHighPriority = sessionBluetoothHighPriority;
        return S_OK;
    }

    HRESULT BuildNativeRapportSessionStartResponseBody(uint32_t responderSessionId,
        RapportOpackValue& body)
    {
        body = {};
        if (responderSessionId == 0) return E_INVALIDARG;
        try
        {
            body = RapportOpackValue::Map({
                { "_sid", RapportOpackValue::UInt(responderSessionId) }
            });
            return S_OK;
        }
        catch (const std::bad_alloc&) { body = {}; return E_OUTOFMEMORY; }
        catch (...) { body = {}; return E_FAIL; }
    }

    HRESULT EncodeNativeRapportSessionStartResponse(uint32_t xid,
        uint32_t responderSessionId, std::vector<uint8_t>& payload)
    {
        payload.clear();
        if (xid == 0 || responderSessionId == 0) return E_INVALIDARG;
        RapportOpackValue body;
        const HRESULT hr = BuildNativeRapportSessionStartResponseBody(responderSessionId, body);
        if (FAILED(hr)) return hr;
        return EncodeRapportResponseEnvelope(xid, body, payload);
    }

    uint64_t CombineNativeRapportSessionId(uint32_t responderSessionId,
        uint32_t requesterSessionId) noexcept
    {
        return (static_cast<uint64_t>(responderSessionId) << 32) |
            static_cast<uint64_t>(requesterSessionId);
    }
}
