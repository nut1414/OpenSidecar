#pragma once
#include "NativeCompanionPairVerifySocketClient.h"
#include "CompanionPairSetup.h"
#include "CompanionCredentialEnrollment.h"
#include "SodiumEd25519.h"

namespace OpenSidecar
{
    inline HRESULT ReadNativePairSetupSocketXid(const std::vector<uint8_t>& frame,
        uint8_t expectedTag, uint32_t& xid, const char** stage = nullptr,
        bool allowMissing = false)
    {
        if (stage) *stage = "pair_setup_response_frame";
        xid = 0;
        uint8_t tag = 0;
        uint32_t bytes = 0;
        if (frame.size() < RapportFrameHeaderSize ||
            !DecodeRapportFrameHeader(frame.data(), RapportFrameHeaderSize, tag, bytes) ||
            tag != expectedTag || bytes == 0 || bytes > 8192 ||
            frame.size() != RapportFrameHeaderSize + bytes)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        if (stage) *stage = "pair_setup_response_opack";
        RapportOpackValue envelope;
        const HRESULT decoded = DecodeRapportOpack(frame.data() + RapportFrameHeaderSize,
            bytes, envelope);
        const HRESULT result = FAILED(decoded) ? decoded : ReadRapportEnvelopeXid(envelope, xid);
        bool missing = false;
        if (SUCCEEDED(decoded) && (stage || allowMissing))
        {
            if (stage) *stage = "pair_setup_response_xid_envelope";
            if (envelope.Kind == RapportOpackValue::Type::Dictionary)
            {
                const auto field = std::find_if(envelope.Dictionary.begin(), envelope.Dictionary.end(),
                    [](const auto& entry) { return entry.first == "_x"; });
                missing = field == envelope.Dictionary.end();
                if (stage)
                {
                    if (missing)
                        *stage = "pair_setup_response_xid_missing";
                    else if (field->second.Kind != RapportOpackValue::Type::UnsignedInteger)
                        *stage = "pair_setup_response_xid_type";
                    else if (FAILED(result))
                        *stage = "pair_setup_response_xid_range";
                    else if (xid == 0)
                        *stage = "pair_setup_response_xid_zero";
                }
            }
        }
        SecureClearRapportOpackValue(envelope);
        if (missing && allowMissing) return S_FALSE;
        return FAILED(result) ? result : xid ? S_OK : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    // Completes the same single-use transcript after the operator supplies the
    // legitimate password. Pending/result paths must be new and distinct.
    inline HRESULT FinishNativeCompanionPairSetupSocket(SOCKET socket,
        CompanionPairSetupSrpClient& client, const std::vector<uint8_t>& m2,
        std::string_view password, uint8_t passwordType, uint32_t m3Xid,
        DWORD budgetMs, CompanionLocalIdentity& identity,
        const std::string& usbBinding, const std::wstring& pendingPath,
        const std::wstring& resultPath, const RapportOpackValue& clientInfo,
        const RapportOpackValue& peerInfo, DWORD& socketError);
    // Starts one user-mediated Pair-Setup on a caller-owned, dedicated socket.
    // Success returns a validated challenge and sends no PIN or SRP proof.
    // Any failure shuts down the stream so a partial frame cannot be reused.
    inline HRESULT ExchangeNativeCompanionPairSetupSocketFrame(SOCKET connectedSocket,
        const std::vector<uint8_t>& request, DWORD budgetMs,
        std::vector<uint8_t>& response, DWORD& socketError,
        const char** stage = nullptr)
    {
        response.clear();
        socketError = ERROR_SUCCESS;
        if (connectedSocket == INVALID_SOCKET || request.empty() || request.size() > 8196 ||
            budgetMs < 1000 || budgetMs > 300000) return E_INVALIDARG;
        uint32_t requestXid = 0;
        if (request[0] != 0x03 && request[0] != 0x04) return E_INVALIDARG;
        const HRESULT requestStatus = ReadNativePairSetupSocketXid(request, request[0], requestXid);
        if (FAILED(requestStatus)) return requestStatus;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        HRESULT hr = S_OK;
        auto waitSocket = [&](bool writable) -> bool
        {
            while (GetTickCount64() < deadline)
            {
                const ULONGLONG now = GetTickCount64();
                if (now >= deadline) return false;
                const DWORD remaining = static_cast<DWORD>(
                    std::min<ULONGLONG>(deadline - now, 250));
                fd_set ready{};
                FD_ZERO(&ready);
                FD_SET(connectedSocket, &ready);
                timeval timeout{ static_cast<long>(remaining / 1000),
                    static_cast<long>((remaining % 1000) * 1000) };
                const int selected = writable
                    ? select(0, nullptr, &ready, nullptr, &timeout)
                    : select(0, &ready, nullptr, nullptr, &timeout);
                if (selected > 0) return true;
                if (selected == SOCKET_ERROR)
                {
                    socketError = WSAGetLastError();
                    return false;
                }
            }
            return false;
        };
        auto sendAll = [&](const std::vector<uint8_t>& bytes) -> bool
        {
            size_t offset = 0;
            while (offset < bytes.size())
            {
                if (!waitSocket(true)) return false;
                const int sent = send(connectedSocket,
                    reinterpret_cast<const char*>(bytes.data() + offset),
                    static_cast<int>(bytes.size() - offset), 0);
                if (sent == SOCKET_ERROR)
                {
                    socketError = WSAGetLastError();
                    if (socketError == WSAEINTR || socketError == WSAEWOULDBLOCK)
                        continue;
                    return false;
                }
                if (sent == 0)
                {
                    socketError = WSAECONNRESET;
                    return false;
                }
                offset += static_cast<size_t>(sent);
            }
            return true;
        };
        auto receiveOneFrame = [&](std::vector<uint8_t>& frame) -> bool
        {
            frame.clear();
            auto receiveExact = [&](uint8_t* destination, size_t size) -> bool
            {
                size_t offset = 0;
                while (offset < size)
                {
                    if (!waitSocket(false)) return false;
                    const size_t remaining = size - offset;
                    const int received = recv(connectedSocket,
                        reinterpret_cast<char*>(destination + offset),
                        static_cast<int>(remaining), 0);
                    if (received == SOCKET_ERROR)
                    {
                        socketError = WSAGetLastError();
                        if (socketError == WSAEINTR || socketError == WSAEWOULDBLOCK)
                            continue;
                        return false;
                    }
                    if (received == 0)
                    {
                        socketError = WSAECONNRESET;
                        return false;
                    }
                    offset += static_cast<size_t>(received);
                }
                return true;
            };
            std::array<uint8_t, RapportFrameHeaderSize> header{};
            if (!receiveExact(header.data(), header.size())) return false;
            uint8_t tag = 0;
            uint32_t bodySize = 0;
            if (!DecodeRapportFrameHeader(header.data(), header.size(), tag, bodySize) ||
                bodySize == 0 || bodySize > 8192)
            {
                socketError = ERROR_INVALID_DATA;
                return false;
            }
            (void)tag;
            try
            {
                frame.assign(header.begin(), header.end());
                frame.resize(header.size() + bodySize);
            }
            catch (...)
            {
                frame.clear();
                socketError = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            return receiveExact(frame.data() + header.size(), bodySize);
        };

        if (stage) *stage = "pair_setup_frame_io";
        if (!sendAll(request) || !receiveOneFrame(response))
            hr = HRESULT_FROM_WIN32(socketError ? socketError : ERROR_TIMEOUT);
        if (SUCCEEDED(hr))
        {
            uint32_t responseXid = 0;
            // The iPad can omit _x in M2. This dedicated socket has one
            // outstanding request, and the caller still validates the M2 challenge.
            hr = ReadNativePairSetupSocketXid(response, 0x04, responseXid, stage, request[0] == 0x03);
            if (hr == S_FALSE) hr = S_OK;
            else if (SUCCEEDED(hr) && responseXid != requestXid)
            {
                if (stage) *stage = "pair_setup_response_xid";
                hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
        }
        if (FAILED(hr)) { response.clear(); shutdown(connectedSocket, SD_BOTH); }
        return hr;
    }

    inline HRESULT BeginNativeCompanionPairSetupSocket(SOCKET connectedSocket,
        uint8_t passwordType, uint32_t xid, DWORD budgetMs,
        CompanionPairSetupSrpClient& client, std::vector<uint8_t>& m2Frame,
        CompanionPairSetupChallenge& challenge, DWORD& socketError, const char*& stage)
    {
        challenge = {};
        m2Frame.clear();
        std::vector<uint8_t> request;
        stage = "pair_setup_request";
        HRESULT hr = client.Start(passwordType, xid, request);
        if (SUCCEEDED(hr)) hr = ExchangeNativeCompanionPairSetupSocketFrame(
            connectedSocket, request, budgetMs, m2Frame, socketError, &stage);
        if (SUCCEEDED(hr))
        {
            stage = "pair_setup_challenge_decode";
            hr = DecodeCompanionPairSetupM1Response(m2Frame.data(), m2Frame.size(), challenge);
        }
        if (SUCCEEDED(hr) && !IsCompanionPairSetupChallenge(challenge))
        {
            stage = "pair_setup_challenge_rejected";
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        if (!request.empty()) SecureZeroMemory(request.data(), request.size());
        if (FAILED(hr)) { challenge = {}; m2Frame.clear(); shutdown(connectedSocket, SD_BOTH); }
        return hr;
    }
    inline HRESULT FinishNativeCompanionPairSetupSocket(SOCKET socket,
        CompanionPairSetupSrpClient& client, const std::vector<uint8_t>& m2,
        std::string_view password, uint8_t passwordType, uint32_t m3Xid,
        DWORD budgetMs, CompanionLocalIdentity& identity,
        const std::string& usbBinding, const std::wstring& pendingPath,
        const std::wstring& resultPath, const RapportOpackValue& clientInfo,
        const RapportOpackValue& peerInfo, DWORD& socketError)
    {
        if (pendingPath.empty() || resultPath.empty() ||
            CompareStringOrdinal(pendingPath.c_str(), -1, resultPath.c_str(), -1, TRUE) == CSTR_EQUAL ||
            password.empty() || m3Xid == 0 || m2.empty() ||
            budgetMs < 1000 || budgetMs > 300000) return E_INVALIDARG;
        struct Sensitive final
        {
            std::array<uint8_t, Companion::Srp3072DigestBytes> Key{};
            std::vector<uint8_t> Request, Response;
            RapportOpackValue Info;
            ~Sensitive()
            {
                SecureZeroMemory(Key.data(), Key.size());
                if (!Request.empty()) SecureZeroMemory(Request.data(), Request.size());
                if (!Response.empty()) SecureZeroMemory(Response.data(), Response.size());
                SecureClearRapportOpackValue(Info);
            }
        } sensitive;
        auto run = [&]() -> HRESULT
        {
            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            auto exchange = [&]() -> HRESULT
            {
                const auto now = GetTickCount64();
                if (now >= deadline || deadline - now < 1000)
                    return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                return ExchangeNativeCompanionPairSetupSocketFrame(socket,
                    sensitive.Request, static_cast<DWORD>(deadline - now),
                    sensitive.Response, socketError);
            };
            HRESULT hr = client.ReceiveM2(password, passwordType, m3Xid,
                m2.data(), m2.size(), sensitive.Request);
            if (SUCCEEDED(hr)) hr = exchange();
            if (SUCCEEDED(hr)) hr = client.ReceiveM4(sensitive.Response.data(), sensitive.Response.size());
            if (SUCCEEDED(hr) && !client.TakeSessionKey(sensitive.Key)) hr = E_UNEXPECTED;
            const uint8_t pairingAuthType = passwordType == 0 ? 0 : 8;
            if (SUCCEEDED(hr)) hr = SaveCompanionPendingCredential(pendingPath,
                usbBinding, identity, pairingAuthType);
            CompanionIdentitySigner signer;
            if (SUCCEEDED(hr)) hr = CreateCompanionLocalIdentitySigner(identity, signer);
            if (SUCCEEDED(hr)) hr = BuildCompanionClientInfoWithAltIrk(identity, clientInfo, sensitive.Info);
            if (!sensitive.Request.empty()) SecureZeroMemory(sensitive.Request.data(), sensitive.Request.size());
            sensitive.Request.clear();
            if (SUCCEEDED(hr)) hr = BuildCompanionPairSetupM5Frame(passwordType,
                NextRapportXid(m3Xid), sensitive.Key,
                reinterpret_cast<const uint8_t*>(identity.Identifier.data()), identity.Identifier.size(),
                identity.PublicKey, sensitive.Info, peerInfo, signer, sensitive.Request);
            if (SUCCEEDED(hr)) hr = exchange();
            CompanionPairSetupIdentity peer;
            if (SUCCEEDED(hr)) hr = DecodeAndVerifyCompanionPairSetupM6(sensitive.Key,
                sensitive.Response.data(), sensitive.Response.size(), CreateSodiumEd25519PeerVerifier(), peer);
            if (SUCCEEDED(hr)) hr = SaveCompanionResultCredential(resultPath,
                usbBinding, identity, peer, pairingAuthType);
            return hr;
        };
        HRESULT hr = E_FAIL;
        try { hr = run(); }
        catch (const std::bad_alloc&) { hr = E_OUTOFMEMORY; }
        catch (...) { hr = E_FAIL; }
        if (FAILED(hr)) { client.Cancel(); shutdown(socket, SD_BOTH); }
        return hr;
    }
}
