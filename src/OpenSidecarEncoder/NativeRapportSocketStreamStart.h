#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <bcrypt.h>

#include "NativeRapportSocketSession.h"
#include "RapportKeyAgreement.h"
#include "RapportOpackStreamStart.h"

#include <array>
#include <optional>
#include <string_view>

namespace OpenSidecar
{
    struct NativeRapportSocketHidRelayStreamStartResult
    {
        HidRelayStreamStartResponse Peer{};
        RapportStreamPsk Psk{};
        NativeRapportSocketRequestReport Control{};
        HRESULT Status = E_UNEXPECTED;

        ~NativeRapportSocketHidRelayStreamStartResult()
        { SecureZeroMemory(Psk.data(), Psk.size()); }
        NativeRapportSocketHidRelayStreamStartResult() = default;
        NativeRapportSocketHidRelayStreamStartResult(const NativeRapportSocketHidRelayStreamStartResult&) = delete;
        NativeRapportSocketHidRelayStreamStartResult& operator=(const NativeRapportSocketHidRelayStreamStartResult&) = delete;
    };

    struct NativeRapportSocketHidRelayStreamStartAcceptance
    {
        HidRelayStreamStartRequest Request{};
        RapportStreamPsk Psk{};
        uint16_t LocalTcpPort = 0;
        HRESULT Status = E_UNEXPECTED;

        NativeRapportSocketHidRelayStreamStartAcceptance() = default;
        ~NativeRapportSocketHidRelayStreamStartAcceptance()
        { SecureZeroMemory(Psk.data(), Psk.size()); }
        NativeRapportSocketHidRelayStreamStartAcceptance(
            const NativeRapportSocketHidRelayStreamStartAcceptance&) = delete;
        NativeRapportSocketHidRelayStreamStartAcceptance& operator=(
            const NativeRapportSocketHidRelayStreamStartAcceptance&) = delete;
    };

    // Send the recovered type-2 HIDRelay preparation request on an already
    // authenticated Rapport connection. The caller retains the ephemeral
    // private key and must still parse the type-2 reply/open its data stream.
    inline NativeRapportSocketRequestReport RequestNativeRapportHidRelayStreamStart(
        NativeRapportSocketSession& session,
        const HidRelayStreamStart& request,
        bool bluetoothHighPriority,
        DWORD budgetMs)
    {
        NativeRapportSocketRequestReport report{};
        RapportOpackValue body;
        HRESULT hr = BuildHidRelayStreamStartBody(request, body);
        if (FAILED(hr))
        {
            report.Error = hr;
            return report;
        }
        report = session.Request("_streamStart", body,
            bluetoothHighPriority, budgetMs);
        for (auto& field : body.Dictionary)
            if (field.first == "_streamKey" &&
                field.second.Kind == RapportOpackValue::Type::Data &&
                !field.second.Bytes.empty())
                SecureZeroMemory(field.second.Bytes.data(), field.second.Bytes.size());
        return report;
    }

    // Perform the control and X25519 portions of native HIDRelay stream
    // preparation. Route discovery and opening the returned data port remain
    // the caller's responsibility; no stream is reported as open here.
    inline HRESULT PrepareNativeRapportHidRelayStreamStart(
        NativeRapportSocketSession& session,
        const HidRelayStreamStart& request,
        const RapportX25519KeyPair& ephemeralKeyPair,
        bool bluetoothHighPriority,
        DWORD budgetMs,
        NativeRapportSocketHidRelayStreamStartResult& result)
    {
        result.Status = E_UNEXPECTED;
        result.Peer = {};
        SecureZeroMemory(result.Psk.data(), result.Psk.size());

        if (request.EphemeralPublicKey != ephemeralKeyPair.PublicKey())
        {
            result.Status = E_INVALIDARG;
            return result.Status;
        }

        result.Control = RequestNativeRapportHidRelayStreamStart(
            session, request, bluetoothHighPriority, budgetMs);
        if (result.Control.Status != NativeRapportSocketRequestReport::Result::ResponseReceived)
        {
            result.Status = FAILED(result.Control.Error) ? result.Control.Error : E_FAIL;
            return result.Status;
        }

        HRESULT hr = ParseCorrelatedHidRelayStreamStartResponse(
            result.Control.Response, result.Control.Xid, result.Peer);
        RapportX25519Key sharedSecret{};
        if (SUCCEEDED(hr)) hr = ephemeralKeyPair.DeriveSharedSecret(
            result.Peer.EphemeralPublicKey, sharedSecret);
        if (SUCCEEDED(hr)) hr = DeriveRapportStreamPsk(sharedSecret, result.Psk);
        SecureZeroMemory(sharedSecret.data(), sharedSecret.size());
        if (FAILED(hr))
        {
            result.Peer = {};
            SecureZeroMemory(result.Psk.data(), result.Psk.size());
        }
        result.Status = hr;
        return hr;
    }

    // Accept an iPad-originated type-2 request on an authenticated Rapport
    // session. The caller must bind/listen on localTcpPort before sending this
    // response, since the peer may connect as soon as the response arrives.
    // The returned PSK is for the subsequent TCP stream; no TCP connection is
    // accepted or declared active by this helper.
    inline HRESULT PrepareNativeRapportSocketHidRelayStreamStartAcceptance(
        NativeRapportSocketSession& session,
        const NativeRapportSocketPendingRequest& pending,
        uint16_t localTcpPort,
        DWORD budgetMs,
        NativeRapportSocketHidRelayStreamStartAcceptance& acceptance)
    {
        acceptance.Status = E_UNEXPECTED;
        acceptance.Request = {};
        SecureZeroMemory(acceptance.Psk.data(), acceptance.Psk.size());
        acceptance.LocalTcpPort = 0;
        if (localTcpPort == 0)
        {
            acceptance.Status = E_INVALIDARG;
            return acceptance.Status;
        }

        HRESULT hr = ParseHidRelayStreamStartRequest(
            pending.Envelope, acceptance.Request);
        RapportX25519KeyPair localKeyPair;
        if (SUCCEEDED(hr)) hr = localKeyPair.Initialize();
        RapportX25519Key sharedSecret{};
        if (SUCCEEDED(hr)) hr = localKeyPair.DeriveSharedSecret(
            acceptance.Request.PeerEphemeralPublicKey, sharedSecret);
        if (SUCCEEDED(hr)) hr = DeriveRapportStreamPsk(sharedSecret, acceptance.Psk);
        SecureZeroMemory(sharedSecret.data(), sharedSecret.size());

        RapportOpackValue responseBody;
        if (SUCCEEDED(hr)) hr = BuildHidRelayStreamStartResponseBody(
            localKeyPair.PublicKey(), localTcpPort, responseBody);
        if (SUCCEEDED(hr)) hr = session.SendResponse(pending, responseBody, budgetMs);
        for (auto& field : responseBody.Dictionary)
        {
            if (field.first == "_streamKey" &&
                field.second.Kind == RapportOpackValue::Type::Data &&
                !field.second.Bytes.empty())
                SecureZeroMemory(field.second.Bytes.data(), field.second.Bytes.size());
        }
        localKeyPair.Clear();
        if (FAILED(hr))
        {
            acceptance.Request = {};
            SecureZeroMemory(acceptance.Psk.data(), acceptance.Psk.size());
        }
        else acceptance.LocalTcpPort = localTcpPort;
        acceptance.Status = hr;
        return hr;
    }

    struct NativeRapportSocketStreamStartAcceptance
    {
        UdpNwPathStreamStartRequest Request{};
        std::array<uint8_t, 32> LocalStreamKey{};
        HRESULT Status = E_UNEXPECTED;

        NativeRapportSocketStreamStartAcceptance() = default;
        ~NativeRapportSocketStreamStartAcceptance()
        { SecureZeroMemory(LocalStreamKey.data(), LocalStreamKey.size()); }
        NativeRapportSocketStreamStartAcceptance(const NativeRapportSocketStreamStartAcceptance&) = delete;
        NativeRapportSocketStreamStartAcceptance& operator=(const NativeRapportSocketStreamStartAcceptance&) = delete;
    };

    // Answer one authenticated inbound `_streamStart` on the paired TCP
    // Rapport session. The caller must already own the advertised IPv6 UDP
    // listener; this helper only negotiates its endpoint and stream key.
    inline HRESULT PrepareNativeRapportSocketStreamStartAcceptance(
        NativeRapportSocketSession& session,
        const NativeRapportSocketPendingRequest& pending,
        std::string_view localAddress,
        uint16_t localPort,
        const std::optional<std::array<uint8_t, 6>>& localMacAddress,
        DWORD budgetMs,
        NativeRapportSocketStreamStartAcceptance& acceptance)
    {
        acceptance.Status = E_UNEXPECTED;
        acceptance.Request = {};
        SecureZeroMemory(acceptance.LocalStreamKey.data(), acceptance.LocalStreamKey.size());
        HRESULT hr = ParseUdpNwPathStreamStartRequest(pending.Envelope, acceptance.Request);
        if (SUCCEEDED(hr))
        {
            const NTSTATUS randomStatus = BCryptGenRandom(nullptr,
                acceptance.LocalStreamKey.data(), static_cast<ULONG>(acceptance.LocalStreamKey.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (randomStatus < 0) hr = HRESULT_FROM_NT(randomStatus);
        }
        RapportOpackValue responseBody;
        if (SUCCEEDED(hr)) hr = BuildUdpNwPathStreamStartResponseBody(
            localAddress, localPort, acceptance.LocalStreamKey, localMacAddress, responseBody);
        if (SUCCEEDED(hr)) hr = session.SendResponse(pending, responseBody, budgetMs);
        for (auto& field : responseBody.Dictionary)
        {
            if (field.first == "_streamKey" &&
                field.second.Kind == RapportOpackValue::Type::Data &&
                !field.second.Bytes.empty())
                SecureZeroMemory(field.second.Bytes.data(), field.second.Bytes.size());
        }
        if (FAILED(hr))
        {
            acceptance.Request = {};
            SecureZeroMemory(acceptance.LocalStreamKey.data(), acceptance.LocalStreamKey.size());
        }
        acceptance.Status = hr;
        return hr;
    }
}
