#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>

#include "CompanionPairVerify.h"
#include "RapportFraming.h"

#include <algorithm>
#include <array>
#include <vector>

namespace OpenSidecar
{
    struct NativeCompanionPairVerifySocketClientResult
    {
        HRESULT Status = E_UNEXPECTED;
        DWORD SocketError = ERROR_SUCCESS;
        RapportX25519Key ClientSendKey{};
        RapportX25519Key ClientReceiveKey{};
        std::array<uint8_t, 64> IdentityProof{};

        NativeCompanionPairVerifySocketClientResult() = default;
        ~NativeCompanionPairVerifySocketClientResult()
        {
            SecureZeroMemory(ClientSendKey.data(), ClientSendKey.size());
            SecureZeroMemory(ClientReceiveKey.data(), ClientReceiveKey.size());
            SecureZeroMemory(IdentityProof.data(), IdentityProof.size());
        }
        NativeCompanionPairVerifySocketClientResult(
            const NativeCompanionPairVerifySocketClientResult&) = delete;
        NativeCompanionPairVerifySocketClientResult& operator=(
            const NativeCompanionPairVerifySocketClientResult&) = delete;
    };

    // Authenticates the already-connected peer as an enrolled Companion over
    // an ordinary framed TCP stream (the transport used by Wi-Fi RDLink).
    // The caller owns the socket and credential loader. On success, the socket
    // remains open for the encrypted Rapport session.
    inline HRESULT RunNativeCompanionPairVerifySocketClient(SOCKET connectedSocket,
        CompanionPairVerifyClient& verifier, bool createClientIdentityProof,
        DWORD budgetMs, NativeCompanionPairVerifySocketClientResult& result)
    {
        result.Status = E_UNEXPECTED;
        result.SocketError = ERROR_SUCCESS;
        SecureZeroMemory(result.ClientSendKey.data(), result.ClientSendKey.size());
        SecureZeroMemory(result.ClientReceiveKey.data(), result.ClientReceiveKey.size());
        SecureZeroMemory(result.IdentityProof.data(), result.IdentityProof.size());
        if (connectedSocket == INVALID_SOCKET || verifier.State() != CompanionPairVerifyState::Ready ||
            budgetMs < 1000 || budgetMs > 300000)
        {
            result.Status = E_INVALIDARG;
            return result.Status;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        HRESULT hr = S_OK;
        auto waitSocket = [&](bool writable) -> bool
        {
            while (GetTickCount64() < deadline)
            {
                const ULONGLONG now = GetTickCount64();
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
                    result.SocketError = WSAGetLastError();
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
                    result.SocketError = WSAGetLastError();
                    if (result.SocketError == WSAEINTR || result.SocketError == WSAEWOULDBLOCK)
                        continue;
                    return false;
                }
                if (sent == 0)
                {
                    result.SocketError = WSAECONNRESET;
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
                        result.SocketError = WSAGetLastError();
                        if (result.SocketError == WSAEINTR || result.SocketError == WSAEWOULDBLOCK)
                            continue;
                        return false;
                    }
                    if (received == 0)
                    {
                        result.SocketError = WSAECONNRESET;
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
                result.SocketError = ERROR_INVALID_DATA;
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
                result.SocketError = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            return receiveExact(frame.data() + header.size(), bodySize);
        };

        CompanionPairVerifyM1 m1{};
        std::vector<uint8_t> m3, m2Frame, m4Frame;
        if (SUCCEEDED(hr)) hr = verifier.Start(m1);
        if (SUCCEEDED(hr) && (m1.AuthType != 8 || m1.WireFrame.empty()))
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        if (SUCCEEDED(hr) && !sendAll(m1.WireFrame))
            hr = result.SocketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                : HRESULT_FROM_WIN32(result.SocketError);
        if (SUCCEEDED(hr) && !receiveOneFrame(m2Frame))
            hr = result.SocketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                : HRESULT_FROM_WIN32(result.SocketError);
        if (SUCCEEDED(hr)) hr = verifier.ReceiveM2Frame(
            m2Frame.data(), m2Frame.size(), m3);
        if (SUCCEEDED(hr) && m3.empty()) hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        if (SUCCEEDED(hr) && !sendAll(m3))
            hr = result.SocketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                : HRESULT_FROM_WIN32(result.SocketError);
        if (SUCCEEDED(hr) && !receiveOneFrame(m4Frame))
            hr = result.SocketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                : HRESULT_FROM_WIN32(result.SocketError);
        if (SUCCEEDED(hr)) hr = verifier.FinishM4Frame(m4Frame.data(), m4Frame.size(),
            createClientIdentityProof, result.ClientSendKey, result.ClientReceiveKey,
            result.IdentityProof);
        if (SUCCEEDED(hr) && verifier.State() != CompanionPairVerifyState::CompanionVerified)
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);

        if (!m1.WireFrame.empty()) SecureZeroMemory(m1.WireFrame.data(), m1.WireFrame.size());
        if (!m3.empty()) SecureZeroMemory(m3.data(), m3.size());
        if (!m2Frame.empty()) SecureZeroMemory(m2Frame.data(), m2Frame.size());
        if (!m4Frame.empty()) SecureZeroMemory(m4Frame.data(), m4Frame.size());
        if (FAILED(hr))
        {
            verifier.Cancel();
            SecureZeroMemory(result.ClientSendKey.data(), result.ClientSendKey.size());
            SecureZeroMemory(result.ClientReceiveKey.data(), result.ClientReceiveKey.size());
            SecureZeroMemory(result.IdentityProof.data(), result.IdentityProof.size());
        }
        result.Status = hr;
        return hr;
    }
}
