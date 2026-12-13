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
    struct NativeCompanionPairVerifySocketResult
    {
        HRESULT Status = E_UNEXPECTED;
        DWORD SocketError = ERROR_SUCCESS;
        RapportX25519Key ServerSendKey{};
        RapportX25519Key ServerReceiveKey{};
        std::array<uint8_t, 64> IdentityProof{};

        NativeCompanionPairVerifySocketResult() = default;
        ~NativeCompanionPairVerifySocketResult()
        {
            SecureZeroMemory(ServerSendKey.data(), ServerSendKey.size());
            SecureZeroMemory(ServerReceiveKey.data(), ServerReceiveKey.size());
            SecureZeroMemory(IdentityProof.data(), IdentityProof.size());
        }
        NativeCompanionPairVerifySocketResult(const NativeCompanionPairVerifySocketResult&) = delete;
        NativeCompanionPairVerifySocketResult& operator=(const NativeCompanionPairVerifySocketResult&) = delete;
    };

    // Runs the two-message Companion Pair-Verify exchange on an already
    // accepted IPv6/TCP socket. The caller owns the socket and credential
    // loader. On success the socket remains open for encrypted Rapport.
    inline HRESULT RunNativeCompanionPairVerifySocketServer(SOCKET acceptedSocket,
        CompanionPairVerifyServer& verifier, bool includeServerIdentityProof,
        DWORD budgetMs, NativeCompanionPairVerifySocketResult& result)
    {
        result.Status = E_UNEXPECTED;
        result.SocketError = ERROR_SUCCESS;
        SecureZeroMemory(result.ServerSendKey.data(), result.ServerSendKey.size());
        SecureZeroMemory(result.ServerReceiveKey.data(), result.ServerReceiveKey.size());
        SecureZeroMemory(result.IdentityProof.data(), result.IdentityProof.size());
        if (acceptedSocket == INVALID_SOCKET || verifier.State() != CompanionPairVerifyServerState::Ready ||
            (includeServerIdentityProof && verifier.AuthType() != 8) ||
            budgetMs < 1000 || budgetMs > 300000)
        {
            result.Status = E_INVALIDARG;
            return result.Status;
        }

        RapportFrameDecoder decoder(8192);
        std::vector<std::vector<uint8_t>> frames;
        std::array<uint8_t, 4096> input{};
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        bool waitingForM1 = true;
        HRESULT hr = S_OK;
        auto waitSocket = [&](bool writable) -> bool
        {
            while (GetTickCount64() < deadline)
            {
                const ULONGLONG now = GetTickCount64();
                const DWORD remaining = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 250));
                fd_set set{};
                FD_ZERO(&set);
                FD_SET(acceptedSocket, &set);
                timeval timeout{ static_cast<long>(remaining / 1000), static_cast<long>((remaining % 1000) * 1000) };
                const int selected = writable
                    ? select(0, nullptr, &set, nullptr, &timeout)
                    : select(0, &set, nullptr, nullptr, &timeout);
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
                const int sent = send(acceptedSocket,
                    reinterpret_cast<const char*>(bytes.data() + offset),
                    static_cast<int>(bytes.size() - offset), 0);
                if (sent == SOCKET_ERROR)
                {
                    result.SocketError = WSAGetLastError();
                    if (result.SocketError == WSAEINTR || result.SocketError == WSAEWOULDBLOCK) continue;
                    return false;
                }
                if (sent == 0) { result.SocketError = WSAECONNRESET; return false; }
                offset += static_cast<size_t>(sent);
            }
            return true;
        };

        while (SUCCEEDED(hr) && GetTickCount64() < deadline)
        {
            if (!waitSocket(false))
            {
                if (result.SocketError != ERROR_SUCCESS) hr = HRESULT_FROM_WIN32(result.SocketError);
                else hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                break;
            }
            const int received = recv(acceptedSocket, reinterpret_cast<char*>(input.data()),
                static_cast<int>(input.size()), 0);
            if (received == SOCKET_ERROR)
            {
                result.SocketError = WSAGetLastError();
                if (result.SocketError == WSAEINTR || result.SocketError == WSAEWOULDBLOCK) continue;
                hr = HRESULT_FROM_WIN32(result.SocketError);
                break;
            }
            if (received == 0) { result.SocketError = WSAECONNRESET; hr = HRESULT_FROM_WIN32(result.SocketError); break; }
            frames.clear();
            if (decoder.Feed(input.data(), static_cast<size_t>(received), frames) !=
                    RapportFrameFeedResult::Accepted || frames.size() > 1)
            {
                for (auto& frame : frames)
                    if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
                frames.clear();
                hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                break;
            }
            if (frames.empty()) continue;

            std::vector<uint8_t> response;
            if (waitingForM1)
            {
                hr = verifier.ReceiveM1Frame(frames.front().data(), frames.front().size(), response);
                if (SUCCEEDED(hr) && !sendAll(response))
                    hr = result.SocketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                        : HRESULT_FROM_WIN32(result.SocketError);
                if (!response.empty()) SecureZeroMemory(response.data(), response.size());
                waitingForM1 = false;
            }
            else
            {
                hr = verifier.ReceiveM3Frame(frames.front().data(), frames.front().size(), response);
                if (SUCCEEDED(hr) && !sendAll(response))
                    hr = result.SocketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                        : HRESULT_FROM_WIN32(result.SocketError);
                if (!response.empty()) SecureZeroMemory(response.data(), response.size());
                if (SUCCEEDED(hr))
                {
                    hr = verifier.FinishM4Write(includeServerIdentityProof,
                        result.ServerSendKey, result.ServerReceiveKey, result.IdentityProof);
                }
            }
            if (!frames.front().empty()) SecureZeroMemory(frames.front().data(), frames.front().size());
            frames.clear();
            if (SUCCEEDED(hr) && !waitingForM1 &&
                verifier.State() == CompanionPairVerifyServerState::CompanionVerified) break;
        }
        for (auto& frame : frames)
            if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
        SecureZeroMemory(input.data(), input.size());
        if (SUCCEEDED(hr) && verifier.State() != CompanionPairVerifyServerState::CompanionVerified)
            hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        if (FAILED(hr))
        {
            verifier.Cancel();
            SecureZeroMemory(result.ServerSendKey.data(), result.ServerSendKey.size());
            SecureZeroMemory(result.ServerReceiveKey.data(), result.ServerReceiveKey.size());
            SecureZeroMemory(result.IdentityProof.data(), result.IdentityProof.size());
        }
        result.Status = hr;
        return hr;
    }
}
