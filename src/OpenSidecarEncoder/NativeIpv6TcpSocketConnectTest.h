#pragma once

#include "NativeIpv6TcpSocketConnect.h"

namespace OpenSidecar::NativeIpv6TcpSocketConnectTest
{
    inline bool RunTests(uint32_t* failedStep = nullptr,
        NativeIpv6TcpConnectReport* failedConnect = nullptr) noexcept
    {
        WSADATA winsock{};
        if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return false;

        SOCKET listener = INVALID_SOCKET;
        SOCKET client = INVALID_SOCKET;
        SOCKET accepted = INVALID_SOCKET;
        bool passed = false;
        uint32_t step = 1;
        NativeIpv6TcpConnectReport connectReport{};
        do
        {
            listener = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
            if (listener == INVALID_SOCKET) break;
            step = 2;
            DWORD ipv6Only = 1;
            if (setsockopt(listener, IPPROTO_IPV6, IPV6_V6ONLY,
                reinterpret_cast<const char*>(&ipv6Only), sizeof(ipv6Only)) == SOCKET_ERROR)
                break;

            sockaddr_in6 local{};
            local.sin6_family = AF_INET6;
            local.sin6_addr = in6addr_loopback;
            step = 3;
            if (bind(listener, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR ||
                listen(listener, 1) == SOCKET_ERROR)
                break;
            int localSize = sizeof(local);
            if (getsockname(listener, reinterpret_cast<sockaddr*>(&local), &localSize) == SOCKET_ERROR)
                break;

            step = 4;
            if (FAILED(ConnectNativeIpv6TcpEndpoint(L"::1", ntohs(local.sin6_port),
                0, 5000, nullptr, client, connectReport)) ||
                connectReport.Stage != NativeIpv6TcpConnectStage::Complete ||
                connectReport.SocketError != 0 || client == INVALID_SOCKET)
                break;
            step = 5;
            accepted = accept(listener, nullptr, nullptr);
            if (accepted == INVALID_SOCKET) break;

            closesocket(accepted);
            accepted = INVALID_SOCKET;
            closesocket(client);
            client = INVALID_SOCKET;

            step = 6;
            if (ConnectNativeIpv6TcpEndpoint(L"fe80::1", ntohs(local.sin6_port),
                0, 1000, nullptr, client, connectReport) != E_INVALIDARG ||
                connectReport.Stage != NativeIpv6TcpConnectStage::ParseAddress ||
                client != INVALID_SOCKET)
                break;
            passed = true;
        } while (false);

        if (accepted != INVALID_SOCKET) closesocket(accepted);
        if (client != INVALID_SOCKET) closesocket(client);
        if (listener != INVALID_SOCKET) closesocket(listener);
        WSACleanup();
        if (!passed && failedStep) *failedStep = step;
        if (!passed && failedConnect) *failedConnect = connectReport;
        return passed;
    }
}
