#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>

namespace OpenSidecar
{
    enum class NativeIpv6TcpConnectStage : uint8_t
    {
        None,
        Validate,
        ParseAddress,
        CreateSocket,
        SetNonblocking,
        ConnectStart,
        ConnectWait,
        ReadSocketError,
        RestoreBlocking,
        Complete
    };

    struct NativeIpv6TcpConnectReport final
    {
        HRESULT Status = E_UNEXPECTED;
        NativeIpv6TcpConnectStage Stage = NativeIpv6TcpConnectStage::None;
        int SocketError = 0;
    };

    inline HRESULT ConnectNativeIpv6TcpEndpoint(
        std::wstring_view address, uint16_t port, ULONG interfaceIndex,
        DWORD budgetMs, HANDLE cancelEvent, SOCKET& connectedSocket,
        NativeIpv6TcpConnectReport& report) noexcept
    {
        report = {};
        report.Stage = NativeIpv6TcpConnectStage::Validate;
        if (connectedSocket != INVALID_SOCKET || address.empty() || address.size() > 63 ||
            address.find(L'\0') != std::wstring_view::npos || port == 0 ||
            budgetMs < 1000 || budgetMs > 300000)
        {
            report.Status = E_INVALIDARG;
            return report.Status;
        }

        sockaddr_in6 endpoint{};
        endpoint.sin6_family = AF_INET6;
        endpoint.sin6_port = htons(port);
        std::wstring addressText;
        try { addressText.assign(address); }
        catch (...) { report.Status = E_OUTOFMEMORY; return report.Status; }
        report.Stage = NativeIpv6TcpConnectStage::ParseAddress;
        if (InetPtonW(AF_INET6, addressText.c_str(), &endpoint.sin6_addr) != 1)
        {
            report.Status = E_INVALIDARG;
            return report.Status;
        }
        const bool linkLocal = endpoint.sin6_addr.u.Byte[0] == 0xFE &&
            (endpoint.sin6_addr.u.Byte[1] & 0xC0) == 0x80;
        if (linkLocal && (interfaceIndex == 0 || interfaceIndex > 65535))
        {
            report.Status = E_INVALIDARG;
            return report.Status;
        }
        endpoint.sin6_scope_id = linkLocal ? interfaceIndex : 0;

        report.Stage = NativeIpv6TcpConnectStage::CreateSocket;
        SOCKET candidate = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (candidate == INVALID_SOCKET)
        {
            report.SocketError = WSAGetLastError();
            report.Status = HRESULT_FROM_WIN32(report.SocketError);
            return report.Status;
        }
        auto fail = [&](HRESULT status, NativeIpv6TcpConnectStage stage) noexcept
        {
            report.Status = status;
            report.Stage = stage;
            closesocket(candidate);
            return status;
        };

        u_long nonblocking = 1;
        report.Stage = NativeIpv6TcpConnectStage::SetNonblocking;
        if (ioctlsocket(candidate, FIONBIO, &nonblocking) == SOCKET_ERROR)
        {
            report.SocketError = WSAGetLastError();
            return fail(HRESULT_FROM_WIN32(report.SocketError), report.Stage);
        }

        report.Stage = NativeIpv6TcpConnectStage::ConnectStart;
        const int connectResult = connect(candidate,
            reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint));
        bool connected = connectResult == 0;
        if (!connected)
        {
            report.SocketError = WSAGetLastError();
            if (report.SocketError != WSAEWOULDBLOCK &&
                report.SocketError != WSAEINPROGRESS &&
                report.SocketError != WSAEINVAL)
                return fail(HRESULT_FROM_WIN32(report.SocketError), report.Stage);

            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            report.Stage = NativeIpv6TcpConnectStage::ConnectWait;
            while (GetTickCount64() < deadline)
            {
                if (cancelEvent)
                {
                    const DWORD cancelled = WaitForSingleObject(cancelEvent, 0);
                    if (cancelled == WAIT_OBJECT_0)
                        return fail(HRESULT_FROM_WIN32(ERROR_CANCELLED), report.Stage);
                    if (cancelled == WAIT_FAILED)
                    {
                        report.SocketError = static_cast<int>(GetLastError());
                        return fail(HRESULT_FROM_WIN32(GetLastError()), report.Stage);
                    }
                }
                const ULONGLONG remaining = deadline - GetTickCount64();
                const DWORD sliceMs = static_cast<DWORD>(
                    (std::min)(remaining, static_cast<ULONGLONG>(100)));
                fd_set writable{}, exceptional{};
                FD_ZERO(&writable);
                FD_ZERO(&exceptional);
                FD_SET(candidate, &writable);
                FD_SET(candidate, &exceptional);
                timeval timeout{ 0, static_cast<long>(sliceMs * 1000) };
                const int selected = select(0, nullptr, &writable, &exceptional, &timeout);
                if (selected == SOCKET_ERROR)
                {
                    report.SocketError = WSAGetLastError();
                    if (report.SocketError == WSAEINTR) continue;
                    return fail(HRESULT_FROM_WIN32(report.SocketError), report.Stage);
                }
                if (selected == 0) continue;

                report.Stage = NativeIpv6TcpConnectStage::ReadSocketError;
                int socketError = 0;
                int socketErrorSize = sizeof(socketError);
                if (getsockopt(candidate, SOL_SOCKET, SO_ERROR,
                    reinterpret_cast<char*>(&socketError), &socketErrorSize) == SOCKET_ERROR)
                {
                    report.SocketError = WSAGetLastError();
                    return fail(HRESULT_FROM_WIN32(report.SocketError), report.Stage);
                }
                report.SocketError = socketError;
                if (socketError != 0)
                    return fail(HRESULT_FROM_WIN32(socketError), report.Stage);
                connected = true;
                break;
            }
            if (!connected)
            {
                report.SocketError = WSAETIMEDOUT;
                return fail(HRESULT_FROM_WIN32(ERROR_TIMEOUT),
                    NativeIpv6TcpConnectStage::ConnectWait);
            }
        }

        nonblocking = 0;
        report.Stage = NativeIpv6TcpConnectStage::RestoreBlocking;
        if (ioctlsocket(candidate, FIONBIO, &nonblocking) == SOCKET_ERROR)
        {
            report.SocketError = WSAGetLastError();
            return fail(HRESULT_FROM_WIN32(report.SocketError), report.Stage);
        }
        connectedSocket = candidate;
        report.Status = S_OK;
        report.Stage = NativeIpv6TcpConnectStage::Complete;
        return S_OK;
    }
}
