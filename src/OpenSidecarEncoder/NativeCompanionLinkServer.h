#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>

#include "CompanionCredentialLoader.h"
#include "NativeCompanionLinkDnsSdPublisher.h"
#include "NativeRdLinkDnsSdPublisher.h"
#include "NativeCompanionPairVerifySocket.h"

#include <algorithm>
#include <string>

namespace OpenSidecar
{
    // One-shot local Companion Link host. It loads the same-user trusted
    // enrollment, binds an ephemeral IPv6 TCP port, publishes that exact port,
    // and accepts one authenticated Pair-Verify server-role connection.
    // The caller provides the device-specific TXT profile and interface data.
    class NativeCompanionLinkServer final
    {
    public:
        NativeCompanionLinkServer() = default;
        ~NativeCompanionLinkServer() { Stop(); }
        NativeCompanionLinkServer(const NativeCompanionLinkServer&) = delete;
        NativeCompanionLinkServer& operator=(const NativeCompanionLinkServer&) = delete;

        HRESULT Start(const std::wstring& credentialFile, const std::string& usbBinding,
            const std::wstring& serviceInstanceLabel, const std::wstring& hostName,
            const IP6_ADDRESS& localAddress, uint32_t interfaceIndex,
            const RapportCompanionLinkTxtProfile& txtProfile)
        {
            if (m_attempted || credentialFile.empty() || usbBinding.size() != 64 ||
                serviceInstanceLabel.empty() || hostName.empty() || interfaceIndex == 0)
                return E_INVALIDARG;
            m_attempted = true;

            WSADATA wsa{};
            const int startupStatus = WSAStartup(MAKEWORD(2, 2), &wsa);
            if (startupStatus != 0) return HRESULT_FROM_WIN32(startupStatus);
            m_wsaStarted = true;

            HRESULT hr = InitializeCompanionTrustedIdentityFromDpapiFile(
                credentialFile, usbBinding, m_localIdentity);
            if (SUCCEEDED(hr) && !m_localIdentity.HasDeviceIrk()) hr = E_ACCESSDENIED;
            if (SUCCEEDED(hr)) hr = InitializeCompanionPairVerifyServerFromDpapiFile(
                credentialFile, usbBinding, m_verifier);
            RapportCompanionLinkAdvertisement advertisement;
            if (SUCCEEDED(hr)) hr = BuildRapportCompanionLinkAdvertisement(
                m_localIdentity.DeviceIrk.data(), txtProfile, advertisement);
            if (SUCCEEDED(hr) && !ValidateRapportCompanionLinkAdvertisement(advertisement))
                hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            if (FAILED(hr)) { (void)Stop(); return hr; }

            m_listener = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
            if (m_listener == INVALID_SOCKET)
            {
                hr = HRESULT_FROM_WIN32(WSAGetLastError());
                (void)Stop();
                return hr;
            }
            DWORD onlyV6 = 1;
            if (setsockopt(m_listener, IPPROTO_IPV6, IPV6_V6ONLY,
                    reinterpret_cast<const char*>(&onlyV6), sizeof(onlyV6)) == SOCKET_ERROR)
            {
                hr = HRESULT_FROM_WIN32(WSAGetLastError());
                (void)Stop();
                return hr;
            }
            sockaddr_in6 endpoint{};
            endpoint.sin6_family = AF_INET6;
            static_assert(sizeof(endpoint.sin6_addr) == sizeof(localAddress),
                "Windows IPv6 address layouts must match");
            memcpy(&endpoint.sin6_addr, &localAddress, sizeof(endpoint.sin6_addr));
            endpoint.sin6_port = 0;
            if (bind(m_listener, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == SOCKET_ERROR ||
                listen(m_listener, 1) == SOCKET_ERROR)
            {
                hr = HRESULT_FROM_WIN32(WSAGetLastError());
                (void)Stop();
                return hr;
            }
            int endpointSize = sizeof(endpoint);
            if (getsockname(m_listener, reinterpret_cast<sockaddr*>(&endpoint), &endpointSize) == SOCKET_ERROR)
            {
                hr = HRESULT_FROM_WIN32(WSAGetLastError());
                (void)Stop();
                return hr;
            }
            m_port = ntohs(endpoint.sin6_port);
            if (!m_port)
            {
                (void)Stop();
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }

            hr = m_publisher.Start(serviceInstanceLabel, hostName, localAddress,
                m_port, interfaceIndex, advertisement);
            if (FAILED(hr)) { (void)Stop(); return hr; }
            return S_OK;
        }

        HRESULT AcceptAndVerify(DWORD budgetMs, NativeCompanionPairVerifySocketResult& result)
        {
            if (!m_wsaStarted || m_listener == INVALID_SOCKET || m_accepted != INVALID_SOCKET ||
                m_verifier.State() != CompanionPairVerifyServerState::Ready ||
                budgetMs < 1000 || budgetMs > 300000) return E_INVALIDARG;
            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            while (GetTickCount64() < deadline)
            {
                const ULONGLONG now = GetTickCount64();
                const DWORD remaining = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 250));
                fd_set readable{};
                FD_ZERO(&readable);
                FD_SET(m_listener, &readable);
                timeval timeout{ static_cast<long>(remaining / 1000),
                    static_cast<long>((remaining % 1000) * 1000) };
                const int selected = select(0, &readable, nullptr, nullptr, &timeout);
                if (selected == 0) continue;
                if (selected == SOCKET_ERROR) return HRESULT_FROM_WIN32(WSAGetLastError());
                m_accepted = accept(m_listener, nullptr, nullptr);
                if (m_accepted == INVALID_SOCKET) return HRESULT_FROM_WIN32(WSAGetLastError());
                const DWORD remainingMs = static_cast<DWORD>(deadline - GetTickCount64());
                if (remainingMs < 1000)
                {
                    closesocket(m_accepted);
                    m_accepted = INVALID_SOCKET;
                    return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                }
                const HRESULT hr = RunNativeCompanionPairVerifySocketServer(
                    m_accepted, m_verifier, true, remainingMs, result);
                if (FAILED(hr))
                {
                    // Pair-Verify is one-shot; retire the whole published
                    // endpoint so clients are not directed to a dead verifier.
                    (void)Stop();
                }
                return hr;
            }
            return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        }

        bool TakeVerifiedSocket(SOCKET& socketOut) noexcept
        {
            socketOut = INVALID_SOCKET;
            if (m_accepted == INVALID_SOCKET ||
                m_verifier.State() != CompanionPairVerifyServerState::CompanionVerified) return false;
            socketOut = m_accepted;
            m_accepted = INVALID_SOCKET;
            return true;
        }

        uint16_t Port() const noexcept { return m_port; }
        bool IsPublished() const noexcept
        { return m_publisher.IsRegistered() && m_rdLinkPublisher.IsRegistered(); }

        // Adds the exact native Sidecar RDLink service once the caller has
        // measured its selected local address/interface and source profile.
        // The listener is a separate service with a separate dynamic port.
        HRESULT StartRdLinkAdvertisement(const std::wstring& hostName,
            const IP6_ADDRESS& localAddress, uint32_t interfaceIndex,
            uint16_t rdLinkListenerPort)
        {
            if (!m_wsaStarted || !m_publisher.IsRegistered() || !rdLinkListenerPort ||
                m_rdLinkPublisher.IsRegistered()) return E_INVALIDARG;
            HRESULT hr = BuildRapportNativeRdLinkProfile(
                m_localIdentity.DeviceIrk.data(), m_rdLinkProfile);
            if (SUCCEEDED(hr)) hr = m_rdLinkPublisher.Start(hostName, localAddress,
                rdLinkListenerPort, interfaceIndex, m_rdLinkProfile);
            return hr;
        }

        HRESULT Stop() noexcept
        {
            HRESULT result = m_publisher.Stop();
            const HRESULT rdLinkResult = m_rdLinkPublisher.Stop();
            if (SUCCEEDED(result) && FAILED(rdLinkResult)) result = rdLinkResult;
            if (m_accepted != INVALID_SOCKET) closesocket(m_accepted);
            if (m_listener != INVALID_SOCKET) closesocket(m_listener);
            m_accepted = INVALID_SOCKET;
            m_listener = INVALID_SOCKET;
            m_port = 0;
            if (m_wsaStarted)
            {
                WSACleanup();
                m_wsaStarted = false;
            }
            return result;
        }

    private:
        CompanionLocalIdentity m_localIdentity;
        CompanionPairVerifyServer m_verifier;
        NativeCompanionLinkDnsSdPublisher m_publisher;
        RapportNativeRdLinkProfile m_rdLinkProfile;
        NativeRdLinkDnsSdPublisher m_rdLinkPublisher;
        SOCKET m_listener = INVALID_SOCKET;
        SOCKET m_accepted = INVALID_SOCKET;
        uint16_t m_port = 0;
        bool m_wsaStarted = false;
        bool m_attempted = false;
    };
}
