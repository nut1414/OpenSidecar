#pragma once
#include "NativeRdLinkSocketSession.h"
#include "NativeScopedMdnsSocket.h"

namespace OpenSidecar
{
    struct NativeCompanionSocketSessionReport final
    {
        HRESULT Status = E_UNEXPECTED;
        const char* Stage = "not_started";
        bool PeerVerified = false;
        bool RapportInitialized = false;
    };

    // Diagnostic socket owner for an enrolled Companion peer. Caller owns
    // WSAStartup, the attachment binding, and the loaded Pair-Verify client.
    class NativeCompanionSocketSession final
    {
    public:
        ~NativeCompanionSocketSession() { Close(); }
        NativeCompanionSocketSession() = default;
        NativeCompanionSocketSession(const NativeCompanionSocketSession&) = delete;
        NativeCompanionSocketSession& operator=(const NativeCompanionSocketSession&) = delete;

        HRESULT DiscoverConnectAndVerify(ULONG interfaceIndex,
            std::wstring_view requiredVersion, DWORD discoveryMs, DWORD verifyMs,
            CompanionPairVerifyClient& verifier,
            NativeCompanionSocketSessionReport& report)
        {
            Close();
            report = {};
            if (!interfaceIndex || requiredVersion.empty() || discoveryMs < 1000 ||
                discoveryMs > 10000 || verifyMs < 1000 || verifyMs > 300000 ||
                verifier.State() != CompanionPairVerifyState::Ready)
                return report.Status = E_INVALIDARG;
            auto fail = [&](HRESULT hr)
            { Close(); report.Status = FAILED(hr) ? hr : E_FAIL; return report.Status; };
            try
            {
                HRESULT hr = DiscoverConnectForPairSetup(interfaceIndex, requiredVersion,
                    discoveryMs, verifyMs, report);
                if (FAILED(hr)) return hr;
                report.Stage = "pair_verify";
                NativeCompanionPairVerifySocketClientResult verified;
                hr = RunNativeCompanionPairVerifySocketClient(m_Socket, verifier,
                    true, verifyMs, verified);
                if (FAILED(hr)) return fail(hr);
                report.PeerVerified = true;
                report.Stage = "rapport_initialize";
                m_Rapport = std::make_unique<NativeRapportSocketSession>();
                hr = m_Rapport->Initialize(m_Socket, verified.ClientSendKey.data(),
                    verified.ClientReceiveKey.data(), &verified.IdentityProof);
                if (FAILED(hr)) return fail(hr);
                report.RapportInitialized = true;
                report.Stage = "ready";
                return report.Status = S_OK;
            }
            catch (const std::bad_alloc&) { return fail(E_OUTOFMEMORY); }
            catch (...) { return fail(E_FAIL); }
        }

        // Retains a dedicated plain socket for the user-mediated Pair-Setup
        // coordinator. The caller must not use it concurrently with Rapport.
        HRESULT DiscoverConnectForPairSetup(ULONG interfaceIndex,
            std::wstring_view requiredVersion, DWORD discoveryMs, DWORD connectMs,
            NativeCompanionSocketSessionReport& report)
        {
            Close();
            report = {};
            if (!interfaceIndex || requiredVersion.empty() || discoveryMs < 1000 ||
                discoveryMs > 10000 || connectMs < 1000 || connectMs > 300000)
                return report.Status = E_INVALIDARG;
            auto fail = [&](HRESULT hr)
            { Close(); report.Status = FAILED(hr) ? hr : E_FAIL; return report.Status; };
            try
            {
                report.Stage = "scoped_mdns_discovery";
                std::vector<NativeRdLinkDnsSdEndpoint> endpoints;
                HRESULT hr = DiscoverNativeScopedMdnsEndpoints(interfaceIndex, discoveryMs,
                    "_companion-link._tcp.local.", endpoints);
                if (FAILED(hr)) return fail(hr);
                report.Stage = "endpoint_selection";
                NativeRdLinkDnsSdEndpoint endpoint;
                std::wstring address;
                if (requiredVersion == L"auto")
                {
                    for (const auto& candidate : endpoints)
                    {
                        const auto version = std::find_if(candidate.properties.begin(),
                            candidate.properties.end(), [](const auto& property) { return property.first == L"rpVr"; });
                        if (version == candidate.properties.end()) continue;
                        std::wstring candidateAddress;
                        if (FAILED(ValidateNativeRdLinkSocketEndpoint(candidate, interfaceIndex,
                            version->second, candidateAddress))) continue;
                        if (!address.empty()) return fail(HRESULT_FROM_WIN32(ERROR_DUP_NAME));
                        endpoint = candidate;
                        address = std::move(candidateAddress);
                    }
                    if (address.empty()) return fail(HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
                }
                else
                {
                    hr = SelectNativeSidecarRdLinkEndpoint(endpoints, interfaceIndex,
                        requiredVersion, endpoint);
                    if (FAILED(hr)) return fail(hr);
                    hr = ValidateNativeRdLinkSocketEndpoint(endpoint, interfaceIndex,
                        requiredVersion, address);
                    if (FAILED(hr)) return fail(hr);
                }
                report.Stage = "tcp_connect";
                NativeIpv6TcpConnectReport connected;
                hr = ConnectNativeIpv6TcpEndpoint(address, endpoint.port, interfaceIndex,
                    connectMs, nullptr, m_Socket, connected);
                if (FAILED(hr)) return fail(hr);
                report.Stage = "connected_for_pair_setup";
                return report.Status = S_OK;
            }
            catch (const std::bad_alloc&) { return fail(E_OUTOFMEMORY); }
            catch (...) { return fail(E_FAIL); }
        }
        SOCKET ConnectedSocketForPairSetup() const noexcept
        { return m_Rapport ? INVALID_SOCKET : m_Socket; }

        NativeRapportSocketSession* RapportSession() noexcept { return m_Rapport.get(); }
        void Close() noexcept
        {
            m_Rapport.reset();
            if (m_Socket != INVALID_SOCKET) closesocket(m_Socket);
            m_Socket = INVALID_SOCKET;
        }
    private:
        SOCKET m_Socket = INVALID_SOCKET;
        std::unique_ptr<NativeRapportSocketSession> m_Rapport;
    };
}
