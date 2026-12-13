#pragma once

#include "NativeIpv6TcpSocketConnect.h"
#include "NativeScopedMdnsSocket.h"
#include "NativeCompanionPairVerifySocketClient.h"
#include "NativeRapportSocketSession.h"
#include "NativeSidecarLinkHandoff.h"

#include <algorithm>
#include <iterator>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct NativeRdLinkSocketSessionPeerFixture final
    {
        uint8_t Auth = 8;
        std::vector<uint8_t> Identifier{ 1, 2, 3 };
        CompanionSigningPublicKey SigningKey{};
        uint8_t AuthType() const noexcept { return Auth; }
        const std::vector<uint8_t>* VerifiedPeerIdentifier() const noexcept
        { return &Identifier; }
        const CompanionSigningPublicKey* VerifiedPeerSigningKey() const noexcept
        { return &SigningKey; }
    };

    enum class NativeRdLinkSocketSessionStage : uint8_t
    {
        None,
        Browse,
        Resolve,
        EndpointSelection,
        TcpConnect,
        PairVerify,
        PeerCorrelation,
        RapportInitialize,
        Ready
    };

    struct NativeRdLinkSocketSessionReport final
    {
        HRESULT Status = E_UNEXPECTED;
        NativeRdLinkSocketSessionStage Stage = NativeRdLinkSocketSessionStage::None;
        DWORD SocketError = ERROR_SUCCESS;
        ULONG InterfaceIndex = 0;
        size_t InstanceCount = 0;
        size_t ResolvedEndpointCount = 0;
        bool TcpConnected = false;
        bool PairVerifySucceeded = false;
        bool SameAuthenticatedCompanionPeer = false;
        bool RapportInitialized = false;
    };

    inline HRESULT ValidateNativeRdLinkSocketEndpoint(
        const NativeRdLinkDnsSdEndpoint& endpoint, ULONG requiredInterfaceIndex,
        std::wstring_view requiredVersion, std::wstring& linkLocalAddress)
    {
        linkLocalAddress.clear();
        if (!requiredInterfaceIndex || requiredVersion.empty() || endpoint.port == 0 ||
            endpoint.interfaceIndex != requiredInterfaceIndex)
            return E_INVALIDARG;

        size_t versionCount = 0, identityCount = 0;
        std::wstring_view version, identity;
        for (const auto& property : endpoint.properties)
        {
            if (property.first == L"rpVr")
            {
                ++versionCount;
                version = property.second;
            }
            else if (property.first == L"rpAD")
            {
                ++identityCount;
                identity = property.second;
            }
        }
        if (versionCount != 1 || identityCount != 1 || version != requiredVersion ||
            version.empty() || version.size() > 64 || identity.size() != 12 ||
            !std::all_of(version.begin(), version.end(), [](wchar_t c) {
                return c >= 0x20 && c <= 0x7e;
            }) || !std::all_of(identity.begin(), identity.end(), [](wchar_t c) {
                return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
                    (c >= L'A' && c <= L'F');
            }))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const std::wstring* match = nullptr;
        for (const auto& address : endpoint.addresses)
        {
            if (!IsNativeIpv6LinkLocalText(address)) continue;
            if (match) return HRESULT_FROM_WIN32(ERROR_DUP_NAME);
            match = &address;
        }
        if (!match) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        try { linkLocalAddress = *match; }
        catch (...) { return E_OUTOFMEMORY; }
        return S_OK;
    }

    inline bool TestNativeRdLinkSocketEndpointValidation()
    {
        try
        {
            NativeRdLinkDnsSdEndpoint endpoint{};
            endpoint.port = 1234;
            endpoint.interfaceIndex = 6;
            endpoint.addresses = { L"fe80::1" };
            endpoint.properties = { { L"rpVr", L"1" }, { L"rpAD", L"001122AABBCC" } };
            std::wstring address;
            if (FAILED(ValidateNativeRdLinkSocketEndpoint(endpoint, 6, L"1", address)) ||
                address != L"fe80::1") return false;

            endpoint.properties.emplace_back(L"rpAD", L"001122AABBCC");
            if (ValidateNativeRdLinkSocketEndpoint(endpoint, 6, L"1", address) !=
                HRESULT_FROM_WIN32(ERROR_INVALID_DATA)) return false;
            endpoint.properties.pop_back();
            endpoint.addresses.emplace_back(L"fe80::2");
            if (ValidateNativeRdLinkSocketEndpoint(endpoint, 6, L"1", address) !=
                HRESULT_FROM_WIN32(ERROR_DUP_NAME)) return false;

            NativeRdLinkSocketSessionPeerFixture companion{}, rdLink{};
            companion.SigningKey[0] = rdLink.SigningKey[0] = 0xA5;
            if (!AreSameAuthenticatedCompanionPeerCore(companion, rdLink)) return false;
            rdLink.Identifier[0] ^= 1;
            if (AreSameAuthenticatedCompanionPeerCore(companion, rdLink)) return false;
            rdLink.Identifier = companion.Identifier;
            rdLink.SigningKey[0] ^= 1;
            if (AreSameAuthenticatedCompanionPeerCore(companion, rdLink)) return false;
            rdLink.SigningKey = companion.SigningKey;
            rdLink.Auth = 4;
            return !AreSameAuthenticatedCompanionPeerCore(companion, rdLink);
        }
        catch (...) { return false; }
    }

    // Opt-in ordinary TCP route over the inbox UsbNcm network adapter. The
    // caller owns WSAStartup and the Pair-Verify credential/verifier. This
    // object owns the connected socket and the encrypted Rapport session.
    // It is not currently wired into NativeSidecarApplicationSessionHost.
    class NativeRdLinkSocketSession final
    {
    public:
        NativeRdLinkSocketSession() = default;
        ~NativeRdLinkSocketSession() { Close(); }
        NativeRdLinkSocketSession(const NativeRdLinkSocketSession&) = delete;
        NativeRdLinkSocketSession& operator=(const NativeRdLinkSocketSession&) = delete;

        HRESULT DiscoverConnectAndVerify(ULONG interfaceIndex,
            std::wstring_view requiredVersion, DWORD discoveryMs,
            const CompanionPairVerifyClient& authenticatedCompanion,
            CompanionPairVerifyClient& rdLinkVerifier,
            bool createClientIdentityProof, DWORD pairVerifyBudgetMs,
            NativeRdLinkSocketSessionReport& report)
        {
            Close();
            report = {};
            report.InterfaceIndex = interfaceIndex;
            if (!interfaceIndex || requiredVersion.empty() ||
                discoveryMs < 1000 || discoveryMs > 10000 ||
                pairVerifyBudgetMs < 1000 || pairVerifyBudgetMs > 300000 ||
                &authenticatedCompanion == &rdLinkVerifier ||
                authenticatedCompanion.State() != CompanionPairVerifyState::CompanionVerified ||
                rdLinkVerifier.State() != CompanionPairVerifyState::Ready)
            {
                report.Status = E_INVALIDARG;
                return report.Status;
            }

            HRESULT hr = E_FAIL;
            SOCKET candidate = INVALID_SOCKET;
            try
            {
                report.Stage = NativeRdLinkSocketSessionStage::Browse;
                std::vector<NativeRdLinkDnsSdEndpoint> endpoints;
                hr = DiscoverNativeScopedMdnsEndpoints(interfaceIndex, discoveryMs,
                    "_rdlink._tcp.local.", endpoints);
                if (FAILED(hr)) return Fail(report, hr, report.Stage, candidate);
                report.ResolvedEndpointCount = endpoints.size();

                report.Stage = NativeRdLinkSocketSessionStage::EndpointSelection;
                hr = SelectNativeSidecarRdLinkEndpoint(endpoints, interfaceIndex,
                    requiredVersion, m_SelectedEndpoint);
                if (FAILED(hr)) return Fail(report, hr, report.Stage, candidate);
                std::wstring linkLocalAddress;
                hr = ValidateNativeRdLinkSocketEndpoint(m_SelectedEndpoint,
                    interfaceIndex, requiredVersion, linkLocalAddress);
                if (FAILED(hr)) return Fail(report, hr, report.Stage, candidate);

                report.Stage = NativeRdLinkSocketSessionStage::TcpConnect;
                NativeIpv6TcpConnectReport connectReport{};
                hr = ConnectNativeIpv6TcpEndpoint(linkLocalAddress,
                    m_SelectedEndpoint.port, interfaceIndex, pairVerifyBudgetMs,
                    nullptr, candidate, connectReport);
                report.SocketError = connectReport.SocketError;
                if (FAILED(hr)) return Fail(report, hr, report.Stage, candidate);
                report.TcpConnected = true;

                report.Stage = NativeRdLinkSocketSessionStage::PairVerify;
                NativeCompanionPairVerifySocketClientResult verifyResult{};
                hr = RunNativeCompanionPairVerifySocketClient(candidate, rdLinkVerifier,
                    createClientIdentityProof, pairVerifyBudgetMs, verifyResult);
                report.SocketError = verifyResult.SocketError;
                if (FAILED(hr)) return Fail(report, hr, report.Stage, candidate);
                report.PairVerifySucceeded = true;

                report.Stage = NativeRdLinkSocketSessionStage::PeerCorrelation;
                if (!AreSameAuthenticatedCompanionPeer(authenticatedCompanion,
                        rdLinkVerifier))
                    return Fail(report, HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
                        report.Stage, candidate);
                report.SameAuthenticatedCompanionPeer = true;

                report.Stage = NativeRdLinkSocketSessionStage::RapportInitialize;
                m_RapportSession = std::make_unique<NativeRapportSocketSession>();
                hr = m_RapportSession->Initialize(candidate,
                    verifyResult.ClientSendKey.data(), verifyResult.ClientReceiveKey.data(),
                    createClientIdentityProof ? &verifyResult.IdentityProof : nullptr);
                if (FAILED(hr))
                    return Fail(report, hr, report.Stage, candidate);
                m_Socket = candidate;
                candidate = INVALID_SOCKET;
                report.RapportInitialized = true;
                report.Stage = NativeRdLinkSocketSessionStage::Ready;
                report.Status = S_OK;
                return S_OK;
            }
            catch (const std::bad_alloc&)
            {
                return Fail(report, E_OUTOFMEMORY, report.Stage, candidate);
            }
            catch (...)
            {
                return Fail(report, E_FAIL, report.Stage, candidate);
            }
        }

        NativeRapportSocketSession* RapportSession() noexcept
        { return m_RapportSession.get(); }
        const NativeRdLinkDnsSdEndpoint* SelectedEndpoint() const noexcept
        { return m_Socket != INVALID_SOCKET ? &m_SelectedEndpoint : nullptr; }
        bool IsOpen() const noexcept
        { return m_Socket != INVALID_SOCKET && m_RapportSession != nullptr; }

        void Close() noexcept
        {
            m_RapportSession.reset();
            if (m_Socket != INVALID_SOCKET) closesocket(m_Socket);
            m_Socket = INVALID_SOCKET;
            m_SelectedEndpoint = {};
        }

    private:
        HRESULT Fail(NativeRdLinkSocketSessionReport& report, HRESULT error,
            NativeRdLinkSocketSessionStage stage, SOCKET& candidate) noexcept
        {
            report.Status = FAILED(error) ? error : E_FAIL;
            report.Stage = stage;
            m_RapportSession.reset();
            if (candidate != INVALID_SOCKET) closesocket(candidate);
            candidate = INVALID_SOCKET;
            if (m_Socket != INVALID_SOCKET) closesocket(m_Socket);
            m_Socket = INVALID_SOCKET;
            m_SelectedEndpoint = {};
            return report.Status;
        }

        SOCKET m_Socket = INVALID_SOCKET;
        std::unique_ptr<NativeRapportSocketSession> m_RapportSession;
        NativeRdLinkDnsSdEndpoint m_SelectedEndpoint{};
    };
}
