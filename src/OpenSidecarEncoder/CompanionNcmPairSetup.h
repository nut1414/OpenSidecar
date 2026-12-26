#pragma once

#include "CompanionCredentialEnrollment.h"
#include "NcmIpv6TcpRequestStream.h"
#include "RapportFraming.h"
#include "SodiumEd25519.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    // Drives the complete auth-type-8 Pair-Setup transcript over the existing
    // IPv6/TCP/NCM stream. The owner still performs USB bulk I/O and presents
    // the wait-for-password state to the appropriate provisioning source.
    class CompanionNcmPairSetup final
    {
    public:
        enum class State { Empty, TcpHandshake, WaitingM2, WaitingPassword, WaitingM4,
            WaitingM6, Complete, Failed };

        // Set pendingIdentityAlreadySaved only after loading and validating
        // the same-user DPAPI pending record for this exact USB binding.
        CompanionNcmPairSetup(NcmIpv6TcpRequestStream& link,
            CompanionLocalIdentity& localIdentity, std::string usbBinding,
            std::wstring pendingCredentialPath, std::wstring resultCredentialPath,
            const RapportOpackValue& encryptedClientInfo,
            const RapportOpackValue& outerPeerInfo,
            uint8_t passwordType = 3, uint32_t lastXid = 0,
            bool pendingIdentityAlreadySaved = false)
            : m_Link(link), m_LocalIdentity(localIdentity), m_UsbBinding(std::move(usbBinding)),
              m_PendingPath(std::move(pendingCredentialPath)),
              m_ResultPath(std::move(resultCredentialPath)),
              m_OuterPeerInfo(outerPeerInfo), m_PasswordType(passwordType), m_LastXid(lastXid),
              m_PendingIdentityAlreadySaved(pendingIdentityAlreadySaved), m_FrameDecoder(8192)
        {
            m_ClientInfoStatus = BuildCompanionClientInfoWithAltIrk(
                m_LocalIdentity, encryptedClientInfo, m_EncryptedClientInfo);
        }

        ~CompanionNcmPairSetup() { WipeLocalAltIrkFromClientInfo(); }

        State CurrentState() const noexcept { return m_State; }
        uint32_t LastXid() const noexcept { return m_LastXid; }
        bool HasPeerPairingError() const noexcept { return m_PeerPairingError; }
        bool HasPeerPairingErrorCode() const noexcept { return m_PeerPairingErrorCodeValid; }
        uint8_t PeerPairingErrorCode() const noexcept { return m_PeerPairingErrorCode; }
        bool HasPeerRetryDelay() const noexcept { return m_PeerRetryDelayPresent; }
        size_t PeerRetryDelayLength() const noexcept { return m_PeerRetryDelayLength; }
        bool HasPeerRetryDelaySeconds() const noexcept { return m_PeerRetryDelaySecondsValid; }
        uint32_t PeerRetryDelaySeconds() const noexcept { return m_PeerRetryDelaySeconds; }

        bool Start(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!PrepareStart() || !m_Link.Start(outputNtb)) return Fail();
            return true;
        }

        // Continue on the TCP connection opened by a preceding USB discovery
        // pump. This lets one channel owner keep NCM/TCP state alive through
        // peer discovery and into Pair-Setup.
        bool StartOnEstablishedTcp(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_Link.CurrentState() != Ipv6TcpRequestStream::State::WaitingResponse ||
                !PrepareStart()) return Fail();
            m_Link.EnableNeighborReplies();
            return AdvanceAfterWrite(outputNtb);
        }

        bool ReadCompleted(const uint8_t* bytes, size_t size, bool usbShortPacket,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State == State::Failed || m_State == State::Complete ||
                !m_Link.ReadCompleted(bytes, size, usbShortPacket, outputNtb) ||
                m_Link.CurrentState() == Ipv6TcpRequestStream::State::Failed) return Fail();
            return true;
        }

        // Called only after the corresponding USB bulk OUT completed.
        void OutputWriteCompleted() { m_Link.OutputWriteCompleted(); }

        // The owner supplies a timer. Retry accounting advances only after the
        // retransmitted NTB has completed USB bulk OUT successfully.
        bool PrepareRetransmission(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State == State::Empty || m_State == State::Failed ||
                m_State == State::Complete || m_State == State::WaitingPassword) return false;
            return m_Link.PrepareRetransmission(outputNtb);
        }

        // The PairSetup password enters only after the state-2 M2 challenge.
        // Type 10 uses its provisioned UUIDString; numeric profiles use a PIN.
        // Neither value is persisted or copied into the session object.
        HRESULT SubmitPassword(std::string_view operatorPassword, std::vector<uint8_t>& outputNtb)
        {
            return SubmitPasswordCore(operatorPassword, nullptr, outputNtb);
        }

#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
        // Deterministic SRP ephemeral injection is exposed only to test builds.
        HRESULT SubmitPasswordForTesting(std::string_view syntheticPassword,
            const std::array<uint8_t, Companion::Srp3072PrivateBytes>& privateValue,
            std::vector<uint8_t>& outputNtb)
        {
            return SubmitPasswordCore(syntheticPassword, &privateValue, outputNtb);
        }
#endif

    private:
        HRESULT SubmitPasswordCore(std::string_view operatorPassword,
            const std::array<uint8_t, Companion::Srp3072PrivateBytes>* testPrivateValue,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State != State::WaitingPassword || operatorPassword.empty()) return E_UNEXPECTED;
            std::vector<uint8_t> m3;
            const uint32_t m3Xid = NextRapportXid(m_M1Xid);
#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
            HRESULT hr = testPrivateValue
                ? m_Client.ReceiveM2ForTesting(operatorPassword, m_PasswordType, m3Xid,
                    m_M2.data(), m_M2.size(), *testPrivateValue, m3)
                : m_Client.ReceiveM2(operatorPassword, m_PasswordType, m3Xid,
                    m_M2.data(), m_M2.size(), m3);
#else
            (void)testPrivateValue;
            HRESULT hr = m_Client.ReceiveM2(operatorPassword, m_PasswordType, m3Xid,
                m_M2.data(), m_M2.size(), m3);
#endif
            Wipe(m_M2);
            if (FAILED(hr) || m3.empty() || !m_Link.AppendRequest(m3.data(), m3.size(), outputNtb))
            {
                Wipe(m3);
                Fail();
                return FAILED(hr) ? hr : E_FAIL;
            }
            Wipe(m3);
            m_LastXid = m3Xid;
            m_State = State::WaitingM4;
            return S_OK;
        }

    public:


        // Consume one protocol response after the preceding TCP ACK was sent.
        // M4 automatically produces M5 after the pending DPAPI record is durable.
        bool AdvanceAfterWrite(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State == State::WaitingPassword) return true;
            if (m_State == State::TcpHandshake &&
                m_Link.CurrentState() == Ipv6TcpRequestStream::State::WaitingResponse)
            {
                if (!m_Link.AppendRequest(m_M1.data(), m_M1.size(), outputNtb)) return Fail();
                Wipe(m_M1);
                m_LastXid = m_M1Xid;
                m_State = State::WaitingM2;
                return true;
            }
            if (m_State == State::TcpHandshake) return true;
            if (m_State != State::WaitingM2 && m_State != State::WaitingM4 &&
                m_State != State::WaitingM6) return false;
            std::vector<uint8_t> received;
            m_Link.DrainResponse(received);
            std::vector<std::vector<uint8_t>> decoded;
            if (m_FrameDecoder.Feed(received.data(), received.size(), decoded) !=
                RapportFrameFeedResult::Accepted) return Fail();
            try
            {
                for (auto& frame : decoded) m_PendingFrames.push_back(std::move(frame));
            }
            catch (...) { return Fail(); }
            if (m_PendingFrames.empty())
            {
                // An empty FIN also ends the exchange. Still decode any
                // response carried with FIN so a peer error or delay survives.
                if (m_Link.IsPeerClosed()) return Fail();
                return true;
            }

            std::vector<uint8_t> frame = std::move(m_PendingFrames.front());
            m_PendingFrames.erase(m_PendingFrames.begin());
            if (m_State == State::WaitingM2)
            {
                CompanionPairSetupChallenge challenge{};
                const HRESULT hr = DecodeCompanionPairSetupM1Response(frame.data(), frame.size(), challenge);
                if (SUCCEEDED(hr))
                {
                    m_PeerPairingError = challenge.PairingError;
                    m_PeerPairingErrorCodeValid = challenge.PairingErrorCodeValid;
                    m_PeerPairingErrorCode = challenge.PairingErrorCode;
                    m_PeerRetryDelayPresent = challenge.RetryDelayPresent;
                    m_PeerRetryDelayLength = challenge.RetryDelayLength;
                    m_PeerRetryDelaySecondsValid = challenge.RetryDelaySecondsValid;
                    m_PeerRetryDelaySeconds = challenge.RetryDelaySeconds;
                }
                if (FAILED(hr) || !IsCompanionPairSetupChallenge(challenge) ||
                    m_Link.IsPeerClosed()) return Fail();
                m_M2 = std::move(frame);
                m_State = State::WaitingPassword;
                return true;
            }
            if (m_State == State::WaitingM4)
            {
                if (FAILED(m_Client.ReceiveM4(frame.data(), frame.size())) ||
                    !m_Client.TakeSessionKey(m_SrpSessionKey)) return Fail();
                if (!m_PendingIdentityAlreadySaved && FAILED(SaveCompanionPendingCredential(m_PendingPath,
                        m_UsbBinding, m_LocalIdentity, m_PasswordType == 0 ? 0 : 8))) return Fail();
                const uint32_t m5Xid = NextRapportXid(m_LastXid);
                std::vector<uint8_t> m5;
                const HRESULT hr = BuildCompanionPairSetupM5Frame(m_PasswordType, m5Xid,
                    m_SrpSessionKey, reinterpret_cast<const uint8_t*>(m_LocalIdentity.Identifier.data()),
                    m_LocalIdentity.Identifier.size(), m_LocalIdentity.PublicKey,
                    m_EncryptedClientInfo, m_OuterPeerInfo, m_Signer, m5);
                WipeLocalAltIrkFromClientInfo();
                if (FAILED(hr) || m5.empty() || !m_Link.AppendRequest(m5.data(), m5.size(), outputNtb))
                {
                    Wipe(m5);
                    return Fail();
                }
                Wipe(m5);
                m_LastXid = m5Xid;
                m_State = State::WaitingM6;
                return true;
            }

            CompanionPairSetupIdentity peerIdentity{};
            const HRESULT hr = DecodeAndVerifyCompanionPairSetupM6(m_SrpSessionKey,
                frame.data(), frame.size(), CreateSodiumEd25519PeerVerifier(), peerIdentity);
            if (FAILED(hr) || !peerIdentity.IsVerified() ||
                FAILED(SaveCompanionResultCredential(m_ResultPath, m_UsbBinding,
                    m_LocalIdentity, peerIdentity, m_PasswordType == 0 ? 0 : 8)))
            {
                WipeIdentity(peerIdentity);
                return Fail();
            }
            WipeIdentity(peerIdentity);
            SecureZeroMemory(m_SrpSessionKey.data(), m_SrpSessionKey.size());
            m_Signer = {};
            m_State = State::Complete;
            return true;
        }

        void Cancel() noexcept { Fail(); }

    private:
        bool PrepareStart()
        {
            if (m_State != State::Empty || !IsCanonicalHostUuid(m_LocalIdentity.Identifier) ||
                FAILED(m_ClientInfoStatus) ||
                !IsSupportedCompanionPairSetupPasswordType(m_PasswordType) ||
                !IsBinding(m_UsbBinding) || m_PendingPath.empty() || m_ResultPath.empty() ||
                !AreCredentialPathsDistinct(m_PendingPath, m_ResultPath))
                return false;
            if (FAILED(CreateCompanionLocalIdentitySigner(m_LocalIdentity, m_Signer))) return false;
            m_M1Xid = NextRapportXid(m_LastXid);
            if (FAILED(m_Client.Start(m_PasswordType, m_M1Xid, m_M1)) || m_M1.empty()) return false;
            m_State = State::TcpHandshake;
            return true;
        }

        static bool IsBinding(const std::string& value)
        {
            return value.size() == 64 && std::all_of(value.begin(), value.end(),
                [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
        }

        static bool AreCredentialPathsDistinct(const std::wstring& pending,
            const std::wstring& result) noexcept
        {
            std::wstring normalizedPending;
            std::wstring normalizedResult;
            if (!NormalizeCredentialPath(pending, normalizedPending) ||
                !NormalizeCredentialPath(result, normalizedResult) ||
                normalizedPending.size() > static_cast<size_t>((std::numeric_limits<int>::max)()) ||
                normalizedResult.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) return false;
            const int comparison = CompareStringOrdinal(normalizedPending.data(),
                static_cast<int>(normalizedPending.size()), normalizedResult.data(),
                static_cast<int>(normalizedResult.size()), TRUE);
            return comparison == CSTR_LESS_THAN || comparison == CSTR_GREATER_THAN;
        }

        static bool NormalizeCredentialPath(const std::wstring& path,
            std::wstring& normalized) noexcept
        {
            if (path.empty()) return false;
            const DWORD required = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
            if (required == 0 || required > 32768) return false;
            try
            {
                std::wstring buffer(required, L'\0');
                const DWORD written = GetFullPathNameW(path.c_str(), required,
                    buffer.data(), nullptr);
                if (written == 0 || written >= required) return false;
                buffer.resize(written);
                std::replace(buffer.begin(), buffer.end(), L'/', L'\\');
                // Win32 file APIs ignore trailing periods and spaces in each
                // ordinary path component. Without applying that rule here,
                // `credential.dpapi` and `credential.dpapi.` compare distinct
                // even though CreateFile/MoveFile address the same file. That
                // can allow M5 to be sent and make the M6 result save fail.
                const size_t rootEnd = CredentialPathRootLength(buffer);
                if (rootEnd == 0) return false;
                size_t component = rootEnd;
                while (component < buffer.size())
                {
                    const size_t separator = buffer.find(L'\\', component);
                    const size_t end = separator == std::wstring::npos ? buffer.size() : separator;
                    size_t trimmedEnd = end;
                    while (trimmedEnd > component &&
                        (buffer[trimmedEnd - 1] == L'.' || buffer[trimmedEnd - 1] == L' '))
                        --trimmedEnd;
                    if (trimmedEnd == component) return false;
                    buffer.erase(trimmedEnd, end - trimmedEnd);
                    if (separator == std::wstring::npos) break;
                    component = trimmedEnd + 1;
                }
                normalized.swap(buffer);
                return true;
            }
            catch (...) { return false; }
        }

        static size_t CredentialPathRootLength(const std::wstring& path) noexcept
        {
            // Accept normal drive-rooted and UNC paths. Device/extended-length
            // namespaces have different trailing-dot semantics, so reject
            // those rather than claim they are normalized as Win32 paths.
            if (path.size() >= 3 &&
                ((path[0] >= L'A' && path[0] <= L'Z') ||
                 (path[0] >= L'a' && path[0] <= L'z')) &&
                path[1] == L':' && path[2] == L'\\') return 3;
            if (path.size() < 5 || path[0] != L'\\' || path[1] != L'\\' ||
                path[2] == L'?' || path[2] == L'.') return 0;
            const size_t serverEnd = path.find(L'\\', 2);
            if (serverEnd == std::wstring::npos || serverEnd == 2) return 0;
            const size_t shareStart = serverEnd + 1;
            const size_t shareEnd = path.find(L'\\', shareStart);
            if (shareStart >= path.size() || shareStart == shareEnd) return 0;
            return shareEnd == std::wstring::npos ? path.size() : shareEnd + 1;
        }

        // The paired-peer initializer on iPad turns this identifier into a
        // UUIDString and stores that value as idsDeviceID for later Bonjour
        // resolution. Keep the production Pair-Setup identity in that domain.
        static bool IsCanonicalHostUuid(const std::string& value)
        {
            if (value.size() != 36) return false;
            for (size_t i = 0; i < value.size(); ++i)
            {
                if (i == 8 || i == 13 || i == 18 || i == 23)
                {
                    if (value[i] != '-') return false;
                }
                else if (!((value[i] >= '0' && value[i] <= '9') ||
                    (value[i] >= 'a' && value[i] <= 'f'))) return false;
            }
            return true;
        }
        static void Wipe(std::vector<uint8_t>& value) noexcept
        {
            if (!value.empty()) SecureZeroMemory(value.data(), value.size());
            value.clear();
        }
        static void WipeIdentity(CompanionPairSetupIdentity& value) noexcept
        {
            Wipe(value.Identifier);
            Wipe(value.VerifiedPeerProofTlv);
            SecureZeroMemory(value.PublicKey.data(), value.PublicKey.size());
        }
        void WipeLocalAltIrkFromClientInfo() noexcept
        {
            if (m_EncryptedClientInfo.Kind != RapportOpackValue::Type::Dictionary) return;
            for (auto& entry : m_EncryptedClientInfo.Dictionary)
            {
                if (entry.first == "altIRK" && entry.second.Kind == RapportOpackValue::Type::Data)
                {
                    if (!entry.second.Bytes.empty())
                        SecureZeroMemory(entry.second.Bytes.data(), entry.second.Bytes.size());
                    entry.second.Bytes.clear();
                }
            }
        }
        bool Fail() noexcept
        {
            m_Client.Cancel();
            SecureZeroMemory(m_SrpSessionKey.data(), m_SrpSessionKey.size());
            Wipe(m_M1);
            Wipe(m_M2);
            for (auto& frame : m_PendingFrames) Wipe(frame);
            m_PendingFrames.clear();
            m_FrameDecoder.Reset();
            m_Signer = {};
            if (m_State != State::Complete) m_State = State::Failed;
            return false;
        }

        NcmIpv6TcpRequestStream& m_Link;
        CompanionLocalIdentity& m_LocalIdentity;
        std::string m_UsbBinding;
        std::wstring m_PendingPath;
        std::wstring m_ResultPath;
        RapportOpackValue m_EncryptedClientInfo;
        HRESULT m_ClientInfoStatus = E_PENDING;
        RapportOpackValue m_OuterPeerInfo;
        uint8_t m_PasswordType;
        uint32_t m_LastXid;
        bool m_PendingIdentityAlreadySaved;
        bool m_PeerPairingError = false;
        bool m_PeerPairingErrorCodeValid = false;
        uint8_t m_PeerPairingErrorCode = 0;
        bool m_PeerRetryDelayPresent = false;
        size_t m_PeerRetryDelayLength = 0;
        bool m_PeerRetryDelaySecondsValid = false;
        uint32_t m_PeerRetryDelaySeconds = 0;
        uint32_t m_M1Xid = 0;
        CompanionPairSetupSrpClient m_Client;
        CompanionIdentitySigner m_Signer;
        State m_State = State::Empty;
        std::array<uint8_t, Companion::Srp3072DigestBytes> m_SrpSessionKey{};
        RapportFrameDecoder m_FrameDecoder;
        std::vector<uint8_t> m_M1;
        std::vector<uint8_t> m_M2;
        std::vector<std::vector<uint8_t>> m_PendingFrames;
    };
}
