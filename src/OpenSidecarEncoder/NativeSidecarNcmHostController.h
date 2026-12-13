#pragma once

#include "Ipv6Icmpv6Ethernet.h"
#include "NativeNcmCompanionLinkServerPump.h"
#include "NativeSidecarHostConfig.h"
#include "NativeSidecarSessionWorker.h"

#include <optional>
#include <algorithm>
#include <string>
#include <utility>

namespace OpenSidecar
{
    // Owns the NCM Companion Link admission stage for one interactive-user
    // session. Member declaration order is intentional: the accepted session
    // is destroyed before its worker-owned verifier, and the worker before its
    // loaded profile/self-info configuration.
    template<class Channel>
    class NativeSidecarNcmHostController final
    {
    public:
        enum class State
        {
            Empty,
            CredentialsReady,
            EndpointReady,
            CompanionVerified,
            Failed
        };

        NativeSidecarNcmHostController() = default;
        NativeSidecarNcmHostController(const NativeSidecarNcmHostController&) = delete;
        NativeSidecarNcmHostController& operator=(const NativeSidecarNcmHostController&) = delete;
        NativeSidecarNcmHostController(NativeSidecarNcmHostController&&) = delete;
        NativeSidecarNcmHostController& operator=(NativeSidecarNcmHostController&&) = delete;

        HRESULT Initialize(HostConfig::LoadedHostConfig&& config,
            const std::wstring& credentialFile, bool loadRdLinkClient)
        {
            if (m_State != State::Empty || credentialFile.empty() ||
                !config.CredentialTargetLoaded || !config.ProfileLoaded ||
                !config.SelfInfoLoaded || config.Error != ERROR_SUCCESS ||
                !IsValidUsbBinding(config.UsbBinding))
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));

            m_Config = std::move(config);
            const HRESULT result = m_Worker.LoadCredentials(credentialFile,
                m_Config.UsbBinding, m_Config.Profile, loadRdLinkClient);
            if (FAILED(result)) return Fail(result);
            m_State = State::CredentialsReady;
            return S_OK;
        }

        HRESULT Start(Channel& channel, const Ipv6UdpEthernetConfig& network,
            std::string instanceLabel, std::string hostName, uint16_t port,
            uint32_t initialTcpSequence, uint16_t firstOutputNtbSequence,
            DWORD budgetMs, HANDLE cancelEvent = nullptr)
        {
            if (m_State != State::CredentialsReady || !channel.IsOpen() ||
                instanceLabel.empty() || hostName.empty() || port == 0 ||
                budgetMs < 10000 || budgetMs > 300000 ||
                !m_Worker.IsCredentialsReady() ||
                !ValidateRapportCompanionLinkAdvertisement(m_Worker.Advertisement()))
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_STATE));

            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_Report.Status = NativeNcmCompanionLinkServerReport::Result::Cancelled;
                m_Report.Win32Error = ERROR_CANCELLED;
                return Fail(HRESULT_FROM_WIN32(ERROR_CANCELLED));
            }

            try
            {
                m_Advertiser.emplace(network, channel.OutputLimits(),
                    firstOutputNtbSequence, std::move(instanceLabel),
                    std::move(hostName), port, m_Worker.Advertisement());
                m_Listener.emplace(network.SourceMac, network.SourceAddress, port,
                    initialTcpSequence, channel.InputLimits(), channel.OutputLimits(),
                    firstOutputNtbSequence);
                m_Connection.emplace(m_Worker.CompanionVerifier(), true,
                    channel.InputLimits(), channel.OutputLimits());
            }
            catch (...)
            {
                return Fail(HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY));
            }

            if (!m_Advertiser->IsValid())
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));

            m_State = State::EndpointReady;
            try { m_Report = RunNativeNcmCompanionLinkServer(channel,
                *m_Listener, *m_Advertiser, *m_Connection, budgetMs, cancelEvent); }
            catch (...)
            {
                m_Report = {};
                m_Report.Status = NativeNcmCompanionLinkServerReport::Result::ProtocolFailure;
                m_Report.Win32Error = ERROR_GEN_FAILURE;
                return Fail(HRESULT_FROM_WIN32(ERROR_GEN_FAILURE));
            }

            if (m_Report.Status != NativeNcmCompanionLinkServerReport::Result::CompanionVerified ||
                m_Worker.CompanionVerifier().State() != CompanionPairVerifyServerState::CompanionVerified ||
                m_Connection->PairVerify.VerifiedPeerIdentifier() == nullptr)
            {
                DWORD error = m_Report.Win32Error;
                if (error == ERROR_SUCCESS)
                    error = m_Report.Status == NativeNcmCompanionLinkServerReport::Result::TimedOut
                        ? ERROR_TIMEOUT
                        : (m_Report.Status == NativeNcmCompanionLinkServerReport::Result::Cancelled
                            ? ERROR_CANCELLED
                        : (m_Report.Status == NativeNcmCompanionLinkServerReport::Result::IoFailure
                            ? ERROR_GEN_FAILURE : ERROR_ACCESS_DENIED));
                return Fail(HRESULT_FROM_WIN32(error));
            }

            m_State = State::CompanionVerified;
            return S_OK;
        }

        NativeSidecarSessionWorker& Worker() noexcept { return m_Worker; }
        const NativeSidecarSessionWorker& Worker() const noexcept { return m_Worker; }
        const HostConfig::LoadedHostConfig& Config() const noexcept { return m_Config; }
        State CurrentState() const noexcept { return m_State; }
        const NativeNcmCompanionLinkServerReport& Report() const noexcept { return m_Report; }

        NativeCompanionPairVerifyServerSession* AuthenticatedConnection() noexcept
        {
            return HasAuthenticatedConnection() ? &*m_Connection : nullptr;
        }
        const NativeCompanionPairVerifyServerSession* AuthenticatedConnection() const noexcept
        {
            return HasAuthenticatedConnection() ? &*m_Connection : nullptr;
        }

        NcmIpv6CompanionLinkAdvertiser* Advertiser() noexcept
        { return m_Advertiser ? &*m_Advertiser : nullptr; }
        NcmIpv6TcpPassiveOpen* Listener() noexcept
        { return m_Listener ? &*m_Listener : nullptr; }

    private:
        static bool IsValidUsbBinding(const std::string& binding) noexcept
        {
            return binding.size() == 64 && std::all_of(binding.begin(), binding.end(),
                [](char value) { return (value >= '0' && value <= '9') ||
                    (value >= 'a' && value <= 'f'); });
        }

        HRESULT Fail(HRESULT result) noexcept
        {
            m_State = State::Failed;
            return result;
        }

        bool HasAuthenticatedConnection() const noexcept
        {
            return m_State == State::CompanionVerified && m_Connection.has_value() &&
                m_Connection->PairVerify.VerifiedPeerIdentifier() != nullptr;
        }

        HostConfig::LoadedHostConfig m_Config{};
        NativeSidecarSessionWorker m_Worker;
        std::optional<NcmIpv6CompanionLinkAdvertiser> m_Advertiser;
        std::optional<NcmIpv6TcpPassiveOpen> m_Listener;
        std::optional<NativeCompanionPairVerifyServerSession> m_Connection;
        NativeNcmCompanionLinkServerReport m_Report{};
        State m_State = State::Empty;
    };
}
