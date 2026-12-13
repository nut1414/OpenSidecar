#pragma once

#include "CompanionCredentialLoader.h"
#include "NativeSidecarSessionCoordinator.h"

namespace OpenSidecar
{
    // Per-interactive-user owner for the authenticated NCM session stage.
    // DPAPI credentials and their page-locked identity live with this object;
    // channel and live protocol sessions are synchronously borrowed by each
    // operation and are never retained past the call.
    class NativeSidecarSessionWorker final
    {
    public:
        enum class State
        {
            Empty,
            CredentialsReady,
            ControlReady,
            RouteReady,
            Failed
        };

        NativeSidecarSessionWorker() = default;
        ~NativeSidecarSessionWorker()
        {
            ClearRouteSecrets();
        }
        NativeSidecarSessionWorker(const NativeSidecarSessionWorker&) = delete;
        NativeSidecarSessionWorker& operator=(const NativeSidecarSessionWorker&) = delete;
        NativeSidecarSessionWorker(NativeSidecarSessionWorker&&) = delete;
        NativeSidecarSessionWorker& operator=(NativeSidecarSessionWorker&&) = delete;

        HRESULT LoadCredentials(const std::wstring& credentialFile,
            const std::string& expectedUsbBinding,
            const RapportCompanionLinkTxtProfile& profile,
            bool loadRdLinkClient)
        {
            if (m_State != State::Empty || credentialFile.empty() ||
                expectedUsbBinding.size() != 64)
                return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);

            HRESULT result = ValidateSameUserDpapiWorkerContext();
            if (SUCCEEDED(result)) result = InitializeCompanionTrustedIdentityFromDpapiFile(
                credentialFile, expectedUsbBinding, m_LocalIdentity);
            if (SUCCEEDED(result))
                result = InitializeCompanionPairVerifyServerFromDpapiFile(
                    credentialFile, expectedUsbBinding, m_CompanionVerifier);
            if (SUCCEEDED(result) && loadRdLinkClient)
                result = InitializeCompanionPairVerifyClientFromDpapiFile(
                    credentialFile, expectedUsbBinding, m_RdLinkClient);
            if (SUCCEEDED(result) && m_LocalIdentity.HasDeviceIrk())
                result = BuildRapportCompanionLinkAdvertisement(
                    m_LocalIdentity.DeviceIrk.data(), profile, m_Advertisement);
            else if (SUCCEEDED(result))
                result = E_ACCESSDENIED;
            if (SUCCEEDED(result) && !ValidateRapportCompanionLinkAdvertisement(m_Advertisement))
                result = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

            if (FAILED(result))
            {
                ClearRouteSecrets();
                m_State = State::Failed;
                return result;
            }
            m_State = State::CredentialsReady;
            return S_OK;
        }

        template<class Channel, class CompanionSession>
        const NativeSidecarControlReport& RunControl(Channel& channel,
            CompanionSession& companionSession, const RapportOpackValue& systemInfo,
            uint32_t localSessionId, DWORD budgetMs,
            bool bluetoothHighPriority = false,
            bool sessionBluetoothHighPriority = false, uint8_t frameTag = 0x0C,
            HANDLE cancelEvent = nullptr)
        {
            if (m_State != State::CredentialsReady || !channel.IsOpen())
            {
                m_Control = {};
                m_Control.SessionStart.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                m_Control.SessionStart.Win32Error = ERROR_INVALID_STATE;
                m_State = State::Failed;
                return m_Control;
            }
            m_Control = RunNativeSidecarControlCoordinator(channel, companionSession,
                systemInfo, localSessionId, budgetMs, bluetoothHighPriority,
                sessionBluetoothHighPriority, frameTag, cancelEvent);
            m_State = IsControlReady() ? State::ControlReady : State::Failed;
            return m_Control;
        }

        template<class Channel, class CompanionSession, class RdLinkSession>
        const NativeSidecarRouteReport& ContinueRoute(Channel& channel,
            CompanionSession& companionSession, RdLinkSession& rdLinkSession,
            const NativeNcmDiscoveryReport& discovery,
            const DnsSdEndpoint& selectedRdLink,
            const NativeSidecarRouteRequest& request,
            const NcmNtb16Limits& ncmLimits, uint32_t localSessionId,
            DWORD budgetMs, bool bluetoothHighPriority = false,
            uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr)
        {
            ClearRouteSecrets();
            if (m_State != State::ControlReady || !channel.IsOpen())
            {
                m_Route.HandoffResult = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                m_State = State::Failed;
                return m_Route;
            }
            m_Route = ContinueNativeSidecarRouteCoordinator(channel,
                companionSession, rdLinkSession, m_Control, discovery,
                selectedRdLink, request, ncmLimits, localSessionId, budgetMs,
                bluetoothHighPriority, frameTag, cancelEvent);
            m_State = m_Route.IsRouteReady() ? State::RouteReady : State::Failed;
            return m_Route;
        }

        bool IsCredentialsReady() const noexcept
        {
            return m_State == State::CredentialsReady ||
                m_State == State::ControlReady || m_State == State::RouteReady;
        }
        bool IsControlReady() const noexcept
        {
            return m_Control.SessionStart.Status == NativeRapportRequestReport::Result::ResponseReceived &&
                m_Control.SystemInfo.Status == NativeRapportRequestReport::Result::ResponseReceived;
        }
        bool IsRouteReady() const noexcept { return m_Route.IsRouteReady(); }
        constexpr bool IsMediaReady() const noexcept { return false; }
        State CurrentState() const noexcept { return m_State; }

        CompanionLocalIdentity& LocalIdentity() noexcept { return m_LocalIdentity; }
        CompanionPairVerifyServer& CompanionVerifier() noexcept { return m_CompanionVerifier; }
        CompanionPairVerifyClient& RdLinkClient() noexcept { return m_RdLinkClient; }
        RapportCompanionLinkAdvertisement& Advertisement() noexcept { return m_Advertisement; }
        const NativeSidecarControlReport& ControlReport() const noexcept { return m_Control; }
        const NativeSidecarRouteReport& RouteReport() const noexcept { return m_Route; }

    private:
        void ClearRouteSecrets() noexcept
        {
            SecureZeroMemory(m_Route.StreamStart.Response.StreamKey.data(),
                m_Route.StreamStart.Response.StreamKey.size());
            m_Route = {};
        }

        State m_State = State::Empty;
        CompanionLocalIdentity m_LocalIdentity;
        CompanionPairVerifyServer m_CompanionVerifier;
        CompanionPairVerifyClient m_RdLinkClient;
        RapportCompanionLinkAdvertisement m_Advertisement;
        NativeSidecarControlReport m_Control{};
        NativeSidecarRouteReport m_Route{};
    };
}
