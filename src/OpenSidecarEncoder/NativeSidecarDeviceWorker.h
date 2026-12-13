#pragma once

#include "NativeSidecarCancellation.h"
#include "NativeSidecarAdmissionBootstrap.h"
#include "NativeSidecarHostConfig.h"
#include "NativeSidecarDisplaySessionIdentity.h"
#include "NativeSidecarNcmHostController.h"
#include "NativeSidecarDeviceRouteContinuation.h"
#include "NativeNcmEstablishedSessionPump.h"
#include "NativeSidecarRelayReceivePump.h"
#include "NativeSidecarAvcRuntime.h"
#include "NativeSidecarConcurrentMedia.h"
#include "SidecarAvcNegotiationAnswer.h"
#include "WinUsbNcmBulkChannel.h"
#include "WinUsbNcmUnionFunctionSession.h"
#include "NativeNcmCompanionLinkServerPump.h"

#include <objbase.h>
#include <bcrypt.h>

#include <iterator>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace OpenSidecar
{
    struct NativeSidecarAvcAnswerReceiveReport final
    {
        NativeNcmEstablishedSessionPumpReport Pump{};
        size_t CorrelatedCompletedGroupCount = 0;
        HRESULT AnswerParseResult = S_FALSE;
        SidecarAvcParsedAnswer ParsedAnswer{};
    };

    struct NativeSidecarAvcMediaPrepareReport final
    {
        HRESULT Result = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
        bool MediaTransportPrepared = false;
        // A correlated answer and a prepared sender transport still do not
        // prove Sidecar admission or that the peer rendered any video.
        constexpr bool IsSidecarAdmitted() const noexcept { return false; }
        constexpr bool IsVideoVerified() const noexcept { return false; }
    };

    struct NativeSidecarDisplayServiceRequestReport final
    {
        NativeNcmEstablishedSessionPumpReport Pump{};
        uint32_t RequestId = 0;
        bool RequestSent = false;
        bool CorrelatedAcceptReceived = false;
        HRESULT AcceptParseResult = S_FALSE;

        // A matching type-2 accept acknowledges this request only. It does
        // not prove display admission or media/video readiness.
        bool IsRequestAccepted() const noexcept
        {
            return RequestSent && CorrelatedAcceptReceived &&
                AcceptParseResult == S_OK &&
                Pump.Status == NativeNcmEstablishedSessionPumpReport::Result::Stopped &&
                Pump.Win32Error == ERROR_SUCCESS &&
                Pump.InitialApplicationOutputSent;
        }
        constexpr bool IsMediaReady() const noexcept { return false; }
    };

    inline bool IsNativeSidecarRelayOpenTransportUsable(
        const NativeSidecarRelayOpenReport& relayOpen) noexcept
    {
        if (!relayOpen.RelayOpenRequestSent || relayOpen.Channel == 0 ||
            relayOpen.Channel > 0x7FFFFFFF)
            return false;

        switch (relayOpen.Status)
        {
        case NativeSidecarRelayOpenReport::Result::PacketReceived:
        case NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated:
            return relayOpen.Win32Error == ERROR_SUCCESS;
        case NativeSidecarRelayOpenReport::Result::TimedOut:
            return relayOpen.Win32Error == WAIT_TIMEOUT;
        default:
            return false;
        }
    }

    inline bool IsNativeSidecarAvcMediaPrepareEligible(
        bool routeVerified, bool channelOpen, bool routeReady,
        bool rdLinkSessionAvailable, bool authenticatedConnectionAvailable,
        const NativeSidecarRelayOpenReport& relayOpen,
        const NativeSidecarDisplayServiceRequestReport& serviceRequest,
        bool initOutputSent, uint32_t initRequestId, uint32_t initTransferId,
        const NativeSidecarAvcAnswerReceiveReport& answer) noexcept
    {
        const bool relayStarted = IsNativeSidecarRelayOpenTransportUsable(relayOpen);
        return routeVerified && channelOpen && routeReady && rdLinkSessionAvailable &&
            authenticatedConnectionAvailable && relayStarted &&
            serviceRequest.IsRequestAccepted() && initOutputSent &&
            serviceRequest.Pump.Status == NativeNcmEstablishedSessionPumpReport::Result::Stopped &&
            serviceRequest.Pump.Win32Error == ERROR_SUCCESS &&
            initRequestId != 0 && initRequestId == serviceRequest.RequestId &&
            initTransferId != 0 && initTransferId <= 0x7FFFFFFF &&
            answer.AnswerParseResult == S_OK &&
            answer.Pump.Status == NativeNcmEstablishedSessionPumpReport::Result::Stopped &&
            answer.Pump.Win32Error == ERROR_SUCCESS &&
            answer.CorrelatedCompletedGroupCount == 1 &&
            answer.ParsedAnswer.RequestId == initRequestId &&
            answer.ParsedAnswer.TransferId != 0 &&
            answer.ParsedAnswer.TransferId <= 0x7FFFFFFF;
    }

    // PacketReceived means only that a valid same-channel Relay event arrived
    // after the open was sent. It is not proof that the peer accepted this
    // open. Only a future response parser that establishes open correlation may
    // set OpenResponseCorrelated; the current diagnostic open waiter never does.
    inline bool IsNativeSidecarRelayOpenResponseCorrelated(
        const NativeSidecarRelayOpenReport& relayOpen) noexcept
    {
        if (relayOpen.Status != NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated ||
            !relayOpen.RelayChannelMatched || relayOpen.Channel == 0 ||
            !relayOpen.Packet.Channel || *relayOpen.Packet.Channel != relayOpen.Channel)
            return false;

        uint8_t packetType = 0;
        return SUCCEEDED(ReadSidecarRelayPacketType(relayOpen.Packet.Header, packetType)) &&
            packetType != 3 && // Relay open request, not its reply.
            packetType != 4 && // Relay close packet.
            packetType != 5 && // Relay ping; it requires a type-6 pong.
            packetType != 6;   // Relay pong; it is not an open acknowledgement.
    }

    // Transfer receive is useful after a correlated open (the consumed open
    // response is not a transfer seed), and remains available to diagnostics
    // after an explicitly uncorrelated packet or timeout. Do not let the enum
    // value alone impersonate a correlated response.
    inline bool IsNativeSidecarRelayTransferReceiveEligible(
        const NativeSidecarRelayOpenReport& relayOpen,
        uint32_t expectedTransferId) noexcept
    {
        if (expectedTransferId == 0) return false;
        return IsNativeSidecarRelayOpenResponseCorrelated(relayOpen) ||
            relayOpen.Status == NativeSidecarRelayOpenReport::Result::PacketReceived ||
            relayOpen.Status == NativeSidecarRelayOpenReport::Result::TimedOut;
    }

    // SidecarRelay type-3 open has no proven immediate success ACK. Once the
    // local open write completed and the Display type-1 request received its
    // correlated type-2 accept on this authenticated RDLink session, the
    // worker may send the subsequent SidecarCore init transfer. This is a
    // transport-ordering gate only; it does not claim display admission.
    inline bool IsNativeSidecarCoreTransferTransportEligible(
        bool routeVerified, bool channelOpen, bool routeReady,
        bool rdLinkSessionAvailable, bool authenticatedConnectionAvailable,
        const NativeSidecarRelayOpenReport& relayOpen,
        const NativeSidecarDisplayServiceRequestReport& serviceRequest,
        DWORD budgetMs, uint8_t frameTag) noexcept
    {
        return routeVerified && channelOpen && routeReady && rdLinkSessionAvailable &&
            authenticatedConnectionAvailable &&
            IsNativeSidecarRelayOpenTransportUsable(relayOpen) &&
            serviceRequest.IsRequestAccepted() && budgetMs != 0 && budgetMs <= 300000 &&
            (frameTag == 0x08 || frameTag == 0x0C);
    }

    // Pure, fail-closed eligibility check shared by the worker entrypoint and
    // regression tests. Keep the route/Relay gate here so an early caller
    // cannot acquire a session UUID or consume the worker's one-shot attempt.
    inline bool IsNativeSidecarDisplayInitTransportEligible(
        bool attemptAlreadyMade, bool routeVerified, bool channelOpen,
        bool routeReady, bool rdLinkSessionAvailable,
        bool authenticatedConnectionAvailable,
        const NativeSidecarRelayOpenReport& relayOpen,
        const NativeSidecarDisplayServiceRequestReport& serviceRequest,
        uint32_t transferId, DWORD budgetMs, uint8_t frameTag) noexcept
    {
        return !attemptAlreadyMade && IsNativeSidecarCoreTransferTransportEligible(
            routeVerified, channelOpen, routeReady, rdLinkSessionAvailable,
            authenticatedConnectionAvailable, relayOpen, serviceRequest, budgetMs, frameTag) &&
            transferId != 0 && transferId <= 0x7FFFFFFF;
    }

    inline bool IsNativeSidecarDisplayServiceRequestTransportEligible(
        bool requestAlreadyAttempted, bool routeVerified, bool channelOpen,
        bool routeReady, bool rdLinkSessionAvailable,
        bool authenticatedConnectionAvailable,
        const NativeSidecarRelayOpenReport& relayOpen,
        uint32_t requestId, DWORD budgetMs, uint8_t frameTag) noexcept
    {
        return !requestAlreadyAttempted && routeVerified && channelOpen && routeReady &&
            rdLinkSessionAvailable && authenticatedConnectionAvailable &&
            IsNativeSidecarRelayOpenTransportUsable(relayOpen) &&
            requestId != 0 && budgetMs != 0 && budgetMs <= 300000 &&
            (frameTag == 0x08 || frameTag == 0x0C);
    }

    // One instance belongs to one attachment generation. Construct and run it
    // on the supervisor's caller-initialized MTA thread; it deliberately does
    // not initialize COM or discover a different device on the caller's behalf.
    template<class TChannel = WinUsbNcmSession>
    class NativeSidecarDeviceWorkerImpl final
    {
    public:
        enum class Stage
        {
            NotStarted,
            ValidateApartment,
            ValidatePair,
            ValidateNcmFunction,
            LoadHostConfig,
            LoadCredentials,
            OpenNcmPair,
            OpenNcmFunction,
            Ready,
            PrepareIpv6Address,
            NetworkReady,
            RdLinkDiscovery,
            RdLinkDiscovered,
            CompanionAdmission,
            CompanionVerified,
            RapportControl,
            ControlVerified,
            RdLinkRoute,
            RouteVerified,
            Cancelled,
            Failed
        };

        struct Report final
        {
            Stage CurrentStage = Stage::NotStarted;
            Stage LastStage = Stage::NotStarted;
            HRESULT Result = S_OK;
            DWORD Win32Error = ERROR_SUCCESS;
            const wchar_t* NcmOpenFailureStage = L"";
            // Known after terminal cleanup; zero can also mean no restore was needed.
            DWORD NcmRestoreError = ERROR_SUCCESS;
            // This is the channel's conservative may-have-changed flag, not a readback.
            bool NcmDeviceStateMayHaveChanged = false;
            bool NcmRestoreResultKnown = false; // False while cleanup has not completed.
            bool NcmDeviceStateObservationValid = false; // False means no valid channel sample.
            // Descriptor-derived binding facts, set only after the exact NCM pair
            // passed parent-hub validation, NCM negotiation, and data-alt open.
            bool NcmFunctionValidatedThisGeneration = false;
            uint8_t NcmConfigurationValue = 0;
            uint8_t NcmControlInterfaceNumber = 0;
            uint8_t NcmDataInterfaceNumber = 0;
            uint16_t NcmVersionBcd = 0;
            uint8_t NcmCapabilities = 0;
            uint16_t NcmMaxSegmentSize = 0;
            bool Succeeded = false;
            bool ChannelOpen = false;
        };

        static const wchar_t* StageName(Stage stage) noexcept
        {
            switch (stage)
            {
            case Stage::NotStarted: return L"NotStarted";
            case Stage::ValidateApartment: return L"ValidateApartment";
            case Stage::ValidatePair: return L"ValidatePair";
            case Stage::ValidateNcmFunction: return L"ValidateNcmFunction";
            case Stage::LoadHostConfig: return L"LoadHostConfig";
            case Stage::LoadCredentials: return L"LoadCredentials";
            case Stage::OpenNcmPair: return L"OpenNcmPair";
            case Stage::OpenNcmFunction: return L"OpenNcmFunction";
            case Stage::Ready: return L"Ready";
            case Stage::PrepareIpv6Address: return L"PrepareIpv6Address";
            case Stage::NetworkReady: return L"NetworkReady";
            case Stage::RdLinkDiscovery: return L"RdLinkDiscovery";
            case Stage::RdLinkDiscovered: return L"RdLinkDiscovered";
            case Stage::CompanionAdmission: return L"CompanionAdmission";
            case Stage::CompanionVerified: return L"CompanionVerified";
            case Stage::RapportControl: return L"RapportControl";
            case Stage::ControlVerified: return L"ControlVerified";
            case Stage::RdLinkRoute: return L"RdLinkRoute";
            case Stage::RouteVerified: return L"RouteVerified";
            case Stage::Cancelled: return L"Cancelled";
            case Stage::Failed: return L"Failed";
            default: return L"Unknown";
            }
        }

        using Controller = NativeSidecarNcmHostController<TChannel>;

        NativeSidecarDeviceWorkerImpl() = default;
        ~NativeSidecarDeviceWorkerImpl()
        {
            // The retained RDLink Pair-Verify wrapper points at its stream and
            // at the controller-owned verifier. Cancel and release it while
            // both referents and the NCM channel are still alive.
            ClearRouteStreamKey();
            m_Channel.Close();
        }
        NativeSidecarDeviceWorkerImpl(const NativeSidecarDeviceWorkerImpl&) = delete;
        NativeSidecarDeviceWorkerImpl& operator=(const NativeSidecarDeviceWorkerImpl&) = delete;

        // All inputs are local host paths. HostConfig validates the enrollment
        // target against this exact discovered parent instance before the DPAPI
        // identity is loaded. The supplied pair is the only pair ever opened.
        const Report& RunPreflight(const WinUsbNcmInterfacePair& pair,
            const std::wstring& credentialTargetPath,
            const std::wstring& profilePath,
            const std::wstring& selfInfoPath,
            const std::wstring& credentialFile,
            bool loadRdLinkClient = false,
            HANDLE cancelEvent = nullptr) noexcept
        {
            return RunPreflightCore(pair.DeviceInstanceId, credentialTargetPath,
                profilePath, selfInfoPath, credentialFile, loadRdLinkClient,
                Stage::ValidatePair, Stage::OpenNcmPair,
                IsValidDescriptorJoinedNcmPair(pair),
                [this, &pair](DWORD& error)
                { return m_Channel.OpenDiscoveredPair(pair, 0, error); }, cancelEvent);
        }

        // Uses one attachment-scoped, callback-provided grouped-function path.
        // This overload does not discover or create the function PDO. Open() is
        // an active NCM session start and may select data alternate 1; it must
        // only be called by the owning attachment worker under its approved
        // session lifecycle.
        const Report& RunGroupedFunctionPreflight(
            const WinUsbNcmUnionFunctionSessionConfig& function,
            const std::wstring& credentialTargetPath,
            const std::wstring& profilePath,
            const std::wstring& selfInfoPath,
            const std::wstring& credentialFile,
            bool loadRdLinkClient = false,
            HANDLE cancelEvent = nullptr) noexcept
        {
            return RunPreflightCore(function.ExpectedParentInstanceId,
                credentialTargetPath, profilePath, selfInfoPath, credentialFile,
                loadRdLinkClient, Stage::ValidateNcmFunction, Stage::OpenNcmFunction,
                IsValidGroupedNcmFunction(function),
                [this, &function](DWORD& error)
                { return m_Channel.Open(function, error); }, cancelEvent);
        }

        // Continues the same attachment generation into the Companion Link
        // admission endpoint. The caller supplies network identity and fresh
        // per-session sequence values from the NCM IPv6/DNS-SD setup; this
        // worker never discovers or substitutes a different interface.
        const Report& RunCompanionAdmission(const Ipv6UdpEthernetConfig& network,
            std::string instanceLabel, std::string hostName, uint16_t port,
            uint32_t initialTcpSequence, uint16_t firstOutputNtbSequence,
            DWORD budgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            if ((m_Report.CurrentStage != Stage::Ready &&
                    m_Report.CurrentStage != Stage::NetworkReady) || !m_Channel.IsOpen())
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_STATE));
            if (!IsValidAdmissionParameters(instanceLabel, hostName, port, budgetMs))
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
            if (IsNativeSidecarCancellationRequested(cancelEvent))
                return Cancel(Stage::CompanionAdmission);

            SetStage(Stage::CompanionAdmission);
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = m_Channel.IsOpen();
            HRESULT result = E_FAIL;
            try
            {
                result = m_Controller.Start(m_Channel, network,
                    std::move(instanceLabel), std::move(hostName), port,
                    initialTcpSequence, firstOutputNtbSequence, budgetMs,
                    cancelEvent);
            }
            catch (...) { result = E_UNEXPECTED; }

            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_Channel.Close();
                return Cancel(Stage::CompanionAdmission);
            }
            if (FAILED(result))
            {
                m_Channel.Close();
                return Fail(result);
            }
            if (!m_Controller.AuthenticatedConnection())
            {
                m_Channel.Close();
                return Fail(HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED));
            }

            m_Report.LastStage = Stage::CompanionAdmission;
            m_Report.CurrentStage = Stage::CompanionVerified;
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = true;
            m_Report.ChannelOpen = m_Channel.IsOpen();
            return m_Report;
        }

        // Prepare an ephemeral link-local identity with IPv6 DAD, derive the
        // same CLink host parameters used by the one-shot probe, then enter
        // admission on this exact channel and attachment generation.
        const Report& RunAutomaticCompanionAdmission(
            DWORD budgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            if (m_Report.CurrentStage != Stage::Ready || !m_Channel.IsOpen())
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_STATE));
            if (budgetMs < 10000 || budgetMs > 300000)
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
            if (IsNativeSidecarCancellationRequested(cancelEvent))
                return Cancel(Stage::PrepareIpv6Address);

            SetStage(Stage::PrepareIpv6Address);
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = m_Channel.IsOpen();

            try
            {
                const auto dad = PrepareNativeNcmIpv6ServerAddress(m_Channel, cancelEvent);
                if (dad.Status == NativeNcmIpv6DadReport::Result::Cancelled ||
                    IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::PrepareIpv6Address);
                if (dad.Status != NativeNcmIpv6DadReport::Result::Ready)
                    return Fail(HRESULT_FROM_WIN32(dad.Win32Error == ERROR_SUCCESS
                        ? ERROR_INVALID_DATA : dad.Win32Error));

                wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
                DWORD computerNameLength = static_cast<DWORD>(std::size(computerName));
                if (!GetComputerNameW(computerName, &computerNameLength) ||
                    computerNameLength == 0 || computerNameLength > MAX_COMPUTERNAME_LENGTH)
                    return Fail(HRESULT_FROM_WIN32(GetLastError() == ERROR_SUCCESS
                        ? ERROR_INVALID_DATA : GetLastError()));
                const int hostNameSize = WideCharToMultiByte(CP_UTF8,
                    WC_ERR_INVALID_CHARS, computerName,
                    static_cast<int>(computerNameLength), nullptr, 0, nullptr, nullptr);
                if (hostNameSize <= 0 || hostNameSize > 240)
                    return Fail(HRESULT_FROM_WIN32(ERROR_NO_UNICODE_TRANSLATION));
                std::string hostComputerName(static_cast<size_t>(hostNameSize), '\0');
                if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, computerName,
                        static_cast<int>(computerNameLength), hostComputerName.data(),
                        hostNameSize, nullptr, nullptr) != hostNameSize)
                    return Fail(HRESULT_FROM_WIN32(ERROR_NO_UNICODE_TRANSLATION));

                std::array<uint8_t, 6> random{};
                const NTSTATUS randomStatus = BCryptGenRandom(nullptr, random.data(),
                    static_cast<ULONG>(random.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
                if (randomStatus < 0)
                {
                    SecureZeroMemory(random.data(), random.size());
                    return Fail(HRESULT_FROM_WIN32(ERROR_GEN_FAILURE));
                }

                NativeSidecarAdmissionBootstrapInput input{};
                input.ComputerName = hostComputerName;
                input.LocalMac = dad.LocalMac;
                input.LocalAddress = dad.LocalAddress;
                input.CurrentOutputNtbCount = dad.OutputNtbCount;
                input.SecureRandom = random;
                SecureZeroMemory(random.data(), random.size());

                NativeSidecarAdmissionBootstrap bootstrap{};
                if (!BuildNativeSidecarAdmissionBootstrap(input, bootstrap))
                    return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));

                SetStage(Stage::NetworkReady);
                m_Report.Result = S_OK;
                m_Report.Win32Error = ERROR_SUCCESS;
                m_Report.Succeeded = false;
                m_Report.ChannelOpen = m_Channel.IsOpen();
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::NetworkReady);

                return RunCompanionAdmission(bootstrap.Network,
                    std::move(bootstrap.InstanceLabel), std::move(bootstrap.HostName),
                    bootstrap.TcpPort, bootstrap.InitialTcpSequence,
                    bootstrap.FirstOutputNtbSequence, budgetMs, cancelEvent);
            }
            catch (...)
            {
                return Fail(E_FAIL);
            }
        }

        // Full-session path: discover RDLink/DAD once, then reuse that exact
        // NCM MAC/IPv6 identity and output sequence for Companion admission.
        // This prevents route discovery and the advertised CLink endpoint from
        // silently using different link-local identities.
        const NativeNcmDiscoveryReport& RunRdLinkDiscovery(
            DWORD observationBudgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            if (m_Report.CurrentStage != Stage::Ready || !m_Channel.IsOpen() ||
                observationBudgetMs < 3000 || observationBudgetMs > 30000)
            {
                m_Discovery = {};
                m_Discovery.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                m_Discovery.Win32Error = ERROR_INVALID_PARAMETER;
                (void)Fail(HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
                return m_Discovery;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                (void)Cancel(Stage::RdLinkDiscovery);
                m_Discovery = {};
                m_Discovery.Status = NativeNcmDiscoveryReport::Result::Cancelled;
                m_Discovery.Win32Error = ERROR_CANCELLED;
                return m_Discovery;
            }

            SetStage(Stage::RdLinkDiscovery);
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = true;
            try
            {
                const bool discovered = RunNativeNcmDiscovery(m_Channel,
                    observationBudgetMs, m_Discovery, true, false, cancelEvent);
                if (IsNativeSidecarCancellationRequested(cancelEvent) ||
                    m_Discovery.Status == NativeNcmDiscoveryReport::Result::Cancelled)
                {
                    (void)Cancel(Stage::RdLinkDiscovery);
                    return m_Discovery;
                }
                if (!discovered || !SelectRdLinkCandidate())
                {
                    const DWORD error = m_Discovery.Win32Error != ERROR_SUCCESS
                        ? m_Discovery.Win32Error : ERROR_NOT_FOUND;
                    (void)Fail(HRESULT_FROM_WIN32(error));
                    return m_Discovery;
                }
            }
            catch (...)
            {
                m_Discovery = {};
                m_Discovery.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                m_Discovery.Win32Error = ERROR_GEN_FAILURE;
                (void)Fail(E_FAIL);
                return m_Discovery;
            }

            m_Report.LastStage = Stage::RdLinkDiscovery;
            m_Report.CurrentStage = Stage::RdLinkDiscovered;
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = true;
            m_Report.ChannelOpen = m_Channel.IsOpen();
            return m_Discovery;
        }

        const Report& RunCompanionAdmissionFromDiscovery(
            DWORD budgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            if (m_Report.CurrentStage != Stage::RdLinkDiscovered ||
                !m_Channel.IsOpen() || budgetMs < 10000 || budgetMs > 300000)
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_STATE));
            if (IsNativeSidecarCancellationRequested(cancelEvent))
                return Cancel(Stage::NetworkReady);

            try
            {
                wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
                DWORD computerNameLength = static_cast<DWORD>(std::size(computerName));
                if (!GetComputerNameW(computerName, &computerNameLength) ||
                    computerNameLength == 0 || computerNameLength > MAX_COMPUTERNAME_LENGTH)
                    return Fail(HRESULT_FROM_WIN32(GetLastError() == ERROR_SUCCESS
                        ? ERROR_INVALID_DATA : GetLastError()));
                const int hostNameSize = WideCharToMultiByte(CP_UTF8,
                    WC_ERR_INVALID_CHARS, computerName,
                    static_cast<int>(computerNameLength), nullptr, 0, nullptr, nullptr);
                if (hostNameSize <= 0 || hostNameSize > 240)
                    return Fail(HRESULT_FROM_WIN32(ERROR_NO_UNICODE_TRANSLATION));
                std::string hostComputerName(static_cast<size_t>(hostNameSize), '\0');
                if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, computerName,
                        static_cast<int>(computerNameLength), hostComputerName.data(),
                        hostNameSize, nullptr, nullptr) != hostNameSize)
                    return Fail(HRESULT_FROM_WIN32(ERROR_NO_UNICODE_TRANSLATION));

                std::array<uint8_t, 6> random{};
                const NTSTATUS randomStatus = BCryptGenRandom(nullptr, random.data(),
                    static_cast<ULONG>(random.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
                if (randomStatus < 0)
                {
                    SecureZeroMemory(random.data(), random.size());
                    return Fail(HRESULT_FROM_WIN32(ERROR_GEN_FAILURE));
                }
                NativeSidecarAdmissionBootstrap bootstrap{};
                const bool built = BuildNativeSidecarAdmissionBootstrapFromDiscovery(
                    hostComputerName, m_Discovery, random, bootstrap);
                SecureZeroMemory(random.data(), random.size());
                if (!built) return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));

                m_DiscoveryBootstrap = bootstrap;
                SetStage(Stage::NetworkReady);
                m_Report.Result = S_OK;
                m_Report.Win32Error = ERROR_SUCCESS;
                m_Report.Succeeded = false;
                m_Report.ChannelOpen = true;
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::NetworkReady);
                return RunCompanionAdmission(bootstrap.Network,
                    std::move(bootstrap.InstanceLabel), std::move(bootstrap.HostName),
                    bootstrap.TcpPort, bootstrap.InitialTcpSequence,
                    bootstrap.FirstOutputNtbSequence, budgetMs, cancelEvent);
            }
            catch (...) { return Fail(E_FAIL); }
        }

        // Continue the admitted Companion session on the same NCM channel.
        // This is intentionally a control-only stage: it consumes the
        // authenticated admission session and configured self-info, and does
        // not invent or accept a media stream identifier.
        const Report& RunRapportControl(uint32_t localSessionId, DWORD budgetMs,
            bool bluetoothHighPriority = false,
            bool sessionBluetoothHighPriority = false, uint8_t frameTag = 0x0C,
            HANDLE cancelEvent = nullptr) noexcept
        {
            if (m_Report.CurrentStage != Stage::CompanionVerified ||
                !m_Channel.IsOpen() || localSessionId == 0 ||
                budgetMs < 5000 || budgetMs > 300000)
                return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_STATE));
            if (IsNativeSidecarCancellationRequested(cancelEvent))
                return Cancel(Stage::RapportControl);

            auto* companionSession = m_Controller.AuthenticatedConnection();
            if (!companionSession)
                return Fail(HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED));

            SetStage(Stage::RapportControl);
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = true;
            try
            {
                const auto& control = m_Controller.Worker().RunControl(m_Channel,
                    companionSession->PairVerify, m_Controller.Config().SelfInfo,
                    localSessionId, budgetMs, bluetoothHighPriority,
                    sessionBluetoothHighPriority, frameTag, cancelEvent);
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::RapportControl);
                if (control.SessionStart.Status !=
                        NativeRapportRequestReport::Result::ResponseReceived ||
                    control.SystemInfo.Status !=
                        NativeRapportRequestReport::Result::ResponseReceived)
                {
                    DWORD error = control.SystemInfo.Win32Error;
                    if (control.SessionStart.Status !=
                        NativeRapportRequestReport::Result::ResponseReceived)
                        error = control.SessionStart.Win32Error;
                    if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                    return Fail(HRESULT_FROM_WIN32(error));
                }
            }
            catch (...) { return Fail(E_UNEXPECTED); }

            m_Report.LastStage = Stage::RapportControl;
            m_Report.CurrentStage = Stage::ControlVerified;
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = true;
            m_Report.ChannelOpen = m_Channel.IsOpen();
            return m_Report;
        }

        const NativeSidecarDeviceRouteContinuationReport& RunAuthenticatedRoute(
            const NativeSidecarRouteRequest& request, uint32_t localSessionId,
            DWORD budgetMs, bool bluetoothHighPriority = false,
            uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr) noexcept
        {
            if (m_Report.CurrentStage != Stage::ControlVerified ||
                !m_Channel.IsOpen() || !m_DiscoveryBootstrap ||
                localSessionId == 0 || budgetMs < 15000 || budgetMs > 300000)
            {
                ClearRouteStreamKey();
                return FailRoute(HRESULT_FROM_WIN32(ERROR_INVALID_STATE));
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                ClearRouteStreamKey();
                (void)Cancel(Stage::RdLinkRoute);
                m_Route.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::Cancelled;
                m_Route.RdLinkTcp.Win32Error = ERROR_CANCELLED;
                return m_Route;
            }

            SetStage(Stage::RdLinkRoute);
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = true;
            auto* companionSession = m_Controller.AuthenticatedConnection();
            if (!companionSession)
            {
                ClearRouteStreamKey();
                (void)Fail(HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED));
                m_Route.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
                m_Route.RdLinkTcp.Win32Error = ERROR_ACCESS_DENIED;
                return m_Route;
            }
            try
            {
                const auto* rdLink = SelectRdLinkCandidate();
                if (!rdLink)
                {
                    ClearRouteStreamKey();
                    (void)Fail(HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
                    m_Route.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
                    m_Route.RdLinkTcp.Win32Error = ERROR_NOT_FOUND;
                    return m_Route;
                }
                m_Route = ContinueNativeSidecarDeviceRouteAfterControl(
                    m_Channel, *companionSession, m_Controller.Worker().RdLinkClient(),
                    m_Discovery, *rdLink, m_DiscoveryBootstrap->Network,
                    m_Controller.Worker().ControlReport(), request, localSessionId,
                    budgetMs, bluetoothHighPriority, frameTag, cancelEvent);
            }
            catch (...) { return FailRoute(E_UNEXPECTED); }

            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                ClearRouteStreamKey();
                (void)Cancel(Stage::RdLinkRoute);
                m_Route.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::Cancelled;
                m_Route.RdLinkTcp.Win32Error = ERROR_CANCELLED;
                return m_Route;
            }
            if (!m_Route.IsRouteReady())
            {
                const DWORD error = GetRouteError(m_Route);
                ClearRouteStreamKey();
                (void)Fail(HRESULT_FROM_WIN32(error));
                return m_Route;
            }

            m_Report.LastStage = Stage::RdLinkRoute;
            m_Report.CurrentStage = Stage::RouteVerified;
            m_Report.Result = S_OK;
            m_Report.Win32Error = ERROR_SUCCESS;
            m_Report.Succeeded = true;
            m_Report.ChannelOpen = m_Channel.IsOpen();
            return m_Route;
        }

        // Keep both authenticated Rapport sessions live after `_streamStart`.
        // The only built-in response is the already validated local `_systemInfo`;
        // this default overload leaves other requests/events queued.
        // This does not infer Sidecar admission or begin SidecarCore transfer.
        const NativeNcmEstablishedSessionPumpReport& RunEstablishedSessionPump(
            DWORD budgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            return RunEstablishedSessionPumpWithEventHandler(budgetMs,
                NativeNcmEstablishedSessionNoEventHandler{}, cancelEvent);
        }

        // Allow a protocol owner to synchronously inspect authenticated events
        // from either established Rapport session. The established-session
        // pump removes an event only when the handler returns S_OK; S_FALSE
        // leaves it queued. This hook alone does not establish Sidecar
        // admission or media readiness.
        template<class EventHandler>
        const NativeNcmEstablishedSessionPumpReport&
        RunEstablishedSessionPumpWithEventHandler(DWORD budgetMs,
            EventHandler&& eventHandler, HANDLE cancelEvent = nullptr) noexcept
        {
            return RunEstablishedSessionPumpWithInitialOutput(budgetMs,
                NativeNcmEstablishedSessionNoInitialOutput{},
                std::forward<EventHandler>(eventHandler), cancelEvent);
        }

        // One validated SidecarCore transfer message can be queued by the
        // established-session pump itself after the same-session Display
        // request has a correlated type-2 accept. The RDLink Pair-Verify
        // session owns Relay; the pump also services Companion. A
        // completed local write is only transport progress; this method does
        // not infer peer admission or media readiness.
        const NativeNcmEstablishedSessionPumpReport&
        RunSidecarCoreTransferMessageThroughPump(
            const RapportOpackValue& message, DWORD budgetMs,
            uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr) noexcept
        {
            m_SessionPump = {};
            auto* connection = m_Controller.AuthenticatedConnection();
            if (!IsNativeSidecarCoreTransferTransportEligible(
                    m_Report.CurrentStage == Stage::RouteVerified,
                    m_Channel.IsOpen(), m_Route.IsRouteReady(),
                    m_Route.RdLinkSession != nullptr, connection != nullptr,
                    m_RelayOpen, m_DisplayServiceRequest, budgetMs, frameTag) ||
                FAILED(ValidateSidecarCoreTransferMessage(message)))
            {
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_SessionPump.Win32Error = ERROR_INVALID_STATE;
                return m_SessionPump;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                m_SessionPump.Win32Error = ERROR_CANCELLED;
                return m_SessionPump;
            }
            return RunEstablishedSessionPumpWithInitialOutput(budgetMs,
                [&](auto& session, std::vector<uint8_t>& output) -> HRESULT
                {
                    if (!session.SendSidecarCoreTransferMessage(message,
                            frameTag, output) || output.empty())
                        return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                    return S_OK;
                }, NativeNcmEstablishedSessionNoEventHandler{}, cancelEvent);
        }

        // Send the SidecarCore type-1 Display request only after the local
        // Relay-open event has completed its authenticated write on this same
        // RDLink session/channel. Relay's successful path has no immediate
        // ACK; the type-2 reply is correlated separately and is not admission.
        const NativeSidecarDisplayServiceRequestReport&
        RunLeasedSidecarDisplayServiceRequestThroughPump(
            DWORD budgetMs, uint8_t frameTag = 0x0C,
            HANDLE cancelEvent = nullptr) noexcept
        {
            m_DisplayServiceRequest = {};
            auto* connection = m_Controller.AuthenticatedConnection();
            if (m_SidecarInitTransferAttempted ||
                !IsNativeSidecarDisplayServiceRequestTransportEligible(
                    m_SidecarServiceRequestAttempted,
                    m_Report.CurrentStage == Stage::RouteVerified,
                    m_Channel.IsOpen(), m_Route.IsRouteReady(),
                    m_Route.RdLinkSession != nullptr, connection != nullptr,
                    m_RelayOpen, m_DisplaySessionIdentity.IsValid()
                        ? m_DisplaySessionIdentity.RequestId() : 1,
                    budgetMs, frameTag))
            {
                m_DisplayServiceRequest.Pump.Status =
                    NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_DisplayServiceRequest.Pump.Win32Error = ERROR_INVALID_STATE;
                return m_DisplayServiceRequest;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_DisplayServiceRequest.Pump.Status =
                    NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                m_DisplayServiceRequest.Pump.Win32Error = ERROR_CANCELLED;
                return m_DisplayServiceRequest;
            }

            try
            {
                if (!m_DisplaySessionIdentity.IsValid())
                    (void)m_DisplaySessionIdentity.Acquire(
                        NativeSidecarProcessSessionUuidRegistry());
                if (!m_DisplaySessionIdentity.IsValid())
                {
                    m_DisplayServiceRequest.Pump.Status =
                        NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    m_DisplayServiceRequest.Pump.Win32Error = ERROR_GEN_FAILURE;
                    return m_DisplayServiceRequest;
                }
                m_DisplayServiceRequest.RequestId = m_DisplaySessionIdentity.RequestId();
                if (!IsNativeSidecarDisplayServiceRequestTransportEligible(
                        m_SidecarServiceRequestAttempted,
                        m_Report.CurrentStage == Stage::RouteVerified,
                        m_Channel.IsOpen(), m_Route.IsRouteReady(),
                        m_Route.RdLinkSession != nullptr, connection != nullptr,
                        m_RelayOpen, m_DisplayServiceRequest.RequestId,
                        budgetMs, frameTag))
                {
                    m_DisplayServiceRequest.Pump.Status =
                        NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    m_DisplayServiceRequest.Pump.Win32Error = ERROR_INVALID_STATE;
                    return m_DisplayServiceRequest;
                }

                RapportOpackValue request{};
                RapportOpackValueClearGuard requestClear(request);
                const HRESULT built = BuildSidecarCoreDisplayServiceRequestMessage(
                    m_DisplayServiceRequest.RequestId, request);
                if (FAILED(built))
                {
                    m_DisplayServiceRequest.Pump.Status =
                        NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    m_DisplayServiceRequest.Pump.Win32Error =
                        HRESULT_FACILITY(built) == FACILITY_WIN32
                            ? HRESULT_CODE(built) : ERROR_INVALID_DATA;
                    return m_DisplayServiceRequest;
                }

                std::atomic<bool> stopAfterAccept{ false };
                auto eventHandler = [&](auto& session, const auto& pending) -> HRESULT
                {
                    // The SidecarRelay service request was sent over this
                    // worker's RDLink session. An identical payload on the
                    // separate Companion Rapport stream is not its response.
                    if (static_cast<const void*>(&session) !=
                        static_cast<const void*>(m_Route.RdLinkSession.get()))
                        return S_FALSE;
                    if (pending.Envelope.EventId != "com.apple.sidecar") return S_FALSE;
                    SidecarRelayRapportPacket packet{};
                    struct PacketClearGuard final
                    {
                        SidecarRelayRapportPacket& Packet;
                        ~PacketClearGuard() { ClearNativeSidecarRelayPacket(Packet); }
                    } packetClear{ packet };
                    const HRESULT decoded = DecodeSidecarRelayRapportEvent(
                        pending.Envelope, pending.FrameTag, packet);
                    if (FAILED(decoded)) return S_FALSE;
                    if (!packet.Channel || *packet.Channel != m_RelayOpen.Channel ||
                        !packet.SidecarCoreOpackData)
                    {
                        ClearNativeSidecarRelayPacket(packet);
                        return S_FALSE;
                    }
                    uint8_t packetType = 0;
                    if (FAILED(ReadSidecarRelayPacketType(packet.Header, packetType)) ||
                        packetType != 7)
                    {
                        ClearNativeSidecarRelayPacket(packet);
                        return S_FALSE;
                    }

                    RapportOpackValue response{};
                    RapportOpackValueClearGuard responseClear(response);
                    const auto& bytes = *packet.SidecarCoreOpackData;
                    const HRESULT responseDecoded = DecodeRapportOpack(
                        bytes.data(), bytes.size(), response);
                    ClearNativeSidecarRelayPacket(packet);
                    if (FAILED(responseDecoded)) return S_FALSE;

                    const RapportOpackValue* type = nullptr;
                    for (const auto& field : response.IntegerDictionary)
                    {
                        if (field.first != 0) continue;
                        if (type)
                        {
                            SecureClearRapportOpackValue(response);
                            return S_FALSE;
                        }
                        type = &field.second;
                    }
                    if (!type || type->Kind != RapportOpackValue::Type::UnsignedInteger ||
                        type->Integer != 2)
                    {
                        SecureClearRapportOpackValue(response);
                        return S_FALSE;
                    }

                    m_DisplayServiceRequest.AcceptParseResult =
                        ParseCorrelatedSidecarCoreAcceptMessage(response,
                            m_DisplayServiceRequest.RequestId);
                    SecureClearRapportOpackValue(response);
                    if (m_DisplayServiceRequest.AcceptParseResult == S_OK)
                    {
                        m_DisplayServiceRequest.CorrelatedAcceptReceived = true;
                        stopAfterAccept.store(true, std::memory_order_release);
                        return S_OK;
                    }
                    return m_DisplayServiceRequest.AcceptParseResult == S_FALSE
                        ? S_FALSE : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                };

                const auto& pump = RunEstablishedSessionPumpWithInitialOutput(
                    budgetMs,
                    [&](auto& session, std::vector<uint8_t>& output) -> HRESULT
                    {
                        output.clear();
                        std::vector<uint8_t> messageBytes;
                        RapportOpackValue header{};
                        uint64_t timestamp = 0;
                        HRESULT hr = EncodeRapportOpack(request, messageBytes);
                        if (SUCCEEDED(hr)) hr = GenerateSidecarRelayTimestamp(timestamp);
                        if (SUCCEEDED(hr)) hr = BuildSidecarRelayDataHeader(
                            m_RelayOpen.Channel, timestamp, header);
                        if (SUCCEEDED(hr))
                        {
                            std::optional<std::vector<uint8_t>> body(
                                std::move(messageBytes));
                            if (!session.SendSidecarRelayPacket(
                                    header, body, frameTag, output) || output.empty())
                                hr = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                            else
                                // The request is a one-shot on this authenticated
                                // session as soon as its initial NTB is prepared.
                                // Keep that invariant even if a later read/event
                                // callback throws before the pump returns.
                                m_SidecarServiceRequestAttempted = true;
                            if (body && !body->empty())
                                SecureZeroMemory(body->data(), body->size());
                        }
                        SecureClearRapportOpackValue(header);
                        if (!messageBytes.empty())
                            SecureZeroMemory(messageBytes.data(), messageBytes.size());
                        return hr;
                    }, eventHandler, cancelEvent, &stopAfterAccept);
                m_DisplayServiceRequest.Pump = pump;
                m_DisplayServiceRequest.RequestSent = pump.InitialApplicationOutputSent;
                if (pump.InitialApplicationOutputPrepared)
                    m_SidecarServiceRequestAttempted = true;
                SecureClearRapportOpackValue(request);
                return m_DisplayServiceRequest;
            }
            catch (...)
            {
                m_DisplayServiceRequest.Pump.Status =
                    NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_DisplayServiceRequest.Pump.Win32Error = ERROR_GEN_FAILURE;
                return m_DisplayServiceRequest;
            }
        }

        // Build and send a display-init transfer with a Mac-compatible
        // random, collision-checked transfer ID. A local transport write is
        // not a peer admission signal.
        const NativeNcmEstablishedSessionPumpReport& RunLeasedSidecarDisplayInitThroughPump(
            SidecarDisplayInit init, DWORD budgetMs,
            uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr) noexcept
        {
            auto* connection = m_Controller.AuthenticatedConnection();
            if (!IsNativeSidecarDisplayInitTransportEligible(
                    m_SidecarInitTransferAttempted,
                    m_Report.CurrentStage == Stage::RouteVerified,
                    m_Channel.IsOpen(), m_Route.IsRouteReady(),
                    m_Route.RdLinkSession != nullptr, connection != nullptr,
                    m_RelayOpen, m_DisplayServiceRequest, 1, budgetMs, frameTag))
            {
                m_SessionPump = {};
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_SessionPump.Win32Error = ERROR_INVALID_STATE;
                return m_SessionPump;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_SessionPump = {};
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                m_SessionPump.Win32Error = ERROR_CANCELLED;
                return m_SessionPump;
            }
            ClearPendingSidecarInitCorrelation();
            m_LastSidecarInitTransferId = 0;
            m_SidecarInitOutputSent = false;
            try
            {
                if (!m_DisplaySessionIdentity.IsValid())
                    (void)m_DisplaySessionIdentity.Acquire(
                        NativeSidecarProcessSessionUuidRegistry());
                if (!m_DisplaySessionIdentity.IsValid())
                {
                    m_SessionPump = {};
                    m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    m_SessionPump.Win32Error = ERROR_GEN_FAILURE;
                    return m_SessionPump;
                }
                uint32_t transferId = 0;
                const HRESULT generated = m_DisplaySessionIdentity.GenerateTransferId(transferId);
                if (FAILED(generated))
                {
                    m_SessionPump = {};
                    m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    m_SessionPump.Win32Error = HRESULT_FACILITY(generated) == FACILITY_WIN32
                        ? HRESULT_CODE(generated) : ERROR_GEN_FAILURE;
                    return m_SessionPump;
                }
                std::vector<RapportOpackValue> messages;
                const HRESULT build = m_DisplaySessionIdentity.BuildInitTransferMessages(
                    std::move(init), transferId, messages);
                if (FAILED(build) || messages.size() != 1)
                {
                    for (auto& message : messages) SecureClearRapportOpackValue(message);
                    m_SessionPump = {};
                    m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                    m_SessionPump.Win32Error = HRESULT_FACILITY(build) == FACILITY_WIN32
                        ? HRESULT_CODE(build) : ERROR_INVALID_DATA;
                    return m_SessionPump;
                }
                const auto& report = RunSidecarCoreTransferMessageThroughPump(
                    messages.front(), budgetMs, frameTag, cancelEvent);
                // Record the one-shot only once the pump's initial-output
                // callback prepared a non-empty transfer. A subsequent write
                // failure is ambiguous, so never send this init twice. The
                // transfer wrapper can also reject a cancellation before the
                // pump starts; that path leaves this route live and retryable.
                // Once the established pump starts, cancellation/failure is
                // terminal and recovery requires a fresh route/worker.
                if (report.InitialApplicationOutputPrepared)
                {
                    m_SidecarInitTransferAttempted = true;
                    m_PendingSidecarInitRequestId = m_DisplaySessionIdentity.RequestId();
                    m_PendingSidecarInitTransferId = transferId;
                    m_PendingSidecarInitCorrelationValid = true;
                    m_LastSidecarInitTransferId = transferId;
                }
                m_SidecarInitOutputSent = report.InitialApplicationOutputSent;
                for (auto& message : messages) SecureClearRapportOpackValue(message);
                return report;
            }
            catch (...)
            {
                m_SessionPump = {};
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_SessionPump.Win32Error = ERROR_GEN_FAILURE;
                return m_SessionPump;
            }
        }

        HRESULT CreateLeasedMediaSessionId(
            CallerSuppliedSidecarSessionId& output) const noexcept
        {
            return m_DisplaySessionIdentity.CreateMediaSessionId(output);
        }

        // Prepare the sender only after this worker sent its init and received
        // its correlated type-4 answer. Packetizer fields are caller-observed
        // inputs; the AVC answer payload is deliberately opaque here.
        const NativeSidecarAvcMediaPrepareReport& PrepareAvcMediaTransport(
            const H264RtpPacketizerConfig& observedPacketizer,
            size_t observedRtpClearPrefixLength) noexcept
        {
            m_AvcMediaPrepare = {};
            auto* connection = m_Controller.AuthenticatedConnection();
            const uint32_t initRequestId = m_DisplaySessionIdentity.IsValid()
                ? m_DisplaySessionIdentity.RequestId() : 0;
            const uint32_t initTransferId = m_LastSidecarInitTransferId;
            if (m_AvcRuntime.IsReady() ||
                !IsNativeSidecarAvcMediaPrepareEligible(
                    m_Report.CurrentStage == Stage::RouteVerified,
                    m_Channel.IsOpen(), m_Route.IsRouteReady(),
                    m_Route.RdLinkSession != nullptr, connection != nullptr,
                    m_RelayOpen, m_DisplayServiceRequest,
                    m_SidecarInitOutputSent, initRequestId, initTransferId,
                    m_AvcAnswerReceive))
            {
                m_AvcMediaPrepare.Result = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                return m_AvcMediaPrepare;
            }

            CallerSuppliedSidecarSessionId mediaSessionId{};
            HRESULT hr = m_DisplaySessionIdentity.CreateMediaSessionId(mediaSessionId);
            if (SUCCEEDED(hr))
            {
                const auto& route = m_Route.PersistentRoute.Route;
                const uint16_t localPort = route.Route.Network.SourcePort;
                if (localPort == 0)
                    hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                else
                    hr = m_AvcRuntime.InitializeFromAuthenticatedHandoffWithCallerSuppliedSessionId(
                        route.StreamStart, route.Handoff, mediaSessionId,
                        observedPacketizer, observedRtpClearPrefixLength, localPort,
                        m_Channel.OutputLimits(), m_Channel.NextOutputSequence(),
                        NcmBulkChannel::WriteNtbCallback, &m_Channel);
            }
            mediaSessionId.Clear();
            m_AvcMediaPrepare.Result = hr;
            m_AvcMediaPrepare.MediaTransportPrepared = SUCCEEDED(hr) && m_AvcRuntime.IsReady();
            if (SUCCEEDED(hr) && !m_AvcMediaPrepare.MediaTransportPrepared)
                m_AvcMediaPrepare.Result = E_UNEXPECTED;
            return m_AvcMediaPrepare;
        }

        // Keep both authenticated control flows serviced while the encoder pipe
        // feeds RTP. The channel serializes/resequences all bulk OUT producers.
        HRESULT RunPreparedAvcInputBridge(
            NativeSidecarAvcIpcPumpStats* finalStats = nullptr,
            HANDLE cancelEvent = nullptr) noexcept
        {
            if (!m_AvcMediaPrepare.MediaTransportPrepared || !m_AvcRuntime.IsReady())
                return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
            const auto result = RunNativeSidecarConcurrentMedia(
                [&]() { return m_AvcRuntime.RunInputBridge(finalStats); },
                [&](const std::atomic<bool>& mediaFinished)
                {
                    NativeNcmEstablishedSessionPumpReport control{};
                    do
                    {
                        // A timeout only renews this bounded control window;
                        // explicit cancellation or any control failure stops media.
                        control = RunEstablishedSessionPumpWithInitialOutput(
                            300000, NativeNcmEstablishedSessionNoInitialOutput{},
                            NativeNcmEstablishedSessionNoEventHandler{},
                            cancelEvent, &mediaFinished, true);
                    } while (control.Status == NativeNcmEstablishedSessionPumpReport::Result::TimedOut);
                    return control;
                },
                [&]() { (void)m_AvcRuntime.RequestInputBridgeStop(); });
            m_AvcMediaControl = result.Control;
            // The media worker has joined: only now may terminal cleanup close
            // USB and release the authenticated sessions used by its writer.
            if (FAILED(result.Result))
            {
                if (result.Control.Status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled)
                    (void)Cancel(Stage::RdLinkRoute);
                else (void)Fail(result.Result);
            }
            return result.Result;
        }

        const NativeNcmEstablishedSessionPumpReport& AvcMediaControlReport() const noexcept
        { return m_AvcMediaControl; }

        bool RequestPreparedAvcInputBridgeStop() noexcept
        { return m_AvcRuntime.RequestInputBridgeStop(); }

        const NativeSidecarAvcMediaPrepareReport& AvcMediaPrepareReport() const noexcept
        { return m_AvcMediaPrepare; }
        uint64_t AvcMediaPacketsWritten() const noexcept
        { return m_AvcRuntime.MediaSession().PacketsWritten(); }
        DWORD AvcMediaLastWriteError() const noexcept
        { return m_AvcRuntime.MediaSession().LastWriteError(); }

        template<class InitialOutputHandler, class EventHandler>
        const NativeNcmEstablishedSessionPumpReport&
        RunEstablishedSessionPumpWithInitialOutput(DWORD budgetMs,
            InitialOutputHandler&& initialOutputHandler,
            EventHandler&& eventHandler, HANDLE cancelEvent = nullptr,
            const std::atomic<bool>* stopSignal = nullptr,
            bool deferFailureCleanup = false) noexcept
        {
            m_SessionPump = {};
            auto* connection = m_Controller.AuthenticatedConnection();
            if (m_Report.CurrentStage != Stage::RouteVerified ||
                !m_Channel.IsOpen() || !m_Route.IsRouteReady() ||
                !m_Route.RdLinkSession || !connection ||
                budgetMs == 0 || budgetMs > 300000)
            {
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_SessionPump.Win32Error = ERROR_INVALID_STATE;
                return m_SessionPump;
            }

            std::atomic<bool> localStop{ false };
            const std::atomic<bool>& stop = stopSignal ? *stopSignal : localStop;
            try
            {
                m_SessionPump = RunNativeNcmEstablishedSessionPumpWithInitialOutput(
                    m_Channel, *m_Route.RdLinkSession, connection->PairVerify,
                    stop, budgetMs,
                    [&](auto& session, const auto& pending,
                        std::vector<uint8_t>& responseNtb) -> HRESULT
                    {
                        if (!session.CanSendRapportResponse() ||
                            pending.Envelope.RequestId != "_systemInfo")
                            return S_FALSE;
                        return session.SendRapportResponse(pending,
                            m_Controller.Config().SelfInfo, responseNtb)
                            ? S_OK : HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                    },
                    std::forward<EventHandler>(eventHandler),
                    NativeNcmEstablishedSessionNoEventPump{},
                    std::forward<InitialOutputHandler>(initialOutputHandler),
                    cancelEvent);
            }
            catch (...)
            {
                m_SessionPump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_SessionPump.Win32Error = ERROR_GEN_FAILURE;
            }

            if (deferFailureCleanup) return m_SessionPump;
            if (m_SessionPump.Status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled)
            {
                ClearRouteStreamKey();
                (void)Cancel(Stage::RdLinkRoute);
            }
            else if (m_SessionPump.Status == NativeNcmEstablishedSessionPumpReport::Result::IoFailure ||
                m_SessionPump.Status == NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure)
            {
                const DWORD error = m_SessionPump.Win32Error == ERROR_SUCCESS
                    ? ERROR_GEN_FAILURE : m_SessionPump.Win32Error;
                ClearRouteStreamKey();
                (void)Fail(HRESULT_FROM_WIN32(error));
            }
            return m_SessionPump;
        }

        // Explicit diagnostic only: send one SidecarRelay type-3 open after
        // the authenticated RDLink route has completed, then report an
        // observed packet/timeout. This does not establish Sidecar admission,
        // SidecarCore transfer readiness, or media readiness.
        const NativeSidecarRelayOpenReport& RunDiagnosticSidecarRelayOpenAttempt(
            DWORD budgetMs, uint8_t frameTag = 0x0C,
            HANDLE cancelEvent = nullptr) noexcept
        {
            m_RelayOpen = {};
            if (m_Report.CurrentStage != Stage::RouteVerified ||
                !m_Channel.IsOpen() || budgetMs < 1000 || budgetMs > 300000)
            {
                m_RelayOpen.Win32Error = ERROR_INVALID_STATE;
                return m_RelayOpen;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_RelayOpen.Status = NativeSidecarRelayOpenReport::Result::Cancelled;
                m_RelayOpen.Win32Error = ERROR_CANCELLED;
                return m_RelayOpen;
            }
            auto* connection = m_Controller.AuthenticatedConnection();
            if (!connection || !m_Route.IsRouteReady() || !m_Route.RdLinkSession)
            {
                m_RelayOpen.Win32Error = ERROR_ACCESS_DENIED;
                return m_RelayOpen;
            }
            try
            {
                m_RelayOpen = RunNativeSidecarRelayOpenAttempt(
                    m_Channel, *m_Route.RdLinkSession, budgetMs,
                    frameTag, cancelEvent);
            }
            catch (...)
            {
                m_RelayOpen = {};
                m_RelayOpen.Status = NativeSidecarRelayOpenReport::Result::ProtocolFailure;
                m_RelayOpen.Win32Error = ERROR_GEN_FAILURE;
            }
            return m_RelayOpen;
        }

        // Continue the explicit diagnostic Relay open on the same NCM reader.
        // Only matching-channel type-7 packets are fed to bounded SidecarCore
        // reassembly; the report contains metadata summaries only. This method
        // never sends a SidecarCore transfer or changes worker readiness.
        const NativeSidecarRelayReceiveReport& RunDiagnosticSidecarRelayReceive(
            DWORD budgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            m_RelayReceive = {};
            auto* connection = m_Controller.AuthenticatedConnection();
            if (m_Report.CurrentStage != Stage::RouteVerified ||
                !m_Channel.IsOpen() || !m_Route.IsRouteReady() ||
                !m_Route.RdLinkSession || !connection ||
                m_Route.RdLinkSession->SidecarRelayOpenAttempted() == false ||
                m_RelayOpen.Channel == 0 || budgetMs == 0 || budgetMs > 300000 ||
                (m_RelayOpen.Status != NativeSidecarRelayOpenReport::Result::PacketReceived &&
                    m_RelayOpen.Status != NativeSidecarRelayOpenReport::Result::TimedOut))
            {
                m_RelayReceive.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_RelayReceive.Pump.Win32Error = ERROR_INVALID_STATE;
                return m_RelayReceive;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_RelayReceive.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                m_RelayReceive.Pump.Win32Error = ERROR_CANCELLED;
                m_RelayReceive.ExpectedChannel = m_RelayOpen.Channel;
                return m_RelayReceive;
            }
            try
            {
                const SidecarRelayRapportPacket* seed =
                    m_RelayOpen.Status == NativeSidecarRelayOpenReport::Result::PacketReceived
                    ? &m_RelayOpen.Packet : nullptr;
                m_RelayReceive = RunNativeSidecarRelayReceivePump(
                    m_Channel, *m_Route.RdLinkSession, connection->PairVerify,
                    m_RelayOpen.Channel, seed, budgetMs,
                    [&](auto& session, const auto& pending,
                        std::vector<uint8_t>& responseNtb) -> HRESULT
                    {
                        if (!session.CanSendRapportResponse() ||
                            pending.Envelope.RequestId != "_systemInfo")
                            return S_FALSE;
                        return session.SendRapportResponse(pending,
                            m_Controller.Config().SelfInfo, responseNtb)
                            ? S_OK : HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                    }, cancelEvent);
                if (seed) ClearNativeSidecarRelayPacketPayload(m_RelayOpen.Packet);
            }
            catch (...)
            {
                if (m_RelayOpen.Status == NativeSidecarRelayOpenReport::Result::PacketReceived)
                    ClearNativeSidecarRelayPacketPayload(m_RelayOpen.Packet);
                m_RelayReceive = {};
                m_RelayReceive.ExpectedChannel = m_RelayOpen.Channel;
                m_RelayReceive.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_RelayReceive.Pump.Win32Error = ERROR_GEN_FAILURE;
            }
            return m_RelayReceive;
        }

        // Correlate completed inbound type-7 transfers against IDs obtained
        // from the corresponding SidecarCore request. This remains diagnostic:
        // it sends no SidecarCore request and does not change readiness.
        template<class CompletedGroupHandler>
        const NativeSidecarRelayReceiveReport& RunDiagnosticSidecarRelayReceiveForTransfer(
            DWORD budgetMs, uint32_t expectedRequestId, uint32_t expectedTransferId,
            CompletedGroupHandler&& completedGroupHandler,
            HANDLE cancelEvent = nullptr,
            bool correlateReplyByRequestAndType = false) noexcept
        {
            m_RelayReceive = {};
            auto* connection = m_Controller.AuthenticatedConnection();
            if (m_Report.CurrentStage != Stage::RouteVerified ||
                !m_Channel.IsOpen() || !m_Route.IsRouteReady() ||
                !m_Route.RdLinkSession || !connection ||
                m_Route.RdLinkSession->SidecarRelayOpenAttempted() == false ||
                m_RelayOpen.Channel == 0 || budgetMs == 0 || budgetMs > 300000 ||
                !IsNativeSidecarRelayTransferReceiveEligible(
                    m_RelayOpen, expectedTransferId))
            {
                m_RelayReceive.TransferCorrelationEnabled = true;
                m_RelayReceive.ExpectedChannel = m_RelayOpen.Channel;
                m_RelayReceive.ExpectedRequestId = expectedRequestId;
                m_RelayReceive.ExpectedTransferId = expectedTransferId;
                m_RelayReceive.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_RelayReceive.Pump.Win32Error = expectedTransferId == 0
                    ? ERROR_INVALID_PARAMETER : ERROR_INVALID_STATE;
                return m_RelayReceive;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                m_RelayReceive.TransferCorrelationEnabled = true;
                m_RelayReceive.ExpectedChannel = m_RelayOpen.Channel;
                m_RelayReceive.ExpectedRequestId = expectedRequestId;
                m_RelayReceive.ExpectedTransferId = expectedTransferId;
                m_RelayReceive.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Cancelled;
                m_RelayReceive.Pump.Win32Error = ERROR_CANCELLED;
                return m_RelayReceive;
            }
            try
            {
                // A correlated response is already consumed and may carry a
                // non-transfer Relay packet. Only seed from PacketReceived,
                // whose status explicitly means uncorrelated generic traffic.
                const SidecarRelayRapportPacket* seed =
                    m_RelayOpen.Status == NativeSidecarRelayOpenReport::Result::PacketReceived
                    ? &m_RelayOpen.Packet : nullptr;
                auto requestHandler = [&](auto& session, const auto& pending,
                    std::vector<uint8_t>& responseNtb) -> HRESULT
                {
                    if (!session.CanSendRapportResponse() ||
                        pending.Envelope.RequestId != "_systemInfo")
                        return S_FALSE;
                    return session.SendRapportResponse(pending,
                        m_Controller.Config().SelfInfo, responseNtb)
                        ? S_OK : HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                };
                auto groupHandler = std::forward<CompletedGroupHandler>(completedGroupHandler);
                if (correlateReplyByRequestAndType)
                    m_RelayReceive = RunNativeSidecarRelayReceivePumpForRequestType(
                        m_Channel, *m_Route.RdLinkSession, connection->PairVerify,
                        m_RelayOpen.Channel, expectedRequestId, 4, seed, budgetMs,
                        requestHandler, groupHandler, cancelEvent);
                else
                    m_RelayReceive = RunNativeSidecarRelayReceivePumpForTransfer(
                        m_Channel, *m_Route.RdLinkSession, connection->PairVerify,
                        m_RelayOpen.Channel, expectedRequestId, expectedTransferId,
                        seed, budgetMs, requestHandler, groupHandler, cancelEvent);
                if (seed) ClearNativeSidecarRelayPacketPayload(m_RelayOpen.Packet);
            }
            catch (...)
            {
                if (m_RelayOpen.Status == NativeSidecarRelayOpenReport::Result::PacketReceived)
                    ClearNativeSidecarRelayPacketPayload(m_RelayOpen.Packet);
                m_RelayReceive = {};
                m_RelayReceive.TransferCorrelationEnabled = true;
                m_RelayReceive.ExpectedChannel = m_RelayOpen.Channel;
                m_RelayReceive.ExpectedRequestId = expectedRequestId;
                m_RelayReceive.ExpectedTransferId = expectedTransferId;
                m_RelayReceive.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_RelayReceive.Pump.Win32Error = ERROR_GEN_FAILURE;
            }
            return m_RelayReceive;
        }

        // Receive one authenticated, reassembled Relay transfer and expose an
        // AVC payload only after request/transfer correlation and payload
        // shape checks pass. The iPad trace documents the answer on the same
        // request, while SidecarCore type 4 is the reply/completion path
        // (research/ipad18-sidecarcore-transfer-receiver-evidence-20261027.md).
        // Parsing does not imply peer admission or video readiness.
        const NativeSidecarAvcAnswerReceiveReport& RunDiagnosticSidecarAvcAnswerReceive(
            DWORD budgetMs, uint32_t expectedRequestId, uint32_t expectedTransferId,
            HANDLE cancelEvent = nullptr) noexcept
        {
            m_AvcAnswerReceive.Pump = {};
            m_AvcAnswerReceive.CorrelatedCompletedGroupCount = 0;
            m_AvcAnswerReceive.ParsedAnswer.Clear();
            m_AvcAnswerReceive.AnswerParseResult = S_FALSE;
            if (!m_PendingSidecarInitCorrelationValid ||
                expectedRequestId != m_PendingSidecarInitRequestId ||
                expectedTransferId != m_PendingSidecarInitTransferId)
            {
                m_AvcAnswerReceive.AnswerParseResult =
                    HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
                m_AvcAnswerReceive.Pump.Status =
                    NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_AvcAnswerReceive.Pump.Win32Error = ERROR_NOT_FOUND;
                return m_AvcAnswerReceive;
            }
            const auto& relay = RunDiagnosticSidecarRelayReceiveForTransfer(
                budgetMs, expectedRequestId, expectedTransferId,
                [&](const SidecarCoreTransferReassembledGroup& group) -> HRESULT
                {
                    m_AvcAnswerReceive.AnswerParseResult =
                        DecodeCorrelatedSidecarAvcAnswerGroup(group,
                            expectedRequestId,
                            m_AvcAnswerReceive.ParsedAnswer);
                    return m_AvcAnswerReceive.AnswerParseResult;
                }, cancelEvent, true);
            m_AvcAnswerReceive.Pump = relay.Pump;
            m_AvcAnswerReceive.CorrelatedCompletedGroupCount =
                relay.CorrelatedCompletedGroupCount;
            if (m_PendingSidecarInitCorrelationValid &&
                expectedRequestId == m_PendingSidecarInitRequestId &&
                expectedTransferId == m_PendingSidecarInitTransferId &&
                relay.CorrelatedCompletedGroupCount != 0)
                ClearPendingSidecarInitCorrelation();
            return m_AvcAnswerReceive;
        }

        // Use the IDs retained from this worker's own init send. A receive
        // timeout leaves them available for a later wait; a completed
        // correlated response consumes them in the overload above.
        const NativeSidecarAvcAnswerReceiveReport& RunDiagnosticSidecarAvcAnswerReceive(
            DWORD budgetMs, HANDLE cancelEvent = nullptr) noexcept
        {
            if (!m_PendingSidecarInitCorrelationValid)
            {
                m_AvcAnswerReceive.Pump = {};
                m_AvcAnswerReceive.CorrelatedCompletedGroupCount = 0;
                m_AvcAnswerReceive.AnswerParseResult =
                    HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                m_AvcAnswerReceive.ParsedAnswer.Clear();
                m_AvcAnswerReceive.Pump.Status =
                    NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
                m_AvcAnswerReceive.Pump.Win32Error = ERROR_INVALID_STATE;
                return m_AvcAnswerReceive;
            }
            return RunDiagnosticSidecarAvcAnswerReceive(budgetMs,
                m_PendingSidecarInitRequestId,
                m_PendingSidecarInitTransferId, cancelEvent);
        }

        const Report& CurrentReport() const noexcept { return m_Report; }
        TChannel& Channel() noexcept { return m_Channel; }
        Controller& HostController() noexcept { return m_Controller; }
        const NativeNcmDiscoveryReport& DiscoveryReport() const noexcept { return m_Discovery; }
        const NativeSidecarDeviceRouteContinuationReport& RouteReport() const noexcept
        { return m_Route; }
        const NativeSidecarRelayOpenReport& RelayOpenReport() const noexcept
        { return m_RelayOpen; }
        const NativeNcmEstablishedSessionPumpReport& SessionPumpReport() const noexcept
        { return m_SessionPump; }
        const NativeSidecarRelayReceiveReport& RelayReceiveReport() const noexcept
        { return m_RelayReceive; }
        const DnsSdEndpoint* SelectRdLinkCandidate() const noexcept
        {
            const DnsSdEndpoint* selected = nullptr;
            for (const auto& candidate : m_Discovery.Candidates)
            {
                if (candidate.Service != "_rdlink._tcp.local.") continue;
                if (selected) return nullptr;
                selected = &candidate;
            }
            return selected;
        }

        static bool IsValidDescriptorJoinedNcmPair(
            const WinUsbNcmInterfacePair& pair) noexcept
        {
            return IsSupportedNcmFunctionMetadata(pair.DescriptorMetadata) &&
                pair.DescriptorMetadata.controlInterfaceNumber ==
                    pair.ControlInterfaceNumber &&
                pair.DescriptorMetadata.dataInterfaceNumber ==
                    pair.DataInterfaceNumber &&
                !pair.ControlPath.empty() && !pair.DataPath.empty() &&
                IsAppleNcmParentInstanceId(pair.DeviceInstanceId);
        }

        static bool IsTerminal(Stage stage) noexcept
        {
            return stage == Stage::Cancelled || stage == Stage::Failed;
        }

        static bool IsReportConsistent(const Report& report) noexcept
        {
            if (report.CurrentStage == Stage::Ready)
                return (report.LastStage == Stage::OpenNcmPair ||
                    report.LastStage == Stage::OpenNcmFunction) &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::PrepareIpv6Address ||
                report.CurrentStage == Stage::NetworkReady)
                return report.LastStage == report.CurrentStage &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    !report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::CompanionVerified)
                return report.LastStage == Stage::CompanionAdmission &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::RdLinkDiscovery)
                return report.LastStage == Stage::RdLinkDiscovery &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    !report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::RdLinkDiscovered)
                return report.LastStage == Stage::RdLinkDiscovery &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::RapportControl)
                return report.LastStage == Stage::RapportControl &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    !report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::ControlVerified)
                return report.LastStage == Stage::RapportControl &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::RdLinkRoute)
                return report.LastStage == Stage::RdLinkRoute &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    !report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::RouteVerified)
                return report.LastStage == Stage::RdLinkRoute &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::CompanionAdmission)
                return report.LastStage == Stage::CompanionAdmission &&
                    report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                    !report.Succeeded && report.ChannelOpen;
            if (report.CurrentStage == Stage::Cancelled)
                return report.Result == HRESULT_FROM_WIN32(ERROR_CANCELLED) &&
                    report.Win32Error == ERROR_CANCELLED && !report.Succeeded &&
                    !report.ChannelOpen && report.LastStage != Stage::NotStarted;
            if (report.CurrentStage == Stage::Failed)
                return FAILED(report.Result) && !report.Succeeded && !report.ChannelOpen &&
                    report.LastStage != Stage::NotStarted;
            return report.LastStage == report.CurrentStage &&
                report.Result == S_OK && report.Win32Error == ERROR_SUCCESS &&
                !report.Succeeded && !report.ChannelOpen;
        }

        static bool IsValidAdmissionParameters(const std::string& instanceLabel,
            const std::string& hostName, uint16_t port, DWORD budgetMs) noexcept
        {
            return !instanceLabel.empty() && !hostName.empty() && port != 0 &&
                budgetMs >= 10000 && budgetMs <= 300000;
        }

    private:
        template<class OpenChannel>
        const Report& RunPreflightCore(const std::wstring& parentInstanceId,
            const std::wstring& credentialTargetPath,
            const std::wstring& profilePath,
            const std::wstring& selfInfoPath,
            const std::wstring& credentialFile,
            bool loadRdLinkClient,
            Stage validationStage,
            Stage openStage,
            bool inputValid,
            OpenChannel&& openChannel,
            HANDLE cancelEvent) noexcept
        {
            if (m_Report.CurrentStage != Stage::NotStarted)
                return m_Report;

            try
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::ValidateApartment);

                SetStage(Stage::ValidateApartment);
                APTTYPE apartment = APTTYPE_CURRENT;
                APTTYPEQUALIFIER qualifier = APTTYPEQUALIFIER_NONE;
                const HRESULT apartmentResult = CoGetApartmentType(&apartment, &qualifier);
                if (FAILED(apartmentResult) || apartment != APTTYPE_MTA)
                    return Fail(apartmentResult == CO_E_NOTINITIALIZED
                        ? apartmentResult : HRESULT_FROM_WIN32(ERROR_INVALID_STATE));

                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(validationStage);
                SetStage(validationStage);
                if (parentInstanceId.empty() ||
                    !IsAppleNcmParentInstanceId(parentInstanceId) || !inputValid)
                    return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));

                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::LoadHostConfig);
                SetStage(Stage::LoadHostConfig);
                HostConfig::LoadedHostConfig config{};
                if (!HostConfig::LoadHostConfigFiles(credentialTargetPath,
                        profilePath, selfInfoPath, parentInstanceId, config))
                    return Fail(HRESULT_FROM_WIN32(config.Error == ERROR_SUCCESS
                        ? ERROR_INVALID_DATA : config.Error));

                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(Stage::LoadCredentials);
                SetStage(Stage::LoadCredentials);
                const HRESULT initialized = m_Controller.Initialize(std::move(config),
                    credentialFile, loadRdLinkClient);
                if (FAILED(initialized)) return Fail(initialized);

                if (IsNativeSidecarCancellationRequested(cancelEvent))
                    return Cancel(openStage);
                SetStage(openStage);
                DWORD openError = ERROR_SUCCESS;
                if (!openChannel(openError))
                {
                    if (IsNativeSidecarCancellationRequested(cancelEvent))
                        return Cancel(openStage);
                    // Capture fixed, non-identifying adapter diagnostics before
                    // Fail() closes the channel and clears its live stage.
                    m_Report.NcmOpenFailureStage = m_Channel.FailureStage();
                    m_Report.NcmRestoreError = m_Channel.LastRestoreError();
                    m_Report.NcmDeviceStateMayHaveChanged =
                        m_Channel.DeviceStateMayHaveChanged();
                    m_Report.NcmRestoreResultKnown = true;
                    m_Report.NcmDeviceStateObservationValid = true;
                    return Fail(HRESULT_FROM_WIN32(openError == ERROR_SUCCESS
                        ? ERROR_GEN_FAILURE : openError));
                }

                // Channel setup is synchronous. A removal/cancellation racing
                // with it closes the exact channel before it can be handed on.
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    m_Channel.Close();
                    return Cancel(openStage);
                }

                m_Report.NcmDeviceStateMayHaveChanged =
                    m_Channel.DeviceStateMayHaveChanged();
                m_Report.NcmDeviceStateObservationValid = true;
                opensidecar::usb::NcmFunctionMetadata binding{};
                if (!m_Channel.ReadValidatedBindingMetadata(binding))
                    return Fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
                m_Report.NcmFunctionValidatedThisGeneration = true;
                m_Report.NcmConfigurationValue = binding.configurationValue;
                m_Report.NcmControlInterfaceNumber = binding.controlInterfaceNumber;
                m_Report.NcmDataInterfaceNumber = binding.dataInterfaceNumber;
                m_Report.NcmVersionBcd = binding.ncmVersion;
                m_Report.NcmCapabilities = binding.ncmCapabilities;
                m_Report.NcmMaxSegmentSize = binding.ethernetMaxSegment;

                m_Report.LastStage = openStage;
                m_Report.CurrentStage = Stage::Ready;
                m_Report.Result = S_OK;
                m_Report.Win32Error = ERROR_SUCCESS;
                m_Report.Succeeded = true;
                m_Report.ChannelOpen = m_Channel.IsOpen();
                return m_Report;
            }
            catch (...)
            {
                // Allocation/config exceptions become a terminal report rather
                // than escaping the attachment supervisor thread.
                return Fail(E_FAIL);
            }
        }

        static bool IsValidGroupedNcmFunction(
            const WinUsbNcmUnionFunctionSessionConfig& function) noexcept
        {
            return !function.FunctionInterfacePath.empty() &&
                !function.ExpectedParentInstanceId.empty() &&
                IsAppleNcmParentInstanceId(function.ExpectedParentInstanceId) &&
                !IsZeroGuid(function.ExpectedContainerId) &&
                function.ExpectedControlInterfaceNumber !=
                    function.ExpectedDataInterfaceNumber &&
                function.DataAlternateSetting == 1;
        }

        static bool IsZeroGuid(const GUID& value) noexcept
        {
            return value.Data1 == 0 && value.Data2 == 0 && value.Data3 == 0 &&
                std::all_of(std::begin(value.Data4), std::end(value.Data4),
                    [](BYTE part) { return part == 0; });
        }

        static DWORD GetRouteError(const NativeSidecarDeviceRouteContinuationReport& route) noexcept
        {
            if (route.RdLinkTcp.Win32Error != ERROR_SUCCESS)
                return route.RdLinkTcp.Win32Error;
            if (route.PersistentRoute.RdLinkPairVerify.Win32Error != ERROR_SUCCESS)
                return route.PersistentRoute.RdLinkPairVerify.Win32Error;
            if (route.PersistentRoute.Route.StreamStart.Request.Win32Error != ERROR_SUCCESS)
                return route.PersistentRoute.Route.StreamStart.Request.Win32Error;
            return ERROR_INVALID_DATA;
        }

        void ClearRouteStreamKey() noexcept
        {
            m_Route.CloseRdLinkSession();
            SecureZeroMemory(m_Route.PersistentRoute.Route.StreamStart.Response.StreamKey.data(),
                m_Route.PersistentRoute.Route.StreamStart.Response.StreamKey.size());
        }

        void ClearPendingSidecarInitCorrelation() noexcept
        {
            m_PendingSidecarInitRequestId = 0;
            m_PendingSidecarInitTransferId = 0;
            m_PendingSidecarInitCorrelationValid = false;
        }

        const NativeSidecarDeviceRouteContinuationReport& FailRoute(HRESULT result) noexcept
        {
            ClearRouteStreamKey();
            m_Route.RdLinkTcp.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
            m_Route.RdLinkTcp.Win32Error = HRESULT_FACILITY(result) == FACILITY_WIN32
                ? HRESULT_CODE(result) : ERROR_GEN_FAILURE;
            (void)Fail(result);
            return m_Route;
        }

        void SetStage(Stage stage) noexcept
        {
            m_Report.CurrentStage = stage;
            m_Report.LastStage = stage;
        }

        const Report& Cancel(Stage atStage) noexcept
        {
            ClearPendingSidecarInitCorrelation();
            ClearRouteStreamKey();
            const bool deviceStateMayHaveChanged =
                m_Channel.DeviceStateMayHaveChanged();
            m_Report.NcmDeviceStateMayHaveChanged =
                m_Report.NcmDeviceStateMayHaveChanged || deviceStateMayHaveChanged;
            if (deviceStateMayHaveChanged)
                m_Report.NcmDeviceStateObservationValid = true;
            m_Channel.Close();
            m_Report.NcmRestoreError = m_Channel.LastRestoreError();
            m_Report.NcmRestoreResultKnown = true;
            m_Report.LastStage = atStage;
            m_Report.CurrentStage = Stage::Cancelled;
            m_Report.Result = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            m_Report.Win32Error = ERROR_CANCELLED;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = false;
            return m_Report;
        }

        const Report& Fail(HRESULT result) noexcept
        {
            ClearPendingSidecarInitCorrelation();
            // Tear down the authenticated RDLink layer before its underlying
            // bulk channel. This also zeroes any retained stream key on every
            // terminal worker path, not only pump errors.
            ClearRouteStreamKey();
            const bool deviceStateMayHaveChanged =
                m_Channel.DeviceStateMayHaveChanged();
            m_Report.NcmDeviceStateMayHaveChanged =
                m_Report.NcmDeviceStateMayHaveChanged || deviceStateMayHaveChanged;
            if (deviceStateMayHaveChanged)
                m_Report.NcmDeviceStateObservationValid = true;
            m_Channel.Close();
            m_Report.NcmRestoreError = m_Channel.LastRestoreError();
            m_Report.NcmRestoreResultKnown = true;
            m_Report.LastStage = m_Report.CurrentStage;
            m_Report.CurrentStage = Stage::Failed;
            m_Report.Result = FAILED(result) ? result : E_FAIL;
            m_Report.Win32Error = HRESULT_FACILITY(m_Report.Result) == FACILITY_WIN32
                ? HRESULT_CODE(m_Report.Result) : ERROR_GEN_FAILURE;
            m_Report.Succeeded = false;
            m_Report.ChannelOpen = false;
            return m_Report;
        }

        Controller m_Controller;
        TChannel m_Channel;
        NativeNcmDiscoveryReport m_Discovery{};
        std::optional<NativeSidecarAdmissionBootstrap> m_DiscoveryBootstrap;
        NativeSidecarDeviceRouteContinuationReport m_Route{};
        NativeSidecarRelayOpenReport m_RelayOpen{};
        NativeSidecarRelayReceiveReport m_RelayReceive{};
        NativeSidecarAvcAnswerReceiveReport m_AvcAnswerReceive{};
        NativeSidecarAvcRuntime m_AvcRuntime{};
        NativeNcmEstablishedSessionPumpReport m_AvcMediaControl{};
        NativeSidecarAvcMediaPrepareReport m_AvcMediaPrepare{};
        NativeSidecarDisplayServiceRequestReport m_DisplayServiceRequest{};
        NativeNcmEstablishedSessionPumpReport m_SessionPump{};
        NativeSidecarDisplaySessionIdentity m_DisplaySessionIdentity;
        bool m_SidecarInitTransferAttempted = false;
        bool m_SidecarServiceRequestAttempted = false;
        uint32_t m_PendingSidecarInitRequestId = 0;
        uint32_t m_PendingSidecarInitTransferId = 0;
        bool m_PendingSidecarInitCorrelationValid = false;
        uint32_t m_LastSidecarInitTransferId = 0;
        bool m_SidecarInitOutputSent = false;
        Report m_Report{};
    };

    using NativeSidecarDeviceWorker =
        NativeSidecarDeviceWorkerImpl<WinUsbNcmSession>;
}
