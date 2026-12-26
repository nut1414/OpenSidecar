// winsock2 must precede any windows.h (pulled in by the headers below) so the
// --rdlink-verify-wifi socket path uses Winsock 2, not the legacy winsock.h.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <timeapi.h>
#pragma comment(lib, "winmm.lib")
#include "../OpenSidecarEncoder/NativeCallbackSystemInfoProbe.h"
#include "../OpenSidecarEncoder/NativeSidecarRelayReceivePump.h"
#pragma comment(lib, "ws2_32.lib")
#include "../OpenSidecarEncoder/NativeNcmDiscoveryPump.h"
#include "../OpenSidecarEncoder/NativeRdlinkWifiVerify.h"
#include "../OpenSidecarEncoder/NativeCompanionPairVerifySocket.h"
#include "../OpenSidecarEncoder/NativeCompanionPairingPump.h"
#include "../OpenSidecarEncoder/NativeCompanionPairVerifyPump.h"
#include "../OpenSidecarEncoder/NativeNcmEstablishedSessionPump.h"
#include "../OpenSidecarEncoder/NativeNcmTcpActiveOpen.h"
#include "../OpenSidecarEncoder/RemoteXpcRsdClient.h"
#include "../OpenSidecarEncoder/ReferenceHostIdentity.h"
#include "../OpenSidecarEncoder/NativeNcmCompanionLinkServerPump.h"
#include "../OpenSidecarEncoder/NativeRapportRequestPump.h"
#include "../OpenSidecarEncoder/NativeRdLinkRunOutcome.h"
#include "../OpenSidecarEncoder/NativeSidecarLinkHandoff.h"
#include "../OpenSidecarEncoder/NativeSidecarSessionCoordinator.h"
#include "../OpenSidecarEncoder/NativeSidecarPersistentRoute.h"
#include "../OpenSidecarEncoder/NativeSidecarAvcRuntime.h"
#include "../OpenSidecarEncoder/LiveAvcEncoder.h"
#include "VideoEncoderCheck.h"
#include "../OpenSidecarEncoder/MediaPacing.h"
#include "NativeProbeNcmChannel.h"
#include "../OpenSidecarEncoder/CompanionCredentialLoader.h"
#include "../OpenSidecarEncoder/NativeSidecarSessionWorker.h"
#include "../OpenSidecarEncoder/NativeSidecarNcmHostController.h"
#include "../OpenSidecarEncoder/NativeSidecarDeviceHost.h"
#include "../OpenSidecarEncoder/NativeSidecarDeviceWorker.h"
#include "../OpenSidecarEncoder/NativeSidecarRouteBootstrap.h"
#include "../OpenSidecarEncoder/NativeSidecarRouteWatchRetry.h"
#include "../OpenSidecarEncoder/NativeSidecarHostConfig.h"
#include "../OpenSidecarEncoder/NativeProbeMediaUuidArgument.h"
#include "../OpenSidecarEncoder/RapportCompanionLinkAdvertisement.h"
#include "../OpenSidecarEncoder/RapportCompanionLinkProfileConfig.h"
#include "../OpenSidecarEncoder/SidecarMediaTransport.h"
#include "../OpenSidecarEncoder/NativeSidecarInputSink.h"
#include "../OpenSidecarEncoder/NativeSidecarInputTarget.h"
#include "../OpenSidecarEncoder/NativeSidecarHidRelayInputBridge.h"
#include "LiveDisplayState.h"
#include "HidRelayInputTest.h"
#include "../OpenSidecarEncoder/HidInputEventTranslator.h"
#include "../OpenSidecarEncoder/SidecarHidRelayReportData.h"
#include "../OpenSidecarEncoder/SidecarAvcOfferBinaryPlistValidator.h"
#include "../OpenSidecarEncoder/DisplayInitProfilePath.h"
#include "../OpenSidecarEncoder/SidecarAvcOfferBinaryPlist.h"
#include "../OpenSidecarEncoder/SidecarAvcNegotiationAnswer.h"
#include "../OpenSidecarEncoder/RapportKeyAgreement.h"
#include <sodium.h>

#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <deque>
#include <algorithm>
#include <array>
#include <cmath>
#include <bcrypt.h>
#include <wincrypt.h>
#include <cstdio>
#include <cwchar>
#include <iterator>
#include <limits>
#include <optional>
#include <functional>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/base.h>

namespace
{
    std::atomic<HANDLE> g_ncmWatchStopEvent{ nullptr };
    std::mutex g_ncmWatchOutputMutex;
    BOOL WINAPI NcmWatchConsoleHandler(DWORD controlType)
    {
        if (controlType != CTRL_C_EVENT && controlType != CTRL_BREAK_EVENT)
            return FALSE;
        const HANDLE stopEvent = g_ncmWatchStopEvent.load(std::memory_order_acquire);
        if (stopEvent) SetEvent(stopEvent);
        return TRUE;
    }

    const wchar_t* NativeSidecarWorkerStageName(
        OpenSidecar::NativeSidecarDeviceWorker::Stage stage) noexcept
    {
        using Stage = OpenSidecar::NativeSidecarDeviceWorker::Stage;
        switch (stage)
        {
        case Stage::NotStarted: return L"not_started";
        case Stage::ValidateApartment: return L"validate_mta";
        case Stage::ValidatePair: return L"validate_exact_ncm_pair";
        case Stage::LoadHostConfig: return L"load_host_config";
        case Stage::LoadCredentials: return L"load_dpapi_credentials";
        case Stage::OpenNcmPair: return L"open_exact_ncm_pair";
        case Stage::Ready: return L"ready";
        case Stage::PrepareIpv6Address: return L"prepare_ipv6_address";
        case Stage::NetworkReady: return L"network_ready";
        case Stage::CompanionAdmission: return L"companion_admission";
        case Stage::CompanionVerified: return L"companion_verified";
        case Stage::RdLinkDiscovery: return L"rdlink_discovery";
        case Stage::RdLinkDiscovered: return L"rdlink_discovered";
        case Stage::RapportControl: return L"rapport_control";
        case Stage::ControlVerified: return L"control_verified";
        case Stage::RdLinkRoute: return L"rdlink_route";
        case Stage::RouteVerified: return L"route_verified";
        case Stage::Cancelled: return L"cancelled";
        case Stage::Failed: return L"failed";
        default: return L"unknown";
        }
    }

    DWORD RunNcmWatchMode(const std::wstring& credentialTargetPath,
        const std::wstring& credentialFile, const std::wstring& profilePath,
        const std::wstring& selfInfoPath, bool runAdmission, bool runRoute = false,
        bool runRelayOpen = false, bool runSessionPump = false,
        bool runDisplayServiceRequest = false,
        bool runDisplayInit = false,
        bool runDisplayMedia = false,
        OpenSidecar::SidecarDisplayInit displayInitProfile = {},
        std::string displayInitVersionStorage = {},
        std::string routeStreamId = {}, uint32_t routeStreamFlags = 0,
        uint32_t routeTrafficFlags = 0,
        std::optional<std::string> routeServiceType = std::nullopt,
        OpenSidecar::H264RtpPacketizerConfig observedPacketizer = {},
        size_t observedRtpClearPrefixLength = 0)
    {
        HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stopEvent)
        {
            const DWORD error = GetLastError();
            std::fwprintf(stderr, L"Could not create watch stop event (Win32 error %lu).\n",
                static_cast<unsigned long>(error));
            return error ? error : ERROR_GEN_FAILURE;
        }
        g_ncmWatchStopEvent.store(stopEvent, std::memory_order_release);
        if (!SetConsoleCtrlHandler(NcmWatchConsoleHandler, TRUE))
        {
            const DWORD error = GetLastError();
            g_ncmWatchStopEvent.store(nullptr, std::memory_order_release);
            CloseHandle(stopEvent);
            std::fwprintf(stderr, L"Could not register Ctrl+C handler (Win32 error %lu).\n",
                static_cast<unsigned long>(error));
            return error ? error : ERROR_GEN_FAILURE;
        }

        OpenSidecar::NativeSidecarDeviceHost host;
        const HRESULT started = host.Start(
            [credentialTargetPath, credentialFile, profilePath, selfInfoPath, runAdmission,
                runRoute, runRelayOpen, runSessionPump, runDisplayServiceRequest,
                runDisplayInit, runDisplayMedia, observedPacketizer,
                observedRtpClearPrefixLength,
                displayInitProfile = std::move(displayInitProfile),
                displayInitVersionStorage = std::move(displayInitVersionStorage), routeStreamId,
                routeStreamFlags, routeTrafficFlags, routeServiceType](
                const OpenSidecar::WinUsbNcmInterfacePair& pair,
                OpenSidecar::NativeSidecarDeviceHost::Generation, HANDLE cancelEvent) -> DWORD
            {
                HRESULT apartmentResult = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
                if (FAILED(apartmentResult))
                {
                    std::lock_guard<std::mutex> lock(g_ncmWatchOutputMutex);
                    std::fwprintf(stderr,
                        L"NCM worker parent %ls: stage=initialize_mta failed HRESULT=0x%08lX Win32=%lu.\n",
                        L"[redacted]", static_cast<unsigned long>(apartmentResult),
                        static_cast<unsigned long>(HRESULT_FACILITY(apartmentResult) == FACILITY_WIN32
                            ? HRESULT_CODE(apartmentResult) : ERROR_GEN_FAILURE));
                    return HRESULT_FACILITY(apartmentResult) == FACILITY_WIN32
                        ? HRESULT_CODE(apartmentResult) : ERROR_GEN_FAILURE;
                }
                struct CoUninitializeOnExit final
                {
                    ~CoUninitializeOnExit() { CoUninitialize(); }
                } uninitializeApartment;

                for (unsigned int attempt = 1; ; )
                {
                    std::optional<OpenSidecar::NativeSidecarDeviceWorker> workerStorage;
                    workerStorage.emplace();
                    auto& worker = *workerStorage;
                    const auto& preflight = worker.RunPreflight(pair, credentialTargetPath,
                        profilePath, selfInfoPath, credentialFile, runRoute, cancelEvent);
                    const OpenSidecar::NativeSidecarDeviceWorker::Report* report = &preflight;
                    bool routeReady = false;
                    DWORD routeSetupError = ERROR_SUCCESS;
                    DWORD sessionPumpExitCode = ERROR_SUCCESS;
                    bool sessionPumpCompleted = false;
                    const OpenSidecar::NativeSidecarRelayOpenReport* relayOpenReport = nullptr;
                    const OpenSidecar::NativeSidecarRelayReceiveReport* relayReceiveReport = nullptr;
                    const OpenSidecar::NativeSidecarDisplayServiceRequestReport* displayServiceRequestReport = nullptr;
                    std::optional<OpenSidecar::NativeNcmEstablishedSessionPumpReport> displayInitReport;
                    const OpenSidecar::NativeSidecarAvcAnswerReceiveReport* displayAnswerReport = nullptr;
                    if (runRoute && preflight.Succeeded)
                    {
                        OpenSidecar::NativeSidecarRouteRequest request{};
                        request.StreamId = routeStreamId;
                        request.StreamFlags = routeStreamFlags;
                        request.TrafficFlags = routeTrafficFlags;
                        if (routeServiceType) request.ServiceType = *routeServiceType;
                        const auto bootstrap = OpenSidecar::RunNativeSidecarRouteBootstrap(
                            worker, std::move(request), cancelEvent);
                        report = &worker.CurrentReport();
                        routeSetupError = bootstrap.SetupError;
                        routeReady = bootstrap.RouteReady;
                        if (routeReady && (runRelayOpen || runDisplayServiceRequest))
                                        {
                                            relayOpenReport = &worker.RunDiagnosticSidecarRelayOpenAttempt(
                                                runDisplayServiceRequest ? 1000 : 30000, 0x0C, cancelEvent);
                                            if (runDisplayServiceRequest &&
                                                (relayOpenReport->Status ==
                                                    OpenSidecar::NativeSidecarRelayOpenReport::Result::PacketReceived ||
                                                relayOpenReport->Status ==
                                                    OpenSidecar::NativeSidecarRelayOpenReport::Result::TimedOut ||
                                                relayOpenReport->Status ==
                                                    OpenSidecar::NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated))
                                            {
                                                displayServiceRequestReport = &worker.RunLeasedSidecarDisplayServiceRequestThroughPump(
                                                    30000, 0x0C, cancelEvent);
                                                if (runDisplayInit && displayServiceRequestReport->IsRequestAccepted())
                                                {
                                                    auto init = displayInitProfile;
                                                    init.Version = displayInitVersionStorage;
                                                    displayInitReport = worker.RunLeasedSidecarDisplayInitThroughPump(
                                                        std::move(init), 30000, 0x0C, cancelEvent);
                                                    if (displayInitReport->InitialApplicationOutputSent)
                                                        displayAnswerReport = &worker.RunDiagnosticSidecarAvcAnswerReceive(
                                                            30000, cancelEvent);
                                                    if (runDisplayMedia && displayAnswerReport &&
                                                        displayAnswerReport->AnswerParseResult == S_OK)
                                                    {
                                                        const auto& prepared = worker.PrepareAvcMediaTransport(
                                                            observedPacketizer, observedRtpClearPrefixLength);
                                                        std::lock_guard<std::mutex> lock(g_ncmWatchOutputMutex);
                                                        std::wprintf(L"NCM worker parent %ls: media_transport_prepared=%ls prepare_hresult=0x%08lX sidecar_admitted=false video_verified=false.\n",
                                                            L"[redacted]",
                                                            prepared.MediaTransportPrepared ? L"true" : L"false",
                                                            static_cast<unsigned long>(prepared.Result));
                                                        std::fflush(stdout);
                                                        if (prepared.MediaTransportPrepared)
                                                        {
                                                            OpenSidecar::NativeSidecarAvcIpcPumpStats mediaStats{};
                                                            const HRESULT bridge = worker.RunPreparedAvcInputBridge(
                                                                &mediaStats, cancelEvent);
                                                            std::wprintf(L"NCM worker parent %ls: avc_input_bridge_hresult=0x%08lX access_units=%llu bytes=%llu packets=%llu last_write_error=%lu sidecar_admitted=false video_verified=false.\n",
                                                                L"[redacted]",
                                                                static_cast<unsigned long>(bridge),
                                                                static_cast<unsigned long long>(mediaStats.AccessUnitsSent),
                                                                static_cast<unsigned long long>(mediaStats.BytesSent),
                                                                static_cast<unsigned long long>(worker.AvcMediaPacketsWritten()),
                                                                static_cast<unsigned long>(worker.AvcMediaLastWriteError()));
                                                            std::fflush(stdout);
                                                        }
                                                    }
                                                }
                                            }
                                            else if (runRelayOpen && (relayOpenReport->Status ==
                                                    OpenSidecar::NativeSidecarRelayOpenReport::Result::PacketReceived ||
                                                relayOpenReport->Status ==
                                                    OpenSidecar::NativeSidecarRelayOpenReport::Result::TimedOut))
                                                relayReceiveReport = &worker.RunDiagnosticSidecarRelayReceive(
                                                    30000, cancelEvent);
                                        }
                        if (routeReady && runSessionPump)
                                        {
                                            for (;;)
                                            {
                                                const auto& pump = worker.RunEstablishedSessionPump(
                                                    300000, cancelEvent);
                                                const bool pumpTimedOut = pump.Status ==
                                                    OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::TimedOut;
                                                if (!pumpTimedOut)
                                                {
                                                    if (pump.Status ==
                                                        OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Cancelled)
                                                        sessionPumpExitCode = ERROR_CANCELLED;
                                                    else if (pump.Status !=
                                                        OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Stopped)
                                                        sessionPumpExitCode = pump.Win32Error != ERROR_SUCCESS
                                                            ? pump.Win32Error : ERROR_GEN_FAILURE;
                                                    else
                                                        sessionPumpExitCode = ERROR_SUCCESS;
                                                    sessionPumpCompleted = true;
                                                }
                                                {
                                                    std::lock_guard<std::mutex> lock(g_ncmWatchOutputMutex);
                                                    std::wprintf(L"NCM worker parent %ls: established_session_pump_result=%u win32=%lu input=%llu output=%llu system_info_responses=%llu sidecar_admitted=false media_ready=false.\n",
                                                        L"[redacted]",
                                                        static_cast<unsigned>(pump.Status),
                                                        static_cast<unsigned long>(pump.Win32Error),
                                                        static_cast<unsigned long long>(pump.InputTransferCount),
                                                        static_cast<unsigned long long>(pump.OutputNtbCount),
                                                        static_cast<unsigned long long>(pump.SessionAHandledRapportRequests +
                                                            pump.SessionBHandledRapportRequests));
                                                    for (size_t eventIndex = 0;
                                                        eventIndex < pump.PendingEventSummaryCount; ++eventIndex)
                                                    {
                                                        const auto& summary = pump.PendingEventSummaries[eventIndex];
                                                        std::wprintf(L"NCM worker: pending_rapport_event session=%ls category=%ls frame_tag=0x%02X body_kind=%u root_collection_count=%lu.\n",
                                                            summary.SessionIndex == 0 ? L"companion" : L"rdlink",
                                                            summary.IsSidecarEvent ? L"sidecar" : L"other",
                                                            static_cast<unsigned>(summary.FrameTag),
                                                            static_cast<unsigned>(summary.BodyKind),
                                                            static_cast<unsigned long>(summary.RootCollectionCount));
                                                    }
                                                    if (pump.PendingEventSummaryOverflowCount != 0)
                                                        std::wprintf(L"NCM worker: pending_rapport_event_summaries_truncated=%llu.\n",
                                                            static_cast<unsigned long long>(pump.PendingEventSummaryOverflowCount));
                                                    std::fflush(stdout);
                                                }
                                                if (pumpTimedOut) continue;
                                                break;
                                            }
                                        }
                    }
                    else if (!runRoute && runAdmission && preflight.Succeeded)
                    {
                        report = &worker.RunAutomaticCompanionAdmission(120000, cancelEvent);
                    }

                    DWORD exitCode = (runRoute ? routeReady : report->Succeeded) ? ERROR_SUCCESS :
                        (routeSetupError != ERROR_SUCCESS ? routeSetupError :
                            (report->Win32Error != ERROR_SUCCESS ? report->Win32Error : ERROR_GEN_FAILURE));
                    if (sessionPumpCompleted) exitCode = sessionPumpExitCode;
                    if (runRelayOpen && relayOpenReport)
                    {
                        switch (relayOpenReport->Status)
                        {
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::PacketReceived:
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated:
                            exitCode = ERROR_SUCCESS;
                            break;
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::PeerClosed:
                            exitCode = ERROR_CONNECTION_ABORTED;
                            break;
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::TimedOut:
                            exitCode = WAIT_TIMEOUT;
                            break;
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::IoFailure:
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::ProtocolFailure:
                        case OpenSidecar::NativeSidecarRelayOpenReport::Result::Cancelled:
                            exitCode = relayOpenReport->Win32Error != ERROR_SUCCESS
                                ? relayOpenReport->Win32Error : ERROR_GEN_FAILURE;
                            break;
                        }
                    }
                    if (runDisplayServiceRequest && displayServiceRequestReport)
                    {
                        if (displayServiceRequestReport->IsRequestAccepted())
                            exitCode = ERROR_SUCCESS;
                        else if (displayServiceRequestReport->Pump.Win32Error != ERROR_SUCCESS)
                            exitCode = displayServiceRequestReport->Pump.Win32Error;
                        else
                            exitCode = ERROR_GEN_FAILURE;
                    }
                    if (runDisplayInit)
                    {
                        if (!displayServiceRequestReport ||
                            !displayServiceRequestReport->IsRequestAccepted())
                            exitCode = displayServiceRequestReport &&
                                displayServiceRequestReport->Pump.Win32Error != ERROR_SUCCESS
                                ? displayServiceRequestReport->Pump.Win32Error : ERROR_GEN_FAILURE;
                        else if (!displayInitReport)
                            exitCode = ERROR_INVALID_STATE;
                        else if (!displayInitReport->InitialApplicationOutputSent)
                            exitCode = displayInitReport->Win32Error != ERROR_SUCCESS
                                ? displayInitReport->Win32Error : ERROR_GEN_FAILURE;
                        else if (!displayAnswerReport ||
                            displayAnswerReport->AnswerParseResult != S_OK)
                            exitCode = displayAnswerReport &&
                                displayAnswerReport->Pump.Win32Error != ERROR_SUCCESS
                                ? displayAnswerReport->Pump.Win32Error : ERROR_INVALID_DATA;
                        else
                            exitCode = ERROR_SUCCESS;
                    }
                    {
                        std::lock_guard<std::mutex> lock(g_ncmWatchOutputMutex);
                        std::wprintf(
                            L"NCM worker parent %ls: attempt=%u stage=%ls last_stage=%ls result=0x%08lX Win32=%lu channel_open=%ls.\n",
                            L"[redacted]", attempt,
                            NativeSidecarWorkerStageName(report->CurrentStage),
                            NativeSidecarWorkerStageName(report->LastStage),
                            static_cast<unsigned long>(report->Result),
                            static_cast<unsigned long>(report->Win32Error),
                            report->ChannelOpen ? L"true" : L"false");
                        if (runRoute)
                            std::wprintf(L"NCM worker parent %ls: authenticated_route_ready=%ls media_ready=false route_setup_error=%lu.\n",
                                L"[redacted]", routeReady ? L"true" : L"false",
                                static_cast<unsigned long>(routeSetupError));
                        if (relayOpenReport)
                        {
                            uint8_t packetType = 0;
                            const bool hasPacketType = SUCCEEDED(OpenSidecar::ReadSidecarRelayPacketType(
                                relayOpenReport->Packet.Header, packetType));
                            const wchar_t* resultName = L"protocol_failure";
                            switch (relayOpenReport->Status)
                            {
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::PacketReceived:
                                resultName = L"packet_received"; break;
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated:
                                resultName = L"open_response_correlated"; break;
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::PeerClosed:
                                resultName = L"peer_closed"; break;
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::TimedOut:
                                resultName = L"timed_out"; break;
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::IoFailure:
                                resultName = L"io_failure"; break;
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::Cancelled:
                                resultName = L"cancelled"; break;
                            case OpenSidecar::NativeSidecarRelayOpenReport::Result::ProtocolFailure:
                                resultName = L"protocol_failure"; break;
                            }
                            std::wprintf(L"NCM worker parent %ls: sidecar_relay_open_result=%ls win32=%lu packet_type=%u channel_matched=%ls peer_error_code_present=%ls peer_error_code_raw_u64=%llu; admission=false media_ready=false.\n",
                                L"[redacted]", resultName,
                                static_cast<unsigned long>(relayOpenReport->Win32Error),
                                hasPacketType ? packetType : 0,
                                relayOpenReport->RelayChannelMatched ? L"true" : L"false",
                                relayOpenReport->HasPeerErrorCode ? L"true" : L"false",
                                static_cast<unsigned long long>(relayOpenReport->PeerErrorCode));
                        }
                        if (displayServiceRequestReport)
                        {
                            std::wprintf(L"NCM worker parent %ls: sidecar_display_service_request_sent=%ls request_id=%lu correlated_accept=%ls request_accepted=%ls pump_result=%u win32=%lu; admission=false media_ready=false.\n",
                                L"[redacted]",
                                displayServiceRequestReport->RequestSent ? L"true" : L"false",
                                static_cast<unsigned long>(displayServiceRequestReport->RequestId),
                                displayServiceRequestReport->CorrelatedAcceptReceived ? L"true" : L"false",
                                displayServiceRequestReport->IsRequestAccepted() ? L"true" : L"false",
                                static_cast<unsigned>(displayServiceRequestReport->Pump.Status),
                                static_cast<unsigned long>(displayServiceRequestReport->Pump.Win32Error));
                        }
                        if (displayInitReport)
                            std::wprintf(L"NCM worker parent %ls: sidecar_display_init_output_prepared=%ls output_sent=%ls pump_result=%u win32=%lu; admission=false media_ready=false.\n",
                                L"[redacted]",
                                displayInitReport->InitialApplicationOutputPrepared ? L"true" : L"false",
                                displayInitReport->InitialApplicationOutputSent ? L"true" : L"false",
                                static_cast<unsigned>(displayInitReport->Status),
                                static_cast<unsigned long>(displayInitReport->Win32Error));
                        if (displayAnswerReport)
                            std::wprintf(L"NCM worker parent %ls: sidecar_display_answer_parsed=%ls request_id=%lu peer_transfer_id=%lu answer_version_length=%zu pump_result=%u win32=%lu; admission=false media_ready=false.\n",
                                L"[redacted]",
                                displayAnswerReport->AnswerParseResult == S_OK ? L"true" : L"false",
                                static_cast<unsigned long>(displayAnswerReport->ParsedAnswer.RequestId),
                                static_cast<unsigned long>(displayAnswerReport->ParsedAnswer.TransferId),
                                displayAnswerReport->ParsedAnswer.Payload.Version.size(),
                                static_cast<unsigned>(displayAnswerReport->Pump.Status),
                                static_cast<unsigned long>(displayAnswerReport->Pump.Win32Error));
                        if (relayReceiveReport)
                        {
                            const auto& receive = *relayReceiveReport;
                            const auto& pump = receive.Pump;
                            const wchar_t* resultName = L"protocol_failure";
                            switch (pump.Status)
                            {
                            case OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Stopped:
                                resultName = L"completed"; break;
                            case OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::TimedOut:
                                resultName = L"timed_out"; break;
                            case OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::IoFailure:
                                resultName = L"io_failure"; break;
                            case OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure:
                                resultName = L"protocol_failure"; break;
                            case OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Cancelled:
                                resultName = L"cancelled"; break;
                            }
                            std::wprintf(L"NCM worker parent %ls: sidecar_relay_receive_result=%ls win32=%lu channel=%lu packets_type3=%llu packets_type4=%llu packets_type7=%llu type7_payload_bytes=%llu peer_close_packets=%llu peer_close_error_code_present=%ls peer_close_error_code_raw_u64=%llu transfer_messages=%llu incomplete_messages=%llu completed_groups=%llu wrong_channel_events_retained=%llu uncorrelated_relay_events_retained=%llu other_rapport_events_retained=%llu; admission=false media_ready=false.\n",
                                L"[redacted]", resultName,
                                static_cast<unsigned long>(pump.Win32Error),
                                static_cast<unsigned long>(receive.ExpectedChannel),
                                static_cast<unsigned long long>(receive.PacketTypeCounts[3]),
                                static_cast<unsigned long long>(receive.PacketTypeCounts[4]),
                                static_cast<unsigned long long>(receive.PacketTypeCounts[7]),
                                static_cast<unsigned long long>(receive.MatchingType7PayloadBytes),
                                static_cast<unsigned long long>(receive.PeerClosePacketCount),
                                receive.PeerCloseErrorCodePresent ? L"true" : L"false",
                                static_cast<unsigned long long>(receive.PeerCloseErrorCodeRaw),
                                static_cast<unsigned long long>(receive.TransferMessagesAccepted),
                                static_cast<unsigned long long>(receive.IncompleteTransferMessages),
                                static_cast<unsigned long long>(receive.CompletedGroupCount),
                                static_cast<unsigned long long>(receive.WrongChannelEventsRetained),
                                static_cast<unsigned long long>(receive.UncorrelatedRelayEventsRetained),
                                static_cast<unsigned long long>(receive.OtherRapportEventsRetained));
                            for (const auto& group : receive.CompletedGroups)
                            {
                                std::wprintf(L"NCM worker parent %ls: sidecar_relay_transfer request_id=%lu transfer_id=%lu initial_message_type=%lu item_count=%llu.\n",
                                    L"[redacted]",
                                    static_cast<unsigned long>(group.RequestId),
                                    static_cast<unsigned long>(group.TransferId),
                                    static_cast<unsigned long>(group.InitialMessageType),
                                    static_cast<unsigned long long>(group.Items.size()));
                                for (const auto& item : group.Items)
                                    std::wprintf(L"NCM worker parent %ls: sidecar_relay_item item_id=%lu type=%hs length=%llu.\n",
                                        L"[redacted]",
                                        static_cast<unsigned long>(item.ItemId), item.Type.c_str(),
                                        static_cast<unsigned long long>(item.Length));
                            }
                        }
                        std::fflush(stdout);
                    }
                    const bool retry = runRoute && !runDisplayInit && exitCode != ERROR_SUCCESS &&
                        report->CurrentStage != OpenSidecar::NativeSidecarDeviceWorker::Stage::Cancelled &&
                        routeSetupError == ERROR_SUCCESS &&
                        OpenSidecar::IsRetryableNativeSidecarRouteWatchFailure(
                            report->LastStage, report->Win32Error);
                    if (!retry)
                        return exitCode;

                    const DWORD backoffMs =
                        OpenSidecar::NativeSidecarRouteWatchBackoffMs(attempt);
                    workerStorage.reset();
                    const DWORD wait = WaitForSingleObject(cancelEvent, backoffMs);
                    if (wait == WAIT_OBJECT_0) return ERROR_CANCELLED;
                    if (wait == WAIT_FAILED) return GetLastError();
                    attempt = OpenSidecar::NextNativeSidecarRouteWatchAttempt(attempt);
                }
            });
        if (FAILED(started))
        {
            std::fwprintf(stderr, L"Could not start NCM device watch (HRESULT 0x%08lX, Win32 error %lu).\n",
                static_cast<unsigned long>(started),
                static_cast<unsigned long>(HRESULT_FACILITY(started) == FACILITY_WIN32
                    ? HRESULT_CODE(started) : ERROR_GEN_FAILURE));
            SetConsoleCtrlHandler(NcmWatchConsoleHandler, FALSE);
            g_ncmWatchStopEvent.store(nullptr, std::memory_order_release);
            CloseHandle(stopEvent);
            return HRESULT_FACILITY(started) == FACILITY_WIN32
                ? HRESULT_CODE(started) : ERROR_GEN_FAILURE;
        }

        std::wprintf(runDisplayInit
            ? L"Watching for Apple NCM MI_04/MI_05. This one-shot opt-in mode uses the observed Sidecar display-init profile, waits for the correlated Display service accept, sends one init transfer, and waits for its correlated AVC answer. A parsed answer does not prove admission or video. Press Ctrl+C to stop.\n"
            : runRelayOpen
            ? L"Watching for Apple NCM MI_04/MI_05. Relay-open diagnostic mode performs discovery, Companion admission, Rapport control, and authenticated RDLink route negotiation, then sends one SidecarRelay display-open event, waits up to 30 seconds for its first packet, and collects same-channel type-7 transfer metadata for up to 30 more seconds. It sends no SidecarCore init or media data. Press Ctrl+C to stop.\n"
            : runSessionPump
            ? L"Watching for Apple NCM MI_04/MI_05. This opt-in mode establishes the authenticated route, then services its Companion and RDLink Rapport sessions until detach or failure. It answers only validated _systemInfo requests and does not start SidecarCore transfer or media. Press Ctrl+C to stop.\n"
            : runRoute
            ? L"Watching for Apple NCM MI_04/MI_05. Route mode uses the supplied NWPath stream profile, performs discovery, Companion admission, Rapport control, and authenticated RDLink route negotiation. It never starts media. Press Ctrl+C to stop.\n"
            : runAdmission
            ? L"Watching for the Apple NCM MI_04/MI_05 pair. If it appears, this opt-in mode opens the exact pair, performs NCM setup, IPv6 DAD, and Companion Link admission for up to 120 seconds. It does not start Sidecar media. Press Ctrl+C to stop.\n"
            : L"Watching for the Apple NCM MI_04/MI_05 pair. If it appears, this mode opens that exact pair and performs NCM setup, then reports the stage and errors. Press Ctrl+C to stop.\n");
        std::fflush(stdout);
        std::wstring previousStatus;
        while (WaitForSingleObject(stopEvent, 1000) == WAIT_TIMEOUT)
        {
            OpenSidecar::NativeSidecarDeviceHost::Status status{};
            host.Query(status);
            std::wstring currentStatus;
            if (status.Devices.empty())
            {
                currentStatus = status.RegisteredNcmGuidPathInventoryComplete
                    ? L"No present Apple interface path is registered for the OpenSidecar NCM GUID."
                    : L"Apple NCM interface-path inventory is unavailable.";
            }
            else
            {
                unsigned long ordinal = 0;
                for (const auto& item : status.Devices)
                {
                    ++ordinal;
                    const auto& device = item.second;
                    wchar_t line[512]{};
                    swprintf_s(line, L"Apple attachment %lu: registered_path_snapshot=%ls non_atomic_ncm_guid_inventory=%ls mi02_guid_path=%ls mi03_guid_path=%ls pair23_guid_path_candidate=%ls mi04_guid_path=%ls mi05_guid_path=%ls pair45_guid_path_candidate=%ls discovery_attempted=%ls generation=%llu discovery_error=%lu worker_start_error=%lu worker=%ls worker_exit=%lu.",
                        ordinal,
                        status.RegisteredNcmGuidPathInventoryComplete
                            ? L"complete" : L"last_successful_stale",
                        status.RegisteredNcmGuidPathInventoryComplete ? L"complete" : L"unavailable",
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (device.Mi02GuidPathPresent ? L"present" : L"absent"),
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (device.Mi03GuidPathPresent ? L"present" : L"absent"),
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (OpenSidecar::NativeSidecarDeviceHost::HasMi02AndMi03GuidPathCandidates(
                                device.Mi02GuidPathPresent, device.Mi03GuidPathPresent)
                                ? L"candidate_only" : L"not_observed"),
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (device.Mi04GuidPathPresent ? L"present" : L"absent"),
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (device.Mi05GuidPathPresent ? L"present" : L"absent"),
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (device.CompletePairPresent ? L"candidate_only" : L"not_observed"),
                        !status.RegisteredNcmGuidPathInventoryComplete ? L"unavailable" :
                            (device.DiscoveryAttempted ? L"true" : L"false"),
                        static_cast<unsigned long long>(device.GenerationNumber),
                        static_cast<unsigned long>(device.DiscoveryError),
                        static_cast<unsigned long>(device.WorkerStartError),
                        device.WorkerRunning ? L"running" : (device.WorkerCompleted ? L"completed" : L"not_started"),
                        static_cast<unsigned long>(device.WorkerExitCode));
                    if (!currentStatus.empty()) currentStatus += L"\n";
                    currentStatus += line;

                    if (status.RegisteredNcmGuidPathInventoryComplete &&
                        device.CandidateInventory.Complete)
                    {
                        wchar_t inventoryLine[192]{};
                        swprintf_s(inventoryLine,
                            L"  NCM descriptor inventory: functions=%zu selection_attempted=%ls.",
                            device.CandidateInventory.Functions.size(),
                            device.CandidateInventory.SelectionAttempted ? L"true" : L"false");
                        currentStatus += L"\n";
                        currentStatus += inventoryLine;
                        size_t functionOrdinal = 0;
                        for (const auto& function : device.CandidateInventory.Functions)
                        {
                            const wchar_t* joinStatus = L"unknown";
                            switch (function.JoinStatus)
                            {
                            case OpenSidecar::WinUsbNcmCandidateJoinStatus::NoFunctionPathMatch:
                                joinStatus = L"no_function_path_match"; break;
                            case OpenSidecar::WinUsbNcmCandidateJoinStatus::IncompletePathMatch:
                                joinStatus = L"incomplete_path_match"; break;
                            case OpenSidecar::WinUsbNcmCandidateJoinStatus::AmbiguousPathMatch:
                                joinStatus = L"ambiguous_path_match"; break;
                            case OpenSidecar::WinUsbNcmCandidateJoinStatus::DescriptorInterfaceOverlap:
                                joinStatus = L"descriptor_interface_overlap"; break;
                            case OpenSidecar::WinUsbNcmCandidateJoinStatus::ExactlyOnePathPerInterface:
                                joinStatus = L"exactly_one_path_per_interface"; break;
                            }
                            wchar_t functionLine[320]{};
                            swprintf_s(functionLine,
                            L"    function%zu config=%u control=%u data=%u capabilities=%u version=0x%04x max_segment=%u control_paths=%u data_paths=%u join=%ls.",
                                ++functionOrdinal,
                                static_cast<unsigned>(function.DescriptorMetadata.configurationValue),
                                static_cast<unsigned>(function.DescriptorMetadata.controlInterfaceNumber),
                                static_cast<unsigned>(function.DescriptorMetadata.dataInterfaceNumber),
                                static_cast<unsigned>(function.DescriptorMetadata.ncmCapabilities),
                                static_cast<unsigned>(function.DescriptorMetadata.ncmVersion),
                                static_cast<unsigned>(function.DescriptorMetadata.ethernetMaxSegment),
                                function.ControlPathMatchCount,
                                function.DataPathMatchCount,
                                joinStatus);
                            currentStatus += L"\n";
                            currentStatus += functionLine;
                        }
                    }
                }
            }
            if (status.LastScanError != ERROR_SUCCESS)
            {
                wchar_t line[128]{};
                swprintf_s(line, L"Device reconciliation error: Win32 %lu.",
                    static_cast<unsigned long>(status.LastScanError));
                if (!currentStatus.empty()) currentStatus += L"\n";
                currentStatus += line;
            }
            if (currentStatus != previousStatus)
            {
                std::lock_guard<std::mutex> lock(g_ncmWatchOutputMutex);
                std::wprintf(L"%ls\n", currentStatus.c_str());
                std::fflush(stdout);
                previousStatus = std::move(currentStatus);
            }
        }

        std::wprintf(L"Stopping NCM watch and joining device workers...\n");
        std::fflush(stdout);
        host.Stop();
        SetConsoleCtrlHandler(NcmWatchConsoleHandler, FALSE);
        g_ncmWatchStopEvent.store(nullptr, std::memory_order_release);
        CloseHandle(stopEvent);
        std::wprintf(L"NCM watch stopped.\n");
        return ERROR_SUCCESS;
    }

    bool ResolveUniqueOpenSidecarInputTarget(RECT& target, DWORD& error)
    {
        target = {};
        error = ERROR_SUCCESS;
        std::wstring deviceName;
        for (DWORD index = 0;; ++index)
        {
            DISPLAY_DEVICEW display{};
            display.cb = sizeof(display);
            if (!EnumDisplayDevicesW(nullptr, index, &display, 0)) break;
            if (!wcsstr(display.DeviceString, L"OpenSidecar") ||
                !(display.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) ||
                (display.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE))
                continue;
            if (!deviceName.empty())
            {
                error = ERROR_DUP_NAME;
                return false;
            }
            deviceName = display.DeviceName;
        }
        if (error != ERROR_SUCCESS) return false;
        if (deviceName.empty())
        {
            error = ERROR_NOT_FOUND;
            return false;
        }

        DEVMODEW mode{};
        mode.dmSize = sizeof(mode);
        if (!EnumDisplaySettingsW(deviceName.c_str(), ENUM_CURRENT_SETTINGS, &mode))
        {
            error = GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return false;
        }
        return OpenSidecar::BuildNativeSidecarInputTargetBounds(
            mode.dmPosition.x, mode.dmPosition.y, mode.dmPelsWidth,
            mode.dmPelsHeight, mode.dmDisplayOrientation, target, error);
    }

    std::string FormatDnsSdAddress(const std::array<uint8_t, 16>& address,
        uint8_t addressLength)
    {
        char text[40]{};
        if (addressLength == 4)
        {
            std::snprintf(text, sizeof(text), "%u.%u.%u.%u",
                static_cast<unsigned>(address[0]), static_cast<unsigned>(address[1]),
                static_cast<unsigned>(address[2]), static_cast<unsigned>(address[3]));
            return text;
        }
        if (addressLength == 16)
        {
            std::snprintf(text, sizeof(text),
                "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                static_cast<unsigned>(address[0]), static_cast<unsigned>(address[1]),
                static_cast<unsigned>(address[2]), static_cast<unsigned>(address[3]),
                static_cast<unsigned>(address[4]), static_cast<unsigned>(address[5]),
                static_cast<unsigned>(address[6]), static_cast<unsigned>(address[7]),
                static_cast<unsigned>(address[8]), static_cast<unsigned>(address[9]),
                static_cast<unsigned>(address[10]), static_cast<unsigned>(address[11]),
                static_cast<unsigned>(address[12]), static_cast<unsigned>(address[13]),
                static_cast<unsigned>(address[14]), static_cast<unsigned>(address[15]));
            return text;
        }
        return {};
    }

    bool HasUniqueNcmRdLinkCandidate(
        const OpenSidecar::NativeNcmDiscoveryReport& discovery,
        const OpenSidecar::DnsSdEndpoint*& selected)
    {
        selected = nullptr;
        for (const auto& endpoint : discovery.Candidates)
        {
            if (endpoint.Service != "_rdlink._tcp.local.") continue;
            if (selected) return false;
            selected = &endpoint;
        }
        if (!selected || selected->Instance.empty() || selected->Target.empty() ||
            selected->Port == 0 || selected->Port != discovery.RdLinkPort ||
            !discovery.RdLinkNeighborResolved) return false;
        const auto versionCount = std::count_if(selected->TextProperties.begin(),
            selected->TextProperties.end(), [](const auto& item) { return item.first == "rpVr"; });
        const auto authTagCount = std::count_if(selected->TextProperties.begin(),
            selected->TextProperties.end(), [](const auto& item) { return item.first == "rpAD"; });
        if (versionCount != 1 || authTagCount != 1) return false;
        const auto version = std::find_if(selected->TextProperties.begin(),
            selected->TextProperties.end(), [](const auto& item) { return item.first == "rpVr"; });
        const auto authTag = std::find_if(selected->TextProperties.begin(),
            selected->TextProperties.end(), [](const auto& item) { return item.first == "rpAD"; });
        if (version->second.empty() || version->second.size() > 64 ||
            authTag->second.size() != 12 || !std::all_of(authTag->second.begin(),
                authTag->second.end(), [](char c) {
                    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
                })) return false;
        std::array<uint8_t, 16> routeAddress{};
        bool fromResponseSource = false;
        return OpenSidecar::SelectNcmIpv6LinkLocalTarget(
                *selected, routeAddress, fromResponseSource) &&
            routeAddress == discovery.RdLinkPeerAddress;
    }

    using DnsSdTxtValueShape = OpenSidecar::DnsSdTxtValueShapeSummary;

    DnsSdTxtValueShape SummarizeDnsSdTxtValueShape(
        const OpenSidecar::DnsSdEndpoint* endpoint, std::string_view key)
    {
        DnsSdTxtValueShape result{};
        if (!endpoint) return result;
        for (const auto& property : endpoint->TextValueShapes)
        {
            if (property.Key != key) continue;
            const size_t length = property.ValueLength;
            if (result.Count == 0)
                result.MinimumLength = result.MaximumLength = length;
            else
            {
                result.MinimumLength = (std::min)(result.MinimumLength, length);
                result.MaximumLength = (std::max)(result.MaximumLength, length);
            }
            ++result.Count;
        }
        return result;
    }

    DnsSdTxtValueShape SummarizeAllDnsSdTxtValueShapes(
        const std::vector<OpenSidecar::DnsSdEndpoint>& endpoints, std::string_view key,
        std::string_view service = {})
    {
        return OpenSidecar::SummarizeDnsSdTxtValueShape(endpoints, key, service);
    }

    bool ParseSeconds(const wchar_t* value, DWORD& milliseconds)
    {
        if (!value || !*value) return false;
        wchar_t* end = nullptr;
        const unsigned long seconds = wcstoul(value, &end, 10);
        if (!end || *end || seconds < 3 || seconds > 30) return false;
        milliseconds = static_cast<DWORD>(seconds * 1000);
        return true;
    }

    bool ParseVerifySeconds(const wchar_t* value, DWORD& milliseconds)
    {
        if (!value || !*value) return false;
        wchar_t* end = nullptr;
        const unsigned long seconds = wcstoul(value, &end, 10);
        if (!end || *end || seconds < 5 || seconds > 30) return false;
        milliseconds = static_cast<DWORD>(seconds * 1000);
        return true;
    }

    bool ParsePairSetupSeconds(const wchar_t* value, DWORD& milliseconds)
    {
        if (!value || !*value) return false;
        wchar_t* end = nullptr;
        const unsigned long seconds = wcstoul(value, &end, 10);
        if (!end || *end || seconds < 5 || seconds > 300) return false;
        milliseconds = static_cast<DWORD>(seconds * 1000);
        return true;
    }

    bool ParseCompanionHostSeconds(const wchar_t* value, DWORD& milliseconds)
    {
        if (!value || !*value) return false;
        wchar_t* end = nullptr;
        const unsigned long seconds = wcstoul(value, &end, 10);
        if (!end || *end || seconds < 10 || seconds > 300) return false;
        milliseconds = static_cast<DWORD>(seconds * 1000);
        return true;
    }

    struct NwPathStreamProfile
    {
        std::string StreamId;
        uint32_t StreamFlags = 0;
        uint32_t TrafficFlags = 0;
        std::optional<std::string> ServiceType;
        std::optional<uint8_t> RtpPayloadType;
        std::optional<size_t> RtpMaxPacketSize;
        std::optional<uint32_t> RtpSsrc;
        std::optional<uint16_t> RtpInitialSequence;
        std::optional<uint32_t> RtpInitialRolloverCounter;
        std::optional<size_t> RtpClearPrefixLength;

        bool HasObservedRtpProfile() const noexcept
        {
            return RtpPayloadType && RtpMaxPacketSize && RtpSsrc &&
                RtpInitialSequence && RtpInitialRolloverCounter &&
                RtpClearPrefixLength;
        }
    };

    bool DecodeProfileBase64(const std::string& encoded, size_t maximumDecodedBytes,
        std::vector<uint8_t>& decoded)
    {
        decoded.clear();
        if (encoded.empty() || encoded.size() > MAXDWORD) return false;
        DWORD required = 0;
        if (!CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()),
                CRYPT_STRING_BASE64, nullptr, &required, nullptr, nullptr) ||
            required == 0 || required > maximumDecodedBytes)
            return false;
        try { decoded.resize(required); }
        catch (...) { return false; }
        DWORD actual = required;
        if (!CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()),
                CRYPT_STRING_BASE64, decoded.data(), &actual, nullptr, nullptr) ||
            actual != required)
        {
            SecureZeroMemory(decoded.data(), decoded.size());
            decoded.clear();
            return false;
        }
        return true;
    }

    bool LoadSidecarDisplayInitProfile(const std::wstring& path,
        OpenSidecar::SidecarDisplayInit& init, std::string& versionStorage,
        DWORD& error)
    {
        init = {};
        versionStorage.clear();
        error = ERROR_SUCCESS;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER length{};
        constexpr LONGLONG MaximumProfileBytes = 3 * 1024 * 1024;
        if (!GetFileInformationByHandle(file, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(file, &length) || length.QuadPart <= 0 ||
            length.QuadPart > MaximumProfileBytes)
        {
            error = ERROR_INVALID_DATA;
            CloseHandle(file);
            return false;
        }
        std::vector<char> bytes;
        try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; CloseHandle(file); return false; }
        DWORD read = 0;
        const BOOL readOk = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
        const DWORD readError = readOk ? ERROR_SUCCESS : GetLastError();
        CloseHandle(file);
        if (!readOk || read != bytes.size())
        {
            error = readError ? readError : ERROR_HANDLE_EOF;
            return false;
        }

        try
        {
            auto object = winrt::Windows::Data::Json::JsonObject::Parse(
                winrt::to_hstring(std::string(bytes.begin(), bytes.end())));
            using winrt::Windows::Data::Json::JsonValueType;
            if (object.Size() != 4 || !object.HasKey(L"version") ||
                !object.HasKey(L"avcOfferBase64") ||
                !object.HasKey(L"defaultsOpackBase64") ||
                !object.HasKey(L"sidecarVersion") ||
                object.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                object.GetNamedNumber(L"version") != 1.0 ||
                object.GetNamedValue(L"avcOfferBase64").ValueType() != JsonValueType::String ||
                object.GetNamedValue(L"defaultsOpackBase64").ValueType() != JsonValueType::String ||
                object.GetNamedValue(L"sidecarVersion").ValueType() != JsonValueType::String)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            const std::string encodedOffer = winrt::to_string(object.GetNamedString(L"avcOfferBase64"));
            const std::string encodedDefaults = winrt::to_string(object.GetNamedString(L"defaultsOpackBase64"));
            versionStorage = winrt::to_string(object.GetNamedString(L"sidecarVersion"));
            if (versionStorage.empty() || versionStorage.size() > 32 ||
                versionStorage.find('\0') != std::string::npos ||
                !DecodeProfileBase64(encodedOffer, 1024 * 1024, init.AvcOffer))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            OpenSidecar::SidecarAvcOfferBinaryPlistView offerView{};
            if (FAILED(OpenSidecar::ValidateSidecarAvcOfferBinaryPlist(
                    init.AvcOffer.data(), init.AvcOffer.size(), offerView)))
            {
                SecureZeroMemory(init.AvcOffer.data(), init.AvcOffer.size());
                init.AvcOffer.clear();
                error = ERROR_INVALID_DATA;
                return false;
            }

            std::vector<uint8_t> encodedDefaultsBytes;
            if (!DecodeProfileBase64(encodedDefaults, 256 * 1024, encodedDefaultsBytes))
            {
                SecureZeroMemory(init.AvcOffer.data(), init.AvcOffer.size());
                init.AvcOffer.clear();
                error = ERROR_INVALID_DATA;
                return false;
            }
            const HRESULT decoded = OpenSidecar::DecodeRapportOpack(
                encodedDefaultsBytes.data(), encodedDefaultsBytes.size(), init.Defaults);
            SecureZeroMemory(encodedDefaultsBytes.data(), encodedDefaultsBytes.size());
            if (FAILED(decoded))
            {
                SecureZeroMemory(init.AvcOffer.data(), init.AvcOffer.size());
                init.AvcOffer.clear();
                error = ERROR_INVALID_DATA;
                return false;
            }
            init.Version = versionStorage;
            OpenSidecar::RapportOpackValue body{};
            const HRESULT shape = OpenSidecar::BuildSidecarDisplayInitBody(init, body);
            OpenSidecar::SecureClearRapportOpackValue(body);
            if (FAILED(shape))
            {
                SecureZeroMemory(init.AvcOffer.data(), init.AvcOffer.size());
                init.AvcOffer.clear();
                OpenSidecar::SecureClearRapportOpackValue(init.Defaults);
                versionStorage.clear();
                init.Version = {};
                error = ERROR_INVALID_DATA;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...)
        {
            if (!init.AvcOffer.empty()) SecureZeroMemory(init.AvcOffer.data(), init.AvcOffer.size());
            OpenSidecar::SecureClearRapportOpackValue(init.Defaults);
            versionStorage.clear();
            init = {};
            error = ERROR_INVALID_DATA;
            return false;
        }
    }

    // The iPad's Sidecar bar (remote-display chrome with Disconnect/sidebar)
    // is requested through the Dinit `defaults` dictionary. The Mac sends
    // sidebarShown=false / showTouchbar=false, which keeps the desktop
    // full-screen. Expose it as a local preference so the bar can be enabled
    // or disabled per run: OPENSIDECAR_SIDECAR_BAR=show|hide (file fallback
    // artifacts\usb-debug\sidecar-bar-kind.txt).
    void ApplySidecarBarPreference(OpenSidecar::SidecarDisplayInit& init)
    {
        bool showBar = false;
        wchar_t kind[32]{};
        const DWORD kindLen = GetEnvironmentVariableW(
            L"OPENSIDECAR_SIDECAR_BAR", kind, static_cast<DWORD>(std::size(kind)));
        if (kindLen == 0 || kindLen >= std::size(kind))
        {
            FILE* file = nullptr;
            if (fopen_s(&file, "artifacts\\usb-debug\\sidecar-bar-kind.txt", "rb") == 0 && file)
            {
                char text[32]{};
                const size_t got = std::fread(text, 1, sizeof(text) - 1, file);
                std::fclose(file);
                size_t length = got;
                while (length && (text[length - 1] == '\r' || text[length - 1] == '\n' ||
                        text[length - 1] == ' ' || text[length - 1] == '\t'))
                    text[--length] = '\0';
                const std::string_view value(text, length);
                showBar = _stricmp(std::string(value).c_str(), "show") == 0 ||
                    _stricmp(std::string(value).c_str(), "true") == 0 ||
                    _stricmp(std::string(value).c_str(), "1") == 0;
            }
        }
        else
        {
            showBar = _wcsicmp(kind, L"show") == 0 || _wcsicmp(kind, L"true") == 0 ||
                wcscmp(kind, L"1") == 0;
        }
        try
        {
            OpenSidecar::SecureClearRapportOpackValue(init.Defaults);
            init.Defaults = OpenSidecar::RapportOpackValue::Map({
                { "doubleTapEnabled", OpenSidecar::RapportOpackValue::Bool(true) },
                { "recents", OpenSidecar::RapportOpackValue::List({}) },
                { "sidebarRight", OpenSidecar::RapportOpackValue::Bool(true) },
                { "showTouchbar", OpenSidecar::RapportOpackValue::Bool(false) },
                { "sidebarShown", OpenSidecar::RapportOpackValue::Bool(showBar) },
                { "touchBarTop", OpenSidecar::RapportOpackValue::Bool(true) },
                // Forward single-finger touches and the on-screen keyboard.
                // Without allowFingerTouches the iPad only sends gesture
                // (case 5/6) records and never the case-4 pointer report.
                { "allowFingerTouches", OpenSidecar::RapportOpackValue::Bool(true) },
                { "enableKeyboard", OpenSidecar::RapportOpackValue::Bool(true) },
            });
        }
        catch (...)
        {
            init.Defaults = OpenSidecar::RapportOpackValue::Map({});
        }
    }

    bool EncodeBase64ForProfileTest(const std::vector<uint8_t>& bytes,
        std::string& encoded)
    {
        encoded.clear();
        if (bytes.empty() || bytes.size() > MAXDWORD) return false;
        DWORD required = 0;
        constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
        if (!CryptBinaryToStringA(bytes.data(), static_cast<DWORD>(bytes.size()),
                flags, nullptr, &required) || required == 0)
            return false;
        std::vector<char> buffer;
        try { buffer.resize(required); }
        catch (...) { return false; }
        DWORD actual = required;
        if (!CryptBinaryToStringA(bytes.data(), static_cast<DWORD>(bytes.size()),
                flags, buffer.data(), &actual) || actual == 0 || actual > required)
            return false;
        if (buffer[actual - 1] == '\0') --actual;
        try { encoded.assign(buffer.data(), actual); }
        catch (...) { encoded.clear(); return false; }
        return !encoded.empty();
    }

    bool TestSidecarDisplayInitProfileLoader()
    {
        constexpr uint8_t mediaBlob[] = { 0x11, 0x22, 0x33 };
        constexpr uint8_t endpointInfo[] = { 0x44, 0x55 };
        constexpr char callId[] = "01234567-89ab-cdef-0123-456789abcdef";
        std::vector<uint8_t> offer;
        if (FAILED(OpenSidecar::BuildSidecarAvcOfferBinaryPlist(
                mediaBlob, sizeof(mediaBlob), callId, endpointInfo,
                sizeof(endpointInfo), offer)))
            return false;

        auto defaults = OpenSidecar::RapportOpackValue::Map({
            { "cipher", OpenSidecar::RapportOpackValue::UInt(7) },
            { "codec", OpenSidecar::RapportOpackValue::UInt(3) },
            { "llw", OpenSidecar::RapportOpackValue::Bool(true) },
            { "tiles", OpenSidecar::RapportOpackValue::UInt(4) },
        });
        std::vector<uint8_t> encodedDefaultsBytes;
        if (FAILED(OpenSidecar::EncodeRapportOpack(defaults, encodedDefaultsBytes)))
            return false;
        std::string encodedOffer, encodedDefaults;
        const bool encoded = EncodeBase64ForProfileTest(offer, encodedOffer) &&
            EncodeBase64ForProfileTest(encodedDefaultsBytes, encodedDefaults);
        SecureZeroMemory(encodedDefaultsBytes.data(), encodedDefaultsBytes.size());
        if (!encoded) return false;

        wchar_t tempDirectory[MAX_PATH + 1]{};
        wchar_t tempFile[MAX_PATH + 1]{};
        const DWORD tempLength = GetTempPathW(static_cast<DWORD>(std::size(tempDirectory)),
            tempDirectory);
        if (tempLength == 0 || tempLength >= std::size(tempDirectory) ||
            !GetTempFileNameW(tempDirectory, L"osc", 0, tempFile))
            return false;
        struct DeleteTempFile final
        {
            const wchar_t* Path;
            ~DeleteTempFile() { DeleteFileW(Path); }
        } deleteTemp{ tempFile };

        const std::string json = "{\"version\":1,\"avcOfferBase64\":\"" +
            encodedOffer + "\",\"defaultsOpackBase64\":\"" + encodedDefaults +
            "\",\"sidecarVersion\":\"14.8.9\"}";
        HANDLE file = CreateFileW(tempFile, GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        const BOOL writeOk = WriteFile(file, json.data(), static_cast<DWORD>(json.size()),
            &written, nullptr);
        CloseHandle(file);
        if (!writeOk || written != json.size()) return false;

        OpenSidecar::SidecarDisplayInit parsed{};
        std::string versionStorage;
        DWORD error = ERROR_SUCCESS;
        const bool loaded = LoadSidecarDisplayInitProfile(
            tempFile, parsed, versionStorage, error);
        const bool valid = loaded && error == ERROR_SUCCESS &&
            parsed.AvcOffer == offer && parsed.Version == "14.8.9" &&
            versionStorage == "14.8.9" && parsed.Defaults.Kind ==
                OpenSidecar::RapportOpackValue::Type::Dictionary &&
            parsed.Defaults.Dictionary.size() == 4;
        if (!parsed.AvcOffer.empty())
            SecureZeroMemory(parsed.AvcOffer.data(), parsed.AvcOffer.size());
        OpenSidecar::SecureClearRapportOpackValue(parsed.Defaults);
        return valid;
    }

    bool LoadNwPathStreamProfile(const std::wstring& path,
        NwPathStreamProfile& profile, DWORD& error)
    {
        profile = {};
        error = ERROR_SUCCESS;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER length{};
        if (!GetFileInformationByHandle(file, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(file, &length) || length.QuadPart <= 0 || length.QuadPart > 4096)
        {
            error = ERROR_INVALID_DATA;
            CloseHandle(file);
            return false;
        }
        std::vector<char> bytes;
        try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; CloseHandle(file); return false; }
        DWORD read = 0;
        const BOOL readOk = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
        const DWORD readError = readOk ? ERROR_SUCCESS : GetLastError();
        CloseHandle(file);
        if (!readOk || read != bytes.size())
        {
            error = readError ? readError : ERROR_HANDLE_EOF;
            return false;
        }
        try
        {
            auto object = winrt::Windows::Data::Json::JsonObject::Parse(
                winrt::to_hstring(std::string(bytes.begin(), bytes.end())));
            using winrt::Windows::Data::Json::JsonValueType;
            const bool hasService = object.HasKey(L"serviceType");
            const bool hasPayloadType = object.HasKey(L"rtpPayloadType");
            const bool hasMaxPacketSize = object.HasKey(L"rtpMaxPacketSize");
            const bool hasSsrc = object.HasKey(L"rtpSsrc");
            const bool hasInitialSequence = object.HasKey(L"rtpInitialSequence");
            const bool hasInitialRolloverCounter = object.HasKey(L"rtpInitialRolloverCounter");
            const bool hasClearPrefixLength = object.HasKey(L"rtpClearPrefixLength");
            const bool hasAnyRtp = hasPayloadType || hasMaxPacketSize || hasSsrc ||
                hasInitialSequence || hasInitialRolloverCounter || hasClearPrefixLength;
            const bool hasExtendedRtp = hasSsrc || hasInitialSequence ||
                hasInitialRolloverCounter || hasClearPrefixLength;
            const bool allRtp = hasPayloadType && hasMaxPacketSize && hasSsrc &&
                hasInitialSequence && hasInitialRolloverCounter && hasClearPrefixLength;
            if ((hasPayloadType != hasMaxPacketSize) ||
                (hasExtendedRtp && !allRtp) ||
                object.Size() != (4u + (hasService ? 1u : 0u) +
                    (hasPayloadType ? 2u : 0u) +
                    (allRtp ? 4u : 0u)) || !object.HasKey(L"version") ||
                !object.HasKey(L"streamID") || !object.HasKey(L"streamFlags") ||
                !object.HasKey(L"trafficFlags") ||
                object.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                object.GetNamedNumber(L"version") != 1.0 ||
                object.GetNamedValue(L"streamID").ValueType() != JsonValueType::String ||
                object.GetNamedValue(L"streamFlags").ValueType() != JsonValueType::Number ||
                object.GetNamedValue(L"trafficFlags").ValueType() != JsonValueType::Number ||
                (hasAnyRtp && (object.GetNamedValue(L"rtpPayloadType").ValueType() != JsonValueType::Number ||
                    object.GetNamedValue(L"rtpMaxPacketSize").ValueType() != JsonValueType::Number ||
                    (allRtp && (object.GetNamedValue(L"rtpSsrc").ValueType() != JsonValueType::Number ||
                        object.GetNamedValue(L"rtpInitialSequence").ValueType() != JsonValueType::Number ||
                        object.GetNamedValue(L"rtpInitialRolloverCounter").ValueType() != JsonValueType::Number ||
                        object.GetNamedValue(L"rtpClearPrefixLength").ValueType() != JsonValueType::Number)))) ||
                (hasService && object.GetNamedValue(L"serviceType").ValueType() != JsonValueType::String))
            { error = ERROR_INVALID_DATA; return false; }

            const auto readFlags = [&](const wchar_t* key, uint32_t& value)
            {
                const double number = object.GetNamedNumber(key);
                if (!std::isfinite(number) || std::floor(number) != number ||
                    number < 0.0 || number > static_cast<double>(UINT32_MAX)) return false;
                value = static_cast<uint32_t>(number);
                return true;
            };
            NwPathStreamProfile parsed{};
            parsed.StreamId = winrt::to_string(object.GetNamedString(L"streamID"));
            if (parsed.StreamId.empty() || parsed.StreamId.size() > 1024 ||
                std::any_of(parsed.StreamId.begin(), parsed.StreamId.end(),
                    [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; }) ||
                !readFlags(L"streamFlags", parsed.StreamFlags) ||
                !readFlags(L"trafficFlags", parsed.TrafficFlags))
            { error = ERROR_INVALID_DATA; return false; }
            if (hasService)
            {
                std::string service = winrt::to_string(object.GetNamedString(L"serviceType"));
                if (service.empty() || service.size() > 256 ||
                    std::any_of(service.begin(), service.end(),
                        [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; }))
                { error = ERROR_INVALID_DATA; return false; }
                parsed.ServiceType = std::move(service);
            }
            if (hasAnyRtp)
            {
                const double payloadType = object.GetNamedNumber(L"rtpPayloadType");
                const double packetSize = object.GetNamedNumber(L"rtpMaxPacketSize");
                if (!std::isfinite(payloadType) || std::floor(payloadType) != payloadType ||
                    payloadType < 0 || payloadType > 127 ||
                    !std::isfinite(packetSize) || std::floor(packetSize) != packetSize ||
                    packetSize < 64 || packetSize > 65507)
                { error = ERROR_INVALID_DATA; return false; }
                parsed.RtpPayloadType = static_cast<uint8_t>(payloadType);
                parsed.RtpMaxPacketSize = static_cast<size_t>(packetSize);
                if (allRtp)
                {
                    const double ssrc = object.GetNamedNumber(L"rtpSsrc");
                    const double initialSequence = object.GetNamedNumber(L"rtpInitialSequence");
                    const double initialRolloverCounter = object.GetNamedNumber(L"rtpInitialRolloverCounter");
                    const double clearPrefixLength = object.GetNamedNumber(L"rtpClearPrefixLength");
                    if (!std::isfinite(ssrc) || std::floor(ssrc) != ssrc ||
                        ssrc < 1 || ssrc > static_cast<double>(UINT32_MAX) ||
                        !std::isfinite(initialSequence) || std::floor(initialSequence) != initialSequence ||
                        initialSequence < 0 || initialSequence > UINT16_MAX ||
                        !std::isfinite(initialRolloverCounter) || std::floor(initialRolloverCounter) != initialRolloverCounter ||
                        initialRolloverCounter < 0 || initialRolloverCounter > static_cast<double>(UINT32_MAX) ||
                        !std::isfinite(clearPrefixLength) || std::floor(clearPrefixLength) != clearPrefixLength ||
                        clearPrefixLength < 0 || clearPrefixLength > 64)
                    { error = ERROR_INVALID_DATA; return false; }
                    parsed.RtpSsrc = static_cast<uint32_t>(ssrc);
                    parsed.RtpInitialSequence = static_cast<uint16_t>(initialSequence);
                    parsed.RtpInitialRolloverCounter = static_cast<uint32_t>(initialRolloverCounter);
                    parsed.RtpClearPrefixLength = static_cast<size_t>(clearPrefixLength);
                }
            }
            profile = std::move(parsed);
            return true;
        }
        catch (const winrt::hresult_error&) { error = ERROR_INVALID_DATA; }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; }
        profile = {};
        return false;
    }

    bool TestCompanionHostHomeKitProfileValidation()
    {
        // This checks that the JSON boundary accepts a complete explicit
        // identity and rejects partial or conflicting HomeKit inputs. It uses
        // synthetic public/test data and does not access device credentials.
        static constexpr char base[] = R"({"version":1,"rpMac":2,"deviceFlags":"0","statusFlags":"0","coreDeviceClass":true,"communal":false,"coreDeviceEnabled":true,"coreDevicePaired":true,"serverBonjourInfraPairing":true,"mediaControlEnabled":true,"touchEnabled":true,"rpHN":"010203040506"})";
        static constexpr char complete[] = R"({"version":1,"rpMac":2,"deviceFlags":"0","statusFlags":"0","coreDeviceClass":true,"communal":false,"coreDeviceEnabled":true,"coreDevicePaired":true,"serverBonjourInfraPairing":true,"mediaControlEnabled":true,"touchEnabled":true,"rpHN":"010203040506","homeKitLongTermPublicKey":"030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122","homeKitHostUniqueId":"0D0E0F101112"})";
        if (!OpenSidecar::IsValidRapportCompanionLinkHex(L"001122aAbBcC", 12) ||
            OpenSidecar::IsValidRapportCompanionLinkHex(L"synthetic-host", 12) ||
            OpenSidecar::IsValidRapportCompanionLinkHex(L"00112233445G", 12) ||
            OpenSidecar::IsValidRapportCompanionLinkHex(L"00112233445566", 12))
            return false;
        const auto writeProfile = [](const char* json, std::wstring& path) -> bool
        {
            wchar_t tempPath[MAX_PATH]{};
            wchar_t tempFile[MAX_PATH]{};
            if (!GetTempPathW(MAX_PATH, tempPath) ||
                !GetTempFileNameW(tempPath, L"osh", 0, tempFile)) return false;
            path = tempFile;
            HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
            if (file == INVALID_HANDLE_VALUE) return false;
            const DWORD length = static_cast<DWORD>(strlen(json));
            DWORD written = 0;
            const BOOL okay = WriteFile(file, json, length, &written, nullptr) && written == length;
            CloseHandle(file);
            return okay != FALSE;
        };
        std::wstring basePath, completePath;
        if (!writeProfile(base, basePath) || !writeProfile(complete, completePath))
        {
            if (!basePath.empty()) DeleteFileW(basePath.c_str());
            if (!completePath.empty()) DeleteFileW(completePath.c_str());
            return false;
        }
        OpenSidecar::RapportCompanionLinkTxtProfile profile{};
        DWORD error = ERROR_SUCCESS;
        const bool baseAccepted = OpenSidecar::HostConfig::LoadCompanionHostProfile(basePath, profile, error);
        const bool baseOkay = baseAccepted && !profile.HomeKitInputs;
        const std::string partial = std::string(base).substr(0, strlen(base) - 1) +
            R"(,"homeKitLongTermPublicKey":"030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122"})";
        std::wstring partialPath;
        const bool partialWritten = writeProfile(partial.c_str(), partialPath);
        const bool partialRejected = partialWritten &&
            !OpenSidecar::HostConfig::LoadCompanionHostProfile(partialPath, profile, error);
        const bool completeAccepted = OpenSidecar::HostConfig::LoadCompanionHostProfile(completePath, profile, error) &&
            profile.HomeKitInputs.has_value();
        OpenSidecar::RapportCompanionLinkAdvertisement advertisement{};
        const std::array<uint8_t, 16> testIrk{ 1 };
        bool homeKitTxtMatches = false;
        if (completeAccepted && SUCCEEDED(OpenSidecar::BuildRapportCompanionLinkAdvertisement(
                testIrk.data(), profile, advertisement)))
        {
            auto expectedInputs = *profile.HomeKitInputs;
            expectedInputs.BluetoothRotatingIdentifier = advertisement.Identity.RotatingIdentifier;
            expectedInputs.DiscoveryNonce = { 1, 2, 3, 4, 5, 6 };
            OpenSidecar::RapportHomeKitLinkTxtIdentity expected{};
            const auto hasTxt = [&advertisement](const wchar_t* key, const std::string& value)
            {
                return std::ranges::any_of(advertisement.TxtItems, [&](const auto& item)
                {
                    return item.first == key && item.second == std::wstring(value.begin(), value.end());
                });
            };
            homeKitTxtMatches = SUCCEEDED(OpenSidecar::BuildRapportHomeKitLinkTxtIdentity(expectedInputs, expected)) &&
                hasTxt(L"rpHA", expected.RpHa) && hasTxt(L"rpHI", expected.RpHi) &&
                hasTxt(L"rpBA", OpenSidecar::FormatRapportRotatingAddress(expectedInputs.BluetoothRotatingIdentifier));
        }
        const std::string conflict = std::string(complete).substr(0, strlen(complete) - 1) +
            R"(,"rpHA":"000000000000"})";
        std::wstring conflictPath;
        const bool conflictWritten = writeProfile(conflict.c_str(), conflictPath);
        const bool conflictRejected = conflictWritten &&
            !OpenSidecar::HostConfig::LoadCompanionHostProfile(conflictPath, profile, error);
        std::string malformedNonce(base);
        const auto nonceField = malformedNonce.find(R"(,"rpHN":"010203040506")");
        if (nonceField != std::string::npos)
            malformedNonce.replace(nonceField, strlen(R"(,"rpHN":"010203040506")"),
                R"(,"rpHN":"not-a-nonce")");
        std::wstring malformedNoncePath;
        const bool malformedNonceWritten = nonceField != std::string::npos &&
            writeProfile(malformedNonce.c_str(), malformedNoncePath);
        const bool malformedNonceRejected = malformedNonceWritten &&
            !OpenSidecar::HostConfig::LoadCompanionHostProfile(malformedNoncePath, profile, error);
        auto appendMalformedTxtField = [&writeProfile](const char* key, const char* value,
            std::string& json, std::wstring& path) -> bool
        {
            json = base;
            if (json.empty() || json.back() != '}') return false;
            json.pop_back();
            json += ",\"";
            json += key;
            json += "\":\"";
            json += value;
            json += "\"}";
            return writeProfile(json.c_str(), path);
        };
        std::string malformedHa, malformedHi;
        std::wstring malformedHaPath, malformedHiPath;
        const bool malformedHaWritten = appendMalformedTxtField(
            "rpHA", "not-an-auth-tag", malformedHa, malformedHaPath);
        const bool malformedHiWritten = appendMalformedTxtField(
            "rpHI", "not-a-host-id", malformedHi, malformedHiPath);
        const bool malformedHaRejected = malformedHaWritten &&
            !OpenSidecar::HostConfig::LoadCompanionHostProfile(malformedHaPath, profile, error);
        const bool malformedHiRejected = malformedHiWritten &&
            !OpenSidecar::HostConfig::LoadCompanionHostProfile(malformedHiPath, profile, error);

        static constexpr char validSelfInfo[] =
            R"({"name":"OpenSidecar Test","mac":"02:11:22:33:44:55","wifiMAC":"02-AA-BB-CC-DD-EE"})";
        static constexpr char invalidSelfInfo[] =
            R"({"name":"OpenSidecar Test","mac":"01:11:22:33:44:55"})";
        static constexpr char validCredentialTarget[] =
            R"({"version":1,"usb_binding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","instance_hash":"d05367db9466070b4ae052b6b95e02c99934875550f56e52b37198b40d97544f"})";
        static constexpr char wrongInstanceCredentialTarget[] =
            R"({"version":1,"usb_binding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","instance_hash":"0000000000000000000000000000000000000000000000000000000000000000"})";
        std::wstring validSelfInfoPath, invalidSelfInfoPath;
        const bool validSelfInfoWritten = writeProfile(validSelfInfo, validSelfInfoPath);
        const bool invalidSelfInfoWritten = writeProfile(invalidSelfInfo, invalidSelfInfoPath);
        std::wstring validTargetPath, wrongInstanceTargetPath;
        const bool validTargetWritten = writeProfile(validCredentialTarget, validTargetPath);
        const bool wrongInstanceTargetWritten = writeProfile(
            wrongInstanceCredentialTarget, wrongInstanceTargetPath);
        OpenSidecar::RapportOpackValue selfInfo{};
        const bool validSelfInfoAccepted = validSelfInfoWritten &&
            OpenSidecar::HostConfig::LoadPairingSelfInfo(validSelfInfoPath, selfInfo, error) &&
            selfInfo.Kind == OpenSidecar::RapportOpackValue::Type::Dictionary &&
            selfInfo.Dictionary.size() == 3;
        const bool invalidSelfInfoRejected = invalidSelfInfoWritten &&
            !OpenSidecar::HostConfig::LoadPairingSelfInfo(invalidSelfInfoPath, selfInfo, error);

        OpenSidecar::HostConfig::LoadedHostConfig loadedConfig{};
        const bool aggregateConfigAccepted = validTargetWritten && completeAccepted &&
            validSelfInfoAccepted && OpenSidecar::HostConfig::LoadHostConfigFiles(
                validTargetPath, completePath, validSelfInfoPath,
                L"host-config-test-instance", loadedConfig) &&
            loadedConfig.CredentialTargetLoaded && loadedConfig.ProfileLoaded &&
            loadedConfig.SelfInfoLoaded && loadedConfig.UsbBinding.size() == 64 &&
            loadedConfig.Profile.HomeKitInputs.has_value() &&
            loadedConfig.SelfInfo.Kind == OpenSidecar::RapportOpackValue::Type::Dictionary;

        OpenSidecar::HostConfig::LoadedHostConfig rejectedConfig{};
        const bool aggregateWrongInstanceRejected = wrongInstanceTargetWritten &&
            !OpenSidecar::HostConfig::LoadHostConfigFiles(wrongInstanceTargetPath,
                completePath, validSelfInfoPath, L"host-config-test-instance", rejectedConfig) &&
            !rejectedConfig.CredentialTargetLoaded && !rejectedConfig.ProfileLoaded &&
            !rejectedConfig.SelfInfoLoaded && rejectedConfig.Error == ERROR_DEVICE_NOT_CONNECTED;

        DeleteFileW(basePath.c_str());
        DeleteFileW(completePath.c_str());
        if (!partialPath.empty()) DeleteFileW(partialPath.c_str());
        if (!conflictPath.empty()) DeleteFileW(conflictPath.c_str());
        if (!malformedNoncePath.empty()) DeleteFileW(malformedNoncePath.c_str());
        if (!malformedHaPath.empty()) DeleteFileW(malformedHaPath.c_str());
        if (!malformedHiPath.empty()) DeleteFileW(malformedHiPath.c_str());
        if (!validSelfInfoPath.empty()) DeleteFileW(validSelfInfoPath.c_str());
        if (!invalidSelfInfoPath.empty()) DeleteFileW(invalidSelfInfoPath.c_str());
        if (!validTargetPath.empty()) DeleteFileW(validTargetPath.c_str());
        if (!wrongInstanceTargetPath.empty()) DeleteFileW(wrongInstanceTargetPath.c_str());
        return baseOkay && partialRejected && completeAccepted && homeKitTxtMatches && conflictRejected &&
            malformedNonceRejected && malformedHaRejected && malformedHiRejected &&
            validSelfInfoAccepted && invalidSelfInfoRejected && aggregateConfigAccepted &&
            aggregateWrongInstanceRejected;
    }

    bool ReadOperatorPassword(uint8_t passwordType, std::string& password)
    {
        password.clear();
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (input == INVALID_HANDLE_VALUE || output == INVALID_HANDLE_VALUE || !GetConsoleMode(input, &mode))
            return false;
        const wchar_t* prompt = passwordType == 10
            ? L"Enter the trusted Pair-Setup type-10 UUIDString secret (36 hex characters with hyphens): "
            : L"Enter the pairing code displayed on the iPad (4-8 digits): ";
        DWORD written = 0;
        const DWORD promptLength = static_cast<DWORD>(wcslen(prompt));
        if (!WriteConsoleW(output, prompt, promptLength, &written, nullptr) ||
            written != promptLength || !SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT)) return false;
        char buffer[64]{};
        DWORD received = 0;
        const BOOL readOk = ReadConsoleA(input, buffer, static_cast<DWORD>(sizeof(buffer) - 1), &received, nullptr);
        SetConsoleMode(input, mode);
        if (readOk)
        {
            while (received && (buffer[received - 1] == '\r' || buffer[received - 1] == '\n')) --received;
            bool valid = false;
            if (passwordType == 10 && received == 36)
            {
                valid = true;
                for (size_t index = 0; index < received; ++index)
                {
                    const unsigned char ch = static_cast<unsigned char>(buffer[index]);
                    const bool separator = index == 8 || index == 13 || index == 18 || index == 23;
                    const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                        (ch >= 'A' && ch <= 'F');
                    if ((separator && ch != '-') || (!separator && !hex))
                    {
                        valid = false;
                        break;
                    }
                }
            }
            else if (passwordType == 3 && received >= 4 && received <= 8)
            {
                valid = std::all_of(buffer, buffer + received,
                    [](unsigned char ch) { return ch >= '0' && ch <= '9'; });
            }
            if (valid) password.assign(buffer, buffer + received);
        }
        SecureZeroMemory(buffer, sizeof(buffer));
        WriteConsoleW(output, L"\r\n", 2, &written, nullptr);
        return !password.empty();
    }

    bool HasInteractiveOperatorConsole()
    {
        DWORD inputMode = 0, outputMode = 0;
        return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &inputMode) &&
            GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &outputMode);
    }

    bool CanonicalCredentialPath(const std::wstring& input, std::wstring& output,
        bool mustAlreadyExist)
    {
        output.clear();
        if (input.empty()) return false;
        std::vector<wchar_t> buffer(32768);
        const DWORD length = GetFullPathNameW(input.c_str(), static_cast<DWORD>(buffer.size()),
            buffer.data(), nullptr);
        if (!length || length >= buffer.size()) return false;
        output.assign(buffer.data(), length);
        std::replace(output.begin(), output.end(), L'/', L'\\');
        size_t rootLength = 0;
        if (output.size() >= 3 &&
            ((output[0] >= L'A' && output[0] <= L'Z') ||
             (output[0] >= L'a' && output[0] <= L'z')) &&
            output[1] == L':' && output[2] == L'\\') rootLength = 3;
        else if (output.size() >= 5 && output[0] == L'\\' && output[1] == L'\\' &&
            output[2] != L'?' && output[2] != L'.')
        {
            const size_t serverEnd = output.find(L'\\', 2);
            if (serverEnd == std::wstring::npos || serverEnd == 2) return false;
            const size_t shareStart = serverEnd + 1;
            const size_t shareEnd = output.find(L'\\', shareStart);
            if (shareStart >= output.size() || shareStart == shareEnd) return false;
            rootLength = shareEnd == std::wstring::npos ? output.size() : shareEnd + 1;
        }
        else return false; // Extended/device paths have different name semantics.
        size_t component = rootLength;
        while (component < output.size())
        {
            const size_t separator = output.find(L'\\', component);
            const size_t end = separator == std::wstring::npos ? output.size() : separator;
            size_t trimmedEnd = end;
            while (trimmedEnd > component &&
                (output[trimmedEnd - 1] == L'.' || output[trimmedEnd - 1] == L' '))
                --trimmedEnd;
            if (trimmedEnd == component) return false;
            output.erase(trimmedEnd, end - trimmedEnd);
            if (separator == std::wstring::npos) break;
            component = trimmedEnd + 1;
        }
        const DWORD fileAttributes = GetFileAttributesW(output.c_str());
        if (mustAlreadyExist)
        {
            if (fileAttributes == INVALID_FILE_ATTRIBUTES ||
                (fileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
        }
        else
        {
            if (fileAttributes != INVALID_FILE_ATTRIBUTES) return false;
            const DWORD fileError = GetLastError();
            if (fileError != ERROR_FILE_NOT_FOUND && fileError != ERROR_PATH_NOT_FOUND) return false;
        }
        const size_t separator = output.find_last_of(L"\\/");
        if (separator == std::wstring::npos || separator + 1 == output.size()) return false;
        const std::wstring parent = output.substr(0, separator);
        const DWORD parentAttributes = GetFileAttributesW(parent.c_str());
        return parentAttributes != INVALID_FILE_ATTRIBUTES &&
            (parentAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(parentAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    }

    bool PrepareCredentialPaths(const wchar_t* pending, const wchar_t* result,
        bool pendingMustAlreadyExist, std::wstring& pendingPath, std::wstring& resultPath)
    {
        if (!CanonicalCredentialPath(pending ? pending : L"", pendingPath, pendingMustAlreadyExist) ||
            !CanonicalCredentialPath(result ? result : L"", resultPath, false)) return false;
        return CompareStringOrdinal(pendingPath.c_str(), static_cast<int>(pendingPath.size()),
            resultPath.c_str(), static_cast<int>(resultPath.size()), TRUE) != CSTR_EQUAL;
    }

    const wchar_t* PairSetupResultName(OpenSidecar::NativeCompanionPairSetupReport::Result result)
    {
        using Result = OpenSidecar::NativeCompanionPairSetupReport::Result;
        switch (result)
        {
        case Result::Complete: return L"complete";
        case Result::AwaitingOperatorPin: return L"awaiting_operator_pin";
        case Result::TimedOut: return L"timed_out";
        case Result::IoFailure: return L"io_failure";
        default: return L"protocol_failure";
        }
    }

    const wchar_t* PairVerifyResultName(OpenSidecar::NativeCompanionPairVerifyReport::Result result)
    {
        using Result = OpenSidecar::NativeCompanionPairVerifyReport::Result;
        switch (result)
        {
        case Result::CompanionVerified: return L"companion_verified";
        case Result::TimedOut: return L"timed_out";
        case Result::IoFailure: return L"io_failure";
        default: return L"protocol_failure";
        }
    }

    const wchar_t* ResultName(OpenSidecar::NativeNcmDiscoveryReport::Result result)
    {
        using Result = OpenSidecar::NativeNcmDiscoveryReport::Result;
        switch (result)
        {
        case Result::CompanionTcpConnected: return L"companion_tcp_connected";
        case Result::CompanionTcpClosed: return L"companion_tcp_closed";
        case Result::NeighborResolved: return L"neighbor_resolved";
        case Result::RdLinkNeighborResolved: return L"rdlink_neighbor_resolved";
        case Result::RemoteDisplayNeighborResolved: return L"remote_display_neighbor_resolved";
        case Result::CandidatesFound: return L"candidates_found";
        case Result::NoCandidateBeforeDeadline: return L"no_candidate_before_deadline";
        case Result::DuplicateAddress: return L"duplicate_local_address";
        case Result::IoFailure: return L"io_failure";
        case Result::InvalidNcmData: return L"invalid_ncm_data";
        default: return L"not_started";
        }
    }

    bool TestNcmNeighborRetrySelfTest()
    {
        using namespace OpenSidecar;
        const std::array<uint8_t, 16> firstAddress{
            0xFE,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x41 };
        const std::array<uint8_t, 16> nextAddress{
            0xFE,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x42 };
        NativeNcmNeighborCandidateQueue candidates;
        NativeNcmNeighborCandidate candidate{};
        if (!candidates.Add(firstAddress, 50438, false) ||
            !candidates.Add(firstAddress, 50438, true) ||
            !candidates.Add(firstAddress, 50439, true) ||
            !candidates.Add(nextAddress, 50440, false) ||
            !candidates.Next(candidate) || candidate.Address != firstAddress ||
            candidate.Port != 50438 || candidate.FromResponseSource ||
            !candidates.Next(candidate) || candidate.Address != firstAddress ||
            candidate.Port != 50439 || !candidate.FromResponseSource ||
            !candidates.Next(candidate) || candidate.Address != nextAddress ||
            candidate.Port != 50440 || candidates.Next(candidate)) return false;

        if (SelectNativeNcmCompanionEndpointAction(false, false) !=
                NativeNcmCompanionEndpointAction::WaitForDiscovery ||
            SelectNativeNcmCompanionEndpointAction(false, true) !=
                NativeNcmCompanionEndpointAction::Exhausted ||
            SelectNativeNcmCompanionEndpointAction(true, true) !=
                NativeNcmCompanionEndpointAction::StartNext)
            return false;

        if (ShouldReturnNativeNcmDiscoveryResult(true, false, false, true, false) ||
            !ShouldReturnNativeNcmDiscoveryResult(true, true, false, true, false) ||
            ShouldReturnNativeNcmDiscoveryResult(false, false, false, false, false) ||
            !ShouldReturnNativeNcmDiscoveryResult(false, false, false, true, false))
            return false;

        NcmNtb16Limits limits{ 4096, 4, 0, 4, 4, 1500 };
        NcmIpv6NeighborConfig config{};
        config.Ncm = limits;
        config.LocalMac = { 2,1,2,3,4,5 };
        config.LocalAddress = { 0xFE,0x80,0,0,0,0,0,0,2,1,2,3,4,5,6,7 };
        config.FirstNtbSequence = 40;
        NcmIpv6NeighborResolver resolver(config);
        std::vector<uint8_t> initial;
        std::vector<uint8_t> retryOne;
        std::vector<uint8_t> retryTwo;
        if (!resolver.Start(firstAddress, initial) ||
            !resolver.PrepareRetransmission(retryOne) ||
            !resolver.PrepareRetransmission(retryTwo)) return false;
        NcmNtb16DecodedBlock firstBlock{};
        NcmNtb16DecodedBlock retryBlock{};
        if (!DecodeNcmNtb16(initial.data(), initial.size(), limits, false, firstBlock) ||
            !DecodeNcmNtb16(retryOne.data(), retryOne.size(), limits, false, retryBlock) ||
            firstBlock.Sequence != 40 || retryBlock.Sequence != 41 || firstBlock.Frames.size() != 1 ||
            retryBlock.Frames != firstBlock.Frames ||
            !DecodeNcmNtb16(retryTwo.data(), retryTwo.size(), limits, false, retryBlock) ||
            retryBlock.Sequence != 42 || retryBlock.Frames != firstBlock.Frames)
            return false;
        Ipv6Icmpv6EthernetPacket solicitation{};
        if (!ParseIpv6Icmpv6EthernetFrame(firstBlock.Frames.front().data(),
                firstBlock.Frames.front().size(), solicitation) ||
            solicitation.Payload.size() < 24 || solicitation.Payload[0] != 135 ||
            !std::equal(firstAddress.begin(), firstAddress.end(), solicitation.Payload.begin() + 8))
            return false;

        const std::array<uint8_t, 6> peerMac{ 2,0xAA,0xBB,0xCC,0xDD,0x10 };
        uint8_t advertisement[32]{};
        advertisement[0] = 136;
        advertisement[4] = 0x40;
        std::copy(firstAddress.begin(), firstAddress.end(), advertisement + 8);
        advertisement[24] = 2;
        advertisement[25] = 1;
        std::copy(peerMac.begin(), peerMac.end(), advertisement + 26);
        std::vector<uint8_t> delayedNa;
        std::array<uint8_t, 6> resolvedMac{};
        return BuildIpv6Icmpv6EthernetFrame(peerMac, solicitation.SourceMac,
                firstAddress, solicitation.SourceAddress, 255,
                advertisement, sizeof(advertisement), delayedNa) &&
            resolver.AcceptAdvertisement(delayedNa.data(), delayedNa.size(), resolvedMac) &&
            resolvedMac == peerMac;
    }
}

namespace
{
    bool IsIpv6TcpFrame(const std::vector<uint8_t>& frame)
    {
        return frame.size() >= 14 + 40 && frame[12] == 0x86 && frame[13] == 0xDD &&
            (frame[14] >> 4) == 6 && frame[20] == 6;
    }

    bool IsIpv6UdpFrame(const std::vector<uint8_t>& frame)
    {
        return frame.size() >= 14 + 40 && frame[12] == 0x86 && frame[13] == 0xDD &&
            (frame[14] >> 4) == 6 && frame[20] == 17;
    }

    // Application bytes carried by an IPv6/TCP frame: the IPv6 payload length
    // minus the TCP data offset. ACK-only segments return 0, so a non-zero
    // count proves the iPad sent control data while video was streaming.
    size_t Ipv6TcpPayloadBytes(const std::vector<uint8_t>& frame)
    {
        if (!IsIpv6TcpFrame(frame) || frame.size() < 14 + 40 + 20) return 0;
        const size_t ipPayload = (static_cast<size_t>(frame[18]) << 8) | frame[19];
        const size_t tcpHeader = static_cast<size_t>(frame[14 + 40 + 12] >> 4) * 4;
        if (tcpHeader < 20 || ipPayload < tcpHeader) return 0;
        return (std::min)(ipPayload - tcpHeader, frame.size() - (14 + 40 + tcpHeader));
    }

    // Single owner of the USB bulk reader that fans decoded IPv6/TCP frames out
    // to two independent pumps: the RDLink/Companion control pump and the
    // HIDRelay stream. Each consumer sees every TCP frame (each TCP state
    // machine ignores ports that are not its own), so the relay listener can
    // stay alive for the whole media window without a second reader racing the
    // base channel. UDP is counted and dropped; neighbour solicitations are
    // answered on the reader thread.
    template<class NeighborResponder>
    class FilteredControlChannel final : public OpenSidecar::NcmBulkChannel
    {
    public:
        FilteredControlChannel(OpenSidecar::NcmBulkChannel& base, NeighborResponder& responder,
            std::function<bool(const OpenSidecar::NcmBulkReadResult*, DWORD&)> service = {})
            : m_Base(base), m_RespondToNeighbor(responder), m_Service(std::move(service))
        {
            m_Reader = std::thread([this]() { ReaderLoop(); });
        }

        ~FilteredControlChannel() override { Stop(); }

        void Stop()
        {
            if (m_Stop.exchange(true)) return;
            m_Cv.notify_all();
            if (m_Reader.joinable()) m_Reader.join();
        }

        bool IsOpen() const noexcept override
        { return m_Base.IsOpen() && !m_Failed.load(std::memory_order_relaxed); }
        const OpenSidecar::NcmNtb16Limits& InputLimits() const noexcept override
        { return m_Base.InputLimits(); }
        const OpenSidecar::NcmNtb16Limits& OutputLimits() const noexcept override
        { return m_Base.OutputLimits(); }
        uint16_t NextOutputSequence() const noexcept override
        { return m_Base.NextOutputSequence(); }
        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error) override
        { return m_Base.WriteNtb(bytes, size, error); }

        bool ReadTransfer(DWORD timeoutMs, OpenSidecar::NcmBulkReadResult& result,
            DWORD& error) override
        {
            error = ERROR_SUCCESS;
            std::unique_lock<std::mutex> lock(m_Mutex);
            std::deque<std::vector<uint8_t>>& queue = m_ControlFrames;
            const auto deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
            while (queue.empty() && !m_Failed.load(std::memory_order_relaxed) &&
                !m_Stop.load(std::memory_order_relaxed))
            {
                if (m_Cv.wait_until(lock, deadline) == std::cv_status::timeout) break;
            }
            if (m_Failed.load(std::memory_order_relaxed))
            {
                error = ERROR_READ_FAULT;
                return false;
            }
            if (queue.empty())
            {
                result = {};
                result.Status = OpenSidecar::NcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
            std::vector<std::vector<uint8_t>> frames;
            while (!queue.empty() && frames.size() < 16)
            {
                frames.push_back(std::move(queue.front()));
                queue.pop_front();
            }
            const uint16_t sequence = m_NextOutputSequence++;
            lock.unlock();

            std::vector<uint8_t> ntb;
            if (!OpenSidecar::EncodeNcmNtb16(
                    frames, m_Base.InputLimits(), sequence, ntb) || ntb.empty())
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            result = {};
            result.Status = OpenSidecar::NcmBulkReadResult::Outcome::Completed;
            result.Bytes = std::move(ntb);
            result.ShortPacket = false;
            return true;
        }

        struct InboundCounters
        {
            unsigned long long Transfers = 0;
            unsigned long long TcpFrames = 0;
            unsigned long long UdpFrames = 0;
            unsigned long long OtherFrames = 0;
            unsigned long long TcpPayloadBytes = 0;
        };

        InboundCounters Snapshot() const noexcept
        {
            return { InboundTransfers.load(std::memory_order_relaxed),
                InboundTcpFrames.load(std::memory_order_relaxed),
                InboundUdpFrames.load(std::memory_order_relaxed),
                InboundOtherFrames.load(std::memory_order_relaxed),
                InboundTcpPayloadBytes.load(std::memory_order_relaxed) };
        }

    private:
        void ReaderLoop()
        {
            while (!m_Stop.load(std::memory_order_relaxed))
            {
                OpenSidecar::NcmBulkReadResult read{};
                DWORD readError = ERROR_SUCCESS;
                if (!m_Base.ReadTransfer(100, read, readError))
                {
                    m_Failed.store(true, std::memory_order_relaxed);
                    m_Cv.notify_all();
                    return;
                }
                if (m_Service)
                {
                    DWORD serviceError = ERROR_SUCCESS;
                    if (!m_Service(&read, serviceError))
                    {
                        // The setup-only flows (RSD keepalive, passive Companion)
                        // may close after the media starts. The HIDRelay block
                        // runs before them, so keep the media reader alive and
                        // retry on the next transfer instead of tearing video
                        // down.
                        ServiceFailures.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                if (read.Status == OpenSidecar::NcmBulkReadResult::Outcome::TimedOut)
                    continue;
                if (read.Bytes.empty()) continue;
                OpenSidecar::NcmNtb16DecodedBlock block{};
                if (!OpenSidecar::DecodeNcmNtb16(read.Bytes.data(), read.Bytes.size(),
                        m_Base.InputLimits(), read.ShortPacket, block))
                {
                    continue;
                }
                std::vector<std::vector<uint8_t>> tcpFrames;
                ++InboundTransfers;
                for (const auto& frame : block.Frames)
                {
                    if (IsIpv6TcpFrame(frame))
                    {
                        ++InboundTcpFrames;
                        InboundTcpPayloadBytes += Ipv6TcpPayloadBytes(frame);
                        tcpFrames.push_back(frame);
                    }
                    else if (IsIpv6UdpFrame(frame))
                    {
                        ++InboundUdpFrames;
                    }
                    else
                    {
                        ++InboundOtherFrames;
                        DWORD responseError = ERROR_SUCCESS;
                        if (!m_RespondToNeighbor(frame, responseError))
                        {
                            m_Failed.store(true, std::memory_order_relaxed);
                            m_Cv.notify_all();
                            return;
                        }
                    }
                }
                if (tcpFrames.empty()) continue;
                {
                    std::lock_guard<std::mutex> lock(m_Mutex);
                    for (const auto& frame : tcpFrames)
                    {
                        m_ControlFrames.push_back(frame);
                    }
                }
                m_Cv.notify_all();
            }
        }

        OpenSidecar::NcmBulkChannel& m_Base;
        NeighborResponder& m_RespondToNeighbor;
        std::function<bool(const OpenSidecar::NcmBulkReadResult*, DWORD&)> m_Service;
        std::thread m_Reader;
        std::atomic<bool> m_Stop{ false };
        std::atomic<bool> m_Failed{ false };
        std::mutex m_Mutex;
        std::condition_variable m_Cv;
        std::deque<std::vector<uint8_t>> m_ControlFrames;
        uint16_t m_NextOutputSequence = 1;

    public:
        // Read by the media thread while the control pump services the channel.
        std::atomic<unsigned long long> InboundTransfers{ 0 };
        std::atomic<unsigned long long> InboundTcpFrames{ 0 };
        std::atomic<unsigned long long> InboundUdpFrames{ 0 };
        std::atomic<unsigned long long> InboundOtherFrames{ 0 };
        std::atomic<unsigned long long> InboundTcpPayloadBytes{ 0 };
        std::atomic<unsigned long long> ServiceFailures{ 0 };
    };

    // During the media window the display session lives entirely on RDLink.
    // The Companion NCM link is only needed during setup; the iPad tears it
    // down with `[CLinkCnx] Start session timeout` after ~30 s. That timeout
    // must not surface as a pump protocol failure and stop RDLink service, so
    // a stub session stands in for the companion while video runs.
    class MediaWindowCompanionStub
    {
    public:
        enum class State { Open, Failed };
        struct Envelope
        {
            uint32_t Xid = 0;
            std::string RequestId;
            std::string EventId;
            struct Body
            {
                OpenSidecar::RapportOpackValue::Type Kind{};
                std::vector<uint32_t> Array;
                std::vector<uint32_t> Dictionary;
                std::vector<uint32_t> IntegerDictionary;
            } Body;
        };
        struct PendingRapportRequest
        {
            Envelope Envelope;
            uint8_t FrameTag = 0;
        };
        struct PendingRapportEvent
        {
            Envelope Envelope;
            uint8_t FrameTag = 0;
        };

        State CurrentState() const noexcept { return State::Open; }
        bool ReadCompleted(const uint8_t*, size_t, bool, std::vector<uint8_t>& output)
        {
            output.clear();
            return true;
        }
        void OutputWriteCompleted() {}
        bool AdvanceAfterWrite(std::vector<uint8_t>& output)
        {
            output.clear();
            return true;
        }
        bool PrepareRetransmission(std::vector<uint8_t>& output)
        {
            output.clear();
            return false;
        }
        size_t PendingRapportRequestCount() const noexcept { return 0; }
        bool PeekPendingRapportRequest(const PendingRapportRequest*& request) const noexcept
        {
            request = nullptr;
            return false;
        }
        bool TakePendingRapportRequest(PendingRapportRequest&) { return false; }
        size_t PendingRapportEventCount() const noexcept { return 0; }
        const std::vector<PendingRapportEvent>& PendingRapportEvents() const noexcept
        { return m_NoEvents; }

    private:
        std::vector<PendingRapportEvent> m_NoEvents;
    };

    // --rdlink-verify-wifi <host> <port> <seconds 5..30> <target.json> <credential.dpapi>
    //
    // Client RDLink Pair-Verify over a plain OS TCP socket (e.g. the iPad's Wi-Fi
    // address and RDLink port), reusing the exact crypto/driver as
    // --rdlink-verify-ncm4 with the socket transport (NativeRdlinkWifiVerify.h). No
    // USB channel, no config-5 NCM, no media/RTP (nwClientID gates media only). The
    // credential's usb_binding is read by value from target.json; no live device
    // match is required. The clone authenticates only under callback-flags1
    // signature-only, so that profile is applied and createClientIdentityProof=false.
    int RunRdlinkWifiVerifyMode(int argc, wchar_t** argv)
    {
        const bool relayDisplayProbe = argc >= 2 && wcscmp(argv[1], L"--rdlink-relay-display-network") == 0;
        const bool callbackSystemInfo = relayDisplayProbe ||
            (argc >= 2 && wcscmp(argv[1], L"--rdlink-systeminfo-network") == 0);
        if (argc != 7)
        {
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"error\":\"usage\",\"expected\":\"<host> <port> <seconds 5..30> <target.json> <credential.dpapi>\"}\n");
            return 2;
        }
        // argv[1] is the mode flag; the real arguments start at argv[2].
        wchar_t* end = nullptr;
        const unsigned long port = wcstoul(argv[3], &end, 10);
        const unsigned long seconds = wcstoul(argv[4], &end, 10);
        if (port == 0 || port > 65535 || seconds < 5 || seconds > (callbackSystemInfo ? 60u : 30u))
        {
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"error\":\"bad_arguments\"}\n");
            return 2;
        }
        const std::string host = winrt::to_string(std::wstring_view(argv[2]));

        try { winrt::init_apartment(winrt::apartment_type::multi_threaded); }
        catch (const winrt::hresult_error& e)
        {
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"error\":\"winrt_init\",\"hresult\":0x%08lX}\n",
                static_cast<unsigned long>(e.code()));
            return 4;
        }

        // Read the hex usb_binding from target.json (no live USB device needed;
        // the imported loader validates the credential's stored binding by value).
        std::string binding;
        {
            std::ifstream file(argv[5], std::ios::binary);
            if (file)
            {
                std::string content((std::istreambuf_iterator<char>(file)),
                    std::istreambuf_iterator<char>());
                try
                {
                    const auto record = winrt::Windows::Data::Json::JsonObject::Parse(
                        winrt::to_hstring(content));
                    binding = winrt::to_string(record.GetNamedString(L"usb_binding"));
                }
                catch (...) { binding.clear(); }
            }
        }
        if (binding.empty())
        {
            winrt::uninit_apartment();
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"error\":\"target_usb_binding\"}\n");
            return 4;
        }

        OpenSidecar::CompanionPairVerifyClient rdLinkClient;
        HRESULT loaded = OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(
            std::wstring(argv[6]), binding, rdLinkClient);
        if (SUCCEEDED(loaded)) loaded = rdLinkClient.SelectCallbackFlags1Profile();
        winrt::uninit_apartment();
        if (FAILED(loaded))
        {
            rdLinkClient.Cancel();
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"error\":\"credential_load\",\"hresult\":0x%08lX}\n",
                static_cast<unsigned long>(loaded));
            return 4;
        }

        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        {
            rdLinkClient.Cancel();
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"error\":\"wsastartup\"}\n");
            return 4;
        }
        char localName[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD localNameLength = sizeof(localName);
        if (callbackSystemInfo && !GetComputerNameA(localName, &localNameLength))
        { WSACleanup(); rdLinkClient.Cancel(); return 4; }
        const OpenSidecar::NativeRdlinkWifiVerifyReport r = OpenSidecar::RunNativeRdlinkWifiVerify(
            host.c_str(), static_cast<uint16_t>(port), rdLinkClient,
            /*createClientIdentityProof*/ false, static_cast<DWORD>(seconds * 1000),
            /*postAuthStreamStart*/ !callbackSystemInfo, 5000, callbackSystemInfo,
            callbackSystemInfo ? std::string_view(localName, localNameLength) : std::string_view{}, relayDisplayProbe);
        SecureZeroMemory(localName, sizeof(localName));
        WSACleanup();
        rdLinkClient.Cancel();
        if (callbackSystemInfo)
        {
            const auto& info = r.SystemInfo;
            const bool verified = r.PairVerifyStatus == OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified;
            if (relayDisplayProbe)
                std::printf("{\"mode\":\"rdlink-relay-display-network\",\"relay_open_sent\":%s,\"display_request_sent\":%s,\"display_accept_correlated\":%s,\"relay_peer_closed\":%s,\"relay_peer_error_present\":%s,\"relay_peer_error_code\":%llu,\"matching_relay_packets\":%llu,\"followup_error\":%lu,\"event_frame_tag\":12,\"sender_identity_mapping_proven\":false,\"sidecar_admitted\":false,\"video_sent\":false}\n",
                    info.RelayOpenSent ? "true" : "false", info.DisplayRequestSent ? "true" : "false",
                    info.DisplayServiceAccepted ? "true" : "false", info.RelayPeerClosed ? "true" : "false",
                    info.RelayPeerErrorPresent ? "true" : "false", static_cast<unsigned long long>(info.RelayPeerErrorCode),
                    static_cast<unsigned long long>(info.MatchingRelayPackets), static_cast<unsigned long>(info.FollowupError));
            std::printf("{\"mode\":\"rdlink-systeminfo-network\",\"tcp_connected\":%s,\"pairverify_verified\":%s,\"request_sent\":%s,\"response_received\":%s,\"observation_ok\":%s,\"budget_expired\":%s,\"protocol_failure\":%s,\"peer_closed\":%s,\"peer_error_present\":%s,\"peer_error_code\":%llu,\"win32_error\":%lu,\"pending_requests\":%llu,\"first_request_kind\":\"%s\",\"first_stream_type\":%u,\"first_stream_is_avc\":%s,\"pending_events\":%llu,\"stream_start_sent\":false,\"requests_answered\":false,\"identity_proof_sent\":false,\"sidecar_admitted\":false,\"video_sent\":false,\"usb_transport_proven\":false}\n",
                r.TcpConnected ? "true" : "false", verified ? "true" : "false",
                info.RequestSent ? "true" : "false", info.ResponseReceived ? "true" : "false",
                info.ObservationOkay() ? "true" : "false", info.BudgetExpired ? "true" : "false",
                info.ProtocolFailure ? "true" : "false", info.PeerClosed ? "true" : "false",
                info.PeerErrorPresent ? "true" : "false", static_cast<unsigned long long>(info.PeerErrorCode),
                static_cast<unsigned long>(info.IoError ? info.IoError : r.Win32Error),
                static_cast<unsigned long long>(info.PendingRequests), info.FirstRequestKind,
                static_cast<unsigned>(info.FirstStreamType), info.FirstStreamIsAvc ? "true" : "false",
                static_cast<unsigned long long>(info.PendingEvents));
            return verified && info.ObservationOkay() && (!relayDisplayProbe || info.DisplayServiceAccepted) ? 0 : 5;
        }

        const wchar_t* status = L"protocol_failure";
        switch (r.PairVerifyStatus)
        {
        case OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified: status = L"verified"; break;
        case OpenSidecar::NativeCompanionPairVerifyReport::Result::TimedOut: status = L"timed_out"; break;
        case OpenSidecar::NativeCompanionPairVerifyReport::Result::IoFailure: status = L"io_failure"; break;
        case OpenSidecar::NativeCompanionPairVerifyReport::Result::ProtocolFailure: status = L"protocol_failure"; break;
        case OpenSidecar::NativeCompanionPairVerifyReport::Result::Cancelled: status = L"cancelled"; break;
        }
        std::wprintf(L"{\"mode\":\"rdlink-verify-wifi\",\"tcp_connected\":%s,\"m1_sent\":%s,"
            L"\"pairverify\":\"%s\",\"final_state\":\"%s\",\"link_stage\":\"%s\",\"peer_closed\":%s,"
            L"\"rapport_error_present\":%s,\"rapport_error_code\":%llu,"
            L"\"output_count\":%llu,\"input_count\":%llu,\"win32_error\":%lu,"
            L"\"post_auth_attempted\":%s,\"post_auth_started\":%s,"
            L"\"stream_start_sent\":%s,\"stream_start_status\":\"%s\",\"stream_start_hr\":0x%08lX,"
            L"\"stream_start_accepted\":%s,\"stream_response_port\":%u,\"stream_response_has_key\":%s,"
            L"\"pending_rapport_events\":%llu,"
            L"\"media_started\":false,\"nwclientid_required_for_media_only\":true}\n",
            r.TcpConnected ? L"true" : L"false",
            r.M1Sent ? L"true" : L"false",
            status, r.FinalStateLabel, r.LinkStageLabel,
            r.PeerClosed ? L"true" : L"false",
            r.RapportErrorPresent ? L"true" : L"false",
            static_cast<unsigned long long>(r.RapportErrorCode),
            r.OutputCount, r.InputCount, static_cast<unsigned long>(r.Win32Error),
            r.PostAuthAttempted ? L"true" : L"false",
            r.PostAuthStarted ? L"true" : L"false",
            r.StreamStartSent ? L"true" : L"false",
            r.StreamStartStatus, static_cast<unsigned long>(r.StreamStartHr),
            r.StreamStartAccepted ? L"true" : L"false",
            r.StreamResponsePort, r.StreamResponseHasKey ? L"true" : L"false",
            r.PendingRapportEvents);
        return r.PairVerifyStatus ==
            OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified ? 0 : 5;
    }

    // --rdlink-verify-wifi-selftest
    //
    // Loopback crypto self-test for the Wi-Fi transport: a full Companion/RDLink
    // Pair-Verify M1-M4 between a client driven through RunNativeRdlinkWifiVerify
    // (the socket transport under test) and the existing socket server
    // (RunNativeCompanionPairVerifySocketServer), over a 127.0.0.1 socket pair with
    // two fresh, mutually-trusting Ed25519 test identities (no device, no clone
    // credential). A verified handshake on both ends proves the socket link +
    // channel carry a real handshake end to end. Transport gate for the live run.
    int RunRdlinkWifiSelfTest()
    {
        if (sodium_init() < 0)
        {
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi-selftest\",\"error\":\"sodium_init\"}\n");
            return 1;
        }
        auto makeIdentity = [](OpenSidecar::CompanionSigningPublicKey& pub,
            OpenSidecar::CompanionIdentitySigner& signer)
        {
            std::array<uint8_t, 32> seed{};
            randombytes_buf(seed.data(), seed.size());
            std::array<uint8_t, 32> pk{};
            auto sk = std::make_shared<std::array<uint8_t, 64>>();
            crypto_sign_seed_keypair(pk.data(), sk->data(), seed.data());
            std::copy(pk.begin(), pk.end(), pub.begin());
            SecureZeroMemory(seed.data(), seed.size());
            signer = [sk](const uint8_t* msg, size_t n, uint8_t sig[64]) -> HRESULT
            { return crypto_sign_detached(sig, nullptr, msg, n, sk->data()) == 0 ? S_OK : E_FAIL; };
        };

        OpenSidecar::CompanionSigningPublicKey pubClient{}, pubServer{};
        OpenSidecar::CompanionIdentitySigner signerClient, signerServer;
        makeIdentity(pubClient, signerClient);
        makeIdentity(pubServer, signerServer);

        const char hostId[] = "selftest-host";
        const char peerId[] = "selftest-peer";
        OpenSidecar::CompanionPairVerifyClient client;
        OpenSidecar::CompanionPairVerifyServer server;
        const HRESULT hc = client.Initialize(
            reinterpret_cast<const uint8_t*>(hostId), sizeof(hostId) - 1,
            reinterpret_cast<const uint8_t*>(peerId), sizeof(peerId) - 1,
            pubServer, 8, signerClient, OpenSidecar::CreateSodiumEd25519PeerVerifier());
        const HRESULT hs = server.Initialize(
            reinterpret_cast<const uint8_t*>(peerId), sizeof(peerId) - 1,
            reinterpret_cast<const uint8_t*>(hostId), sizeof(hostId) - 1,
            pubClient, 8, signerServer, OpenSidecar::CreateSodiumEd25519PeerVerifier());
        if (FAILED(hc) || FAILED(hs))
        {
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi-selftest\",\"error\":\"init\",\"client_hr\":0x%08lX,\"server_hr\":0x%08lX}\n",
                static_cast<unsigned long>(hc), static_cast<unsigned long>(hs));
            return 1;
        }

        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        {
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi-selftest\",\"error\":\"wsastartup\"}\n");
            return 1;
        }
        SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        int addrLen = sizeof(addr);
        if (listener == INVALID_SOCKET ||
            ::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener, 1) != 0 ||
            ::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &addrLen) != 0)
        {
            if (listener != INVALID_SOCKET) ::closesocket(listener);
            WSACleanup();
            std::wprintf(L"{\"mode\":\"rdlink-verify-wifi-selftest\",\"error\":\"listen\"}\n");
            return 1;
        }
        const unsigned port = ntohs(addr.sin_port);

        OpenSidecar::NativeCompanionPairVerifySocketResult serverResult;
        std::atomic<long> serverHr{ static_cast<long>(E_PENDING) };
        std::thread serverThread([&]()
        {
            SOCKET accepted = ::accept(listener, nullptr, nullptr);
            if (accepted == INVALID_SOCKET) { serverHr = static_cast<long>(HRESULT_FROM_WIN32(WSAGetLastError())); return; }
            const HRESULT hr = OpenSidecar::RunNativeCompanionPairVerifySocketServer(
                accepted, server, /*includeServerIdentityProof*/ false, 10000, serverResult);
            serverHr = static_cast<long>(hr);
            ::closesocket(accepted);
        });

        const OpenSidecar::NativeRdlinkWifiVerifyReport r = OpenSidecar::RunNativeRdlinkWifiVerify(
            "127.0.0.1", static_cast<uint16_t>(port), client,
            /*createClientIdentityProof*/ false, 10000);
        serverThread.join();
        ::closesocket(listener);
        WSACleanup();

        const bool clientVerified = r.PairVerifyStatus ==
            OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified;
        const bool serverVerified = SUCCEEDED(static_cast<HRESULT>(serverHr.load()));
        const bool passed = clientVerified && serverVerified;
        std::wprintf(L"{\"mode\":\"rdlink-verify-wifi-selftest\",\"passed\":%s,"
            L"\"client_verified\":%s,\"server_verified\":%s,\"client_final_state\":\"%s\","
            L"\"client_link_stage\":\"%s\",\"server_hr\":0x%08lX,\"tcp_connected\":%s}\n",
            passed ? L"true" : L"false",
            clientVerified ? L"true" : L"false",
            serverVerified ? L"true" : L"false",
            r.FinalStateLabel, r.LinkStageLabel,
            static_cast<unsigned long>(static_cast<HRESULT>(serverHr.load())),
            r.TcpConnected ? L"true" : L"false");
        return passed ? 0 : 1;
    }
}

int wmain(int argc, wchar_t** argv)
{
    // Keep virtual-monitor bounds, GDI capture and the cursor in physical pixels
    // even when the laptop and iPad have different Windows scaling settings.
    if (!SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);
    if (argc >= 2 && wcscmp(argv[1], L"--test-video-encoder") == 0)
        return OpenSidecar::RunVideoEncoderCheck(argc, argv);
    // Startup-to-first-frame diagnostics: every media milestone reports its
    // offset from this point, so connection time is measurable from the log.
    const ULONGLONG processStartMs = GetTickCount64();
    // 1 ms timer resolution so the 33 ms frame budget is not rounded up to the
    // default ~15.6 ms tick (which capped the live stream at ~24 fps).
    timeBeginPeriod(1);
    if (argc == 2 && wcscmp(argv[1], L"--usb-session-resume-selftest") == 0)
    {
        const bool passed = OpenSidecar::TestUsbSessionResume();
        std::printf("{\"usb_session_resume_selftest\":%s}\n", passed ? "true" : "false");
        return passed ? 0 : 1;
    }
    if (argc >= 2 && wcscmp(argv[1], L"--rdlink-verify-wifi-selftest") == 0)
        return RunRdlinkWifiSelfTest();
    if (argc >= 2 && wcscmp(argv[1], L"--rdlink-verify-wifi") == 0)
        return RunRdlinkWifiVerifyMode(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--rdlink-systeminfo-network") == 0)
        return RunRdlinkWifiVerifyMode(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--rdlink-relay-display-network") == 0)
        return RunRdlinkWifiVerifyMode(argc, argv);

    if (argc == 2 && wcscmp(argv[1], L"--x25519-interop-self-test") == 0)
    {
        // Offline cross-check: does our CNG X25519 (RapportX25519KeyPair) agree
        // with libsodium's RFC 7748 crypto_scalarmult, as the real iPad/Python do?
        // No device access. Isolates a byte-order mismatch in CNG's public-key
        // blob and/or BCRYPT_KDF_RAW_SECRET output that synthetic self-tests
        // (CNG on both sides, self-consistent) cannot catch.
        if (sodium_init() < 0) { std::fwprintf(stderr, L"sodium_init failed\n"); return 1; }
        OpenSidecar::RapportX25519KeyPair cngA;
        if (FAILED(cngA.Initialize())) { std::fwprintf(stderr, L"CNG keygen failed\n"); return 1; }
        OpenSidecar::RapportX25519Key pubA = cngA.PublicKey();
        unsigned char privB[32], pubB[32];
        randombytes_buf(privB, sizeof(privB));
        crypto_scalarmult_base(pubB, privB);
        OpenSidecar::RapportX25519Key pubBkey{};
        std::copy(pubB, pubB + 32, pubBkey.begin());
        OpenSidecar::RapportX25519Key secretCng{};
        if (FAILED(cngA.DeriveSharedSecret(pubBkey, secretCng))) { std::fwprintf(stderr, L"CNG ECDH failed\n"); return 1; }
        unsigned char secretSodium[32];
        if (crypto_scalarmult(secretSodium, privB, pubA.data()) != 0) { std::fwprintf(stderr, L"sodium ECDH failed\n"); return 1; }
        unsigned char secretSodiumRev[32];
        for (int i = 0; i < 32; ++i) secretSodiumRev[i] = secretSodium[31 - i];
        const bool match = std::equal(secretCng.begin(), secretCng.end(), secretSodium);
        const bool revMatch = std::equal(secretCng.begin(), secretCng.end(), secretSodiumRev);
        // Variant: reverse the peer public key before CNG import.
        OpenSidecar::RapportX25519Key pubBrev{};
        for (int i = 0; i < 32; ++i) pubBrev[i] = pubB[31 - i];
        OpenSidecar::RapportX25519Key secretCngRevPub{};
        const bool revPubOk = SUCCEEDED(cngA.DeriveSharedSecret(pubBrev, secretCngRevPub));
        const bool revPubMatch = revPubOk && std::equal(secretCngRevPub.begin(), secretCngRevPub.end(), secretSodium);
        const bool revPubRevSecMatch = revPubOk && std::equal(secretCngRevPub.begin(), secretCngRevPub.end(), secretSodiumRev);
        std::wprintf(L"{\"secret_match\":%s,\"secret_reversed_match\":%s,\"revpub_secret_match\":%s,\"revpub_secret_reversed_match\":%s,\"device_accessed\":false}\n",
            match ? L"true" : L"false",
            revMatch ? L"true" : L"false",
            revPubMatch ? L"true" : L"false",
            revPubRevSecMatch ? L"true" : L"false");
        sodium_memzero(privB, sizeof(privB));
        sodium_memzero(pubB, sizeof(pubB));
        sodium_memzero(secretSodium, sizeof(secretSodium));
        sodium_memzero(secretSodiumRev, sizeof(secretSodiumRev));
        return 0;
    }
    if (argc >= 2 && wcscmp(argv[1], L"--validate-companion-host-credentials") == 0)
    {
        // Offline compatibility check only. No live USB instance is selected or
        // validated here; the hardware preflight must still perform that join.
        if (argc != 5) return 2;
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            std::string binding;
            {
                std::ifstream file(argv[2], std::ios::binary);
                if (!file) return 2;
                std::string content((std::istreambuf_iterator<char>(file)),
                    std::istreambuf_iterator<char>());
                auto record = winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(content));
                binding = winrt::to_string(record.GetNamedString(L"usb_binding"));
            }
            if (binding.size() != 64 || !std::all_of(binding.begin(), binding.end(),
                [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })) return 2;
            OpenSidecar::RapportCompanionLinkTxtProfile profile{};
            DWORD error = ERROR_SUCCESS;
            const bool profileLoaded = OpenSidecar::HostConfig::LoadCompanionHostProfile(argv[4], profile, error);
            OpenSidecar::NativeSidecarSessionWorker worker;
            const HRESULT result = profileLoaded
                ? worker.LoadCredentials(argv[3], binding, profile, true)
                : HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
            OpenSidecar::CompanionPairVerifyServer importedServer;
            const HRESULT importedResult = OpenSidecar::InitializeCompanionImportedServerFromDpapiFile(
                argv[3], binding, importedServer);
            std::printf("{\"host_profile_loaded\":%s,\"host_credentials_ready\":%s,\"hresult\":\"0x%08lX\",\"imported_server_loadable\":%s,\"imported_server_hresult\":\"0x%08lX\",\"device_accessed\":false,\"live_usb_binding_verified\":false,\"sidecar_admitted\":false}\n",
                profileLoaded ? "true" : "false", SUCCEEDED(result) ? "true" : "false",
                static_cast<unsigned long>(result), SUCCEEDED(importedResult) ? "true" : "false",
                static_cast<unsigned long>(importedResult));
            return SUCCEEDED(result) ? 0 : 5;
        }
        catch (...)
        {
            std::printf("{\"host_credentials_ready\":false,\"input_error\":true,\"device_accessed\":false}\n");
            return 2;
        }
    }
    if (argc == 2 && wcscmp(argv[1], L"--rdlink-host-discover-self-test") == 0)
    {
        if (sodium_init() < 0) return 1;
        auto makeId = [](OpenSidecar::CompanionSigningPublicKey& pub,
            OpenSidecar::CompanionIdentitySigner& signer)
        {
            std::array<uint8_t, 32> seed{};
            randombytes_buf(seed.data(), seed.size());
            std::array<uint8_t, 32> pk{};
            auto sk = std::make_shared<std::array<uint8_t, 64>>();
            crypto_sign_seed_keypair(pk.data(), sk->data(), seed.data());
            std::copy(pk.begin(), pk.end(), pub.begin());
            SecureZeroMemory(seed.data(), seed.size());
            signer = [sk](const uint8_t* msg, size_t n, uint8_t sig[64]) -> HRESULT
            { return crypto_sign_detached(sig, nullptr, msg, n, sk->data()) == 0 ? S_OK : E_FAIL; };
        };
        OpenSidecar::CompanionSigningPublicKey pubPeer{}, pubHost{};
        OpenSidecar::CompanionIdentitySigner signerPeer, signerHost;
        makeId(pubPeer, signerPeer);
        makeId(pubHost, signerHost);
        const char hostId[] = "host-test";
        const char peerId[] = "peer-test";
        OpenSidecar::CompanionPairVerifyClient peerClient;
        OpenSidecar::CompanionPairVerifyServer hostServer;
        if (FAILED(peerClient.Initialize(reinterpret_cast<const uint8_t*>(peerId), sizeof(peerId) - 1,
                reinterpret_cast<const uint8_t*>(hostId), sizeof(hostId) - 1,
                pubHost, 8, signerPeer, OpenSidecar::CreateSodiumEd25519PeerVerifier())) ||
            FAILED(hostServer.Initialize(reinterpret_cast<const uint8_t*>(hostId), sizeof(hostId) - 1,
                reinterpret_cast<const uint8_t*>(peerId), sizeof(peerId) - 1,
                pubPeer, 8, signerHost, OpenSidecar::CreateSodiumEd25519PeerVerifier())))
            return 1;

        std::array<uint8_t, 16> irk{ 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        OpenSidecar::RapportCompanionLinkTxtProfile profile{};
        profile.RpMac = 0;
        profile.RpFlInputs.DeviceFlags = 0x20000;
        OpenSidecar::RapportCompanionLinkAdvertisement adv{};
        if (FAILED(OpenSidecar::BuildRapportCompanionLinkAdvertisement(irk.data(), profile, adv)) ||
            !OpenSidecar::ValidateRapportCompanionLinkAdvertisement(adv))
            return 1;

        OpenSidecar::NcmNtb16Limits limits{};
        limits.MaxSize = 16384; limits.Divisor = 4; limits.Remainder = 0;
        limits.Alignment = 4; limits.MaxDatagrams = 16; limits.MaxFrame = 2048;
        const std::array<uint8_t, 6> hostMac{ 0x02,0,0,0,0,1 };
        const std::array<uint8_t, 6> peerMac{ 0x02,0,0,0,0,2 };
        const std::array<uint8_t, 16> hostAddr{ 0xFE,0x80,0,0,0,0,0,0, 0,0,0,0,0,0,0,1 };
        const std::array<uint8_t, 16> peerAddr{ 0xFE,0x80,0,0,0,0,0,0, 0,0,0,0,0,0,0,2 };
        OpenSidecar::Ipv6UdpEthernetConfig net{};
        net.SourceMac = hostMac; net.SourceAddress = hostAddr;
        net.DestinationMac = peerMac; net.DestinationAddress = peerAddr;

        std::optional<OpenSidecar::NcmIpv6CompanionLinkAdvertiser> hostAdvertiser;
        hostAdvertiser.emplace(net, limits, uint16_t{1}, "OpenSidecar", "opensidecar-host.local.", uint16_t{49160}, adv);
        std::vector<uint8_t> annNtb;
        if (!hostAdvertiser->IsValid() || !hostAdvertiser->BuildAnnouncementNtb(annNtb) || annNtb.empty())
            return 1;

        OpenSidecar::NcmIpv6MdnsConfig queryCfg{};
        queryCfg.Network.SourceMac = peerMac; queryCfg.Network.SourceAddress = peerAddr;
        queryCfg.Network.DestinationMac = hostMac; queryCfg.Network.DestinationAddress = hostAddr;
        queryCfg.Ncm = limits; queryCfg.DirectPeerUnicast = false;
        queryCfg.RdLinkOnlyQuery = false; queryCfg.QuerySourcePort = 5353;
        OpenSidecar::NcmIpv6MdnsDiscovery peerQuery(queryCfg);
        std::vector<uint8_t> queryNtb;
        if (!peerQuery.BuildQueryNtb(queryNtb)) return 1;
        OpenSidecar::NcmNtb16Receiver qRecv(limits);
        std::vector<OpenSidecar::NcmNtb16DecodedBlock> qBlocks;
        if (!qRecv.Feed(queryNtb.data(), queryNtb.size(), true, qBlocks) || qBlocks.empty()) return 1;
        bool replyBuilt = false;
        std::vector<uint8_t> replyNtb;
        for (const auto& b : qBlocks) for (const auto& f : b.Frames)
            if (hostAdvertiser->TryBuildResponseNtb(f.data(), f.size(), replyBuilt, replyNtb) && replyBuilt) break;
        if (!replyBuilt || replyNtb.empty()) return 1;
        {
            auto checkTargetedQuery = [&](const char* qname, uint16_t qtype) -> bool
            {
                std::vector<uint8_t> qdns(12, 0), qframe, qreply;
                qdns[5] = 1;
                if (!OpenSidecar::NcmCompanionLinkDnsDetail::AppendName(qname, qdns)) return false;
                OpenSidecar::NcmCompanionLinkDnsDetail::Append16(qdns, qtype);
                OpenSidecar::NcmCompanionLinkDnsDetail::Append16(qdns, 1);
                OpenSidecar::Ipv6UdpEthernetConfig qnet = queryCfg.Network;
                qnet.SourcePort = 5353; qnet.DestinationPort = 5353; qnet.HopLimit = 255;
                if (!OpenSidecar::BuildIpv6UdpEthernetFrame(qnet, qdns.data(), qdns.size(), qframe)) return false;
                bool built = false;
                return hostAdvertiser->TryBuildResponseNtb(qframe.data(), qframe.size(), built, qreply) &&
                    built && !qreply.empty();
            };
            if (!checkTargetedQuery("opensidecar._companion-link._tcp.local.", 33) ||
                !checkTargetedQuery("opensidecar-host.local.", 28))
                return 1;
        }

        std::optional<OpenSidecar::NcmIpv6TcpPassiveOpen> hostListener;
        hostListener.emplace(hostMac, hostAddr, uint16_t{49160}, 0x53431001u, limits, limits, uint16_t{10});
        OpenSidecar::Ipv6TcpEthernetConfig clientTcpCfg{};
        clientTcpCfg.SourceMac = peerMac; clientTcpCfg.SourceAddress = peerAddr;
        clientTcpCfg.SourcePort = 51000;
        clientTcpCfg.DestinationMac = hostMac; clientTcpCfg.DestinationAddress = hostAddr;
        clientTcpCfg.DestinationPort = 49160;
        OpenSidecar::NcmIpv6TcpDuplexStream peerTcp(clientTcpCfg, 0x11223344u, limits, limits, uint16_t{20});
        OpenSidecar::CompanionNcmDuplexPairVerify peerPv(peerClient, peerTcp, true);
        std::unique_ptr<OpenSidecar::NativeCompanionPairVerifyServerSession> hostSession;

        std::vector<std::vector<uint8_t>> toServer, toClient;
        {
            std::vector<uint8_t> initOut;
            if (!peerPv.Start(initOut) || initOut.empty()) return 1;
            peerPv.OutputWriteCompleted();
            toServer.push_back(std::move(initOut));
        }
        for (int turn = 0; turn < 24; ++turn)
        {
            if (peerPv.CurrentState() == OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified &&
                hostSession && hostSession->PairVerify.CurrentState() == OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified)
                break;
            std::vector<std::vector<uint8_t>> batchToServer;
            batchToServer.swap(toServer);
            for (const auto& pkt : batchToServer)
            {
                std::vector<uint8_t> sOut;
                if (!hostSession)
                {
                    if (!hostListener->ReadCompleted(pkt.data(), pkt.size(), true, sOut)) return 1;
                    if (!sOut.empty())
                    {
                        hostListener->OutputWriteCompleted();
                        toClient.push_back(std::move(sOut));
                    }
                    if (hostListener->CurrentState() == OpenSidecar::Ipv6TcpPassiveOpen::State::Established)
                    {
                        auto conn = std::make_unique<OpenSidecar::NativeCompanionPairVerifyServerSession>(
                            hostServer, true, limits, limits);
                        std::vector<uint8_t> initOut;
                        if (!hostListener->TakeAcceptedStream(conn->TcpStream) ||
                            !conn->PairVerify.StartAsServerOnEstablishedTcp(initOut) || !initOut.empty())
                            return 1;
                        hostSession = std::move(conn);
                    }
                }
                else
                {
                    if (!hostSession->PairVerify.ReadCompleted(pkt.data(), pkt.size(), true, sOut)) return 1;
                    if (!sOut.empty())
                    {
                        hostSession->PairVerify.OutputWriteCompleted();
                        toClient.push_back(std::move(sOut));
                    }
                }
            }
            if (hostSession)
            {
                std::vector<uint8_t> advOut;
                while (hostSession->PairVerify.AdvanceAfterWrite(advOut) && !advOut.empty())
                {
                    hostSession->PairVerify.OutputWriteCompleted();
                    toClient.push_back(std::move(advOut));
                    advOut.clear();
                }
            }
            std::vector<std::vector<uint8_t>> batchToClient;
            batchToClient.swap(toClient);
            for (const auto& pkt : batchToClient)
            {
                std::vector<uint8_t> cOut;
                if (!peerPv.ReadCompleted(pkt.data(), pkt.size(), true, cOut)) return 1;
                if (!cOut.empty())
                {
                    peerPv.OutputWriteCompleted();
                    toServer.push_back(std::move(cOut));
                }
            }
            std::vector<uint8_t> pAdv;
            while (peerPv.AdvanceAfterWrite(pAdv) && !pAdv.empty())
            {
                peerPv.OutputWriteCompleted();
                toServer.push_back(std::move(pAdv));
                pAdv.clear();
            }
        }
        const bool ok = peerPv.CurrentState() == OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified &&
            hostSession && hostSession->PairVerify.CurrentState() == OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified;
        hostSession.reset();
        hostListener.reset();
        hostAdvertiser.reset();
        std::printf("{\"rdlink_host_discover_self_test\":%s}\n", ok ? "true" : "false");
        return ok ? 0 : 1;
    }

    if (argc >= 2 && wcscmp(argv[1], L"--validate-companion-host-irk") == 0)
    {
        if (argc != 6) return 2;
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            std::string binding;
            {
                std::ifstream file(argv[2], std::ios::binary);
                if (!file) return 2;
                std::string content((std::istreambuf_iterator<char>(file)),
                    std::istreambuf_iterator<char>());
                auto record = winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(content));
                binding = winrt::to_string(record.GetNamedString(L"usb_binding"));
            }
            OpenSidecar::CompanionPairVerifyClient client, rdLinkClient;
            const HRESULT clientHr = OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(
                argv[3], binding, client, OpenSidecar::CompanionM3ProofProfile::SignatureOnly);
            const HRESULT rdHr = OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(
                argv[3], binding, rdLinkClient);
            OpenSidecar::RapportCompanionLinkTxtProfile hostProfile{};
            OpenSidecar::CompanionLocalIdentity irkIdentity;
            DWORD profileErr = ERROR_SUCCESS;
            const bool profileOk = OpenSidecar::HostConfig::LoadCompanionHostProfile(
                argv[4], hostProfile, profileErr);
            const HRESULT irkHr = profileOk
                ? OpenSidecar::InitializeCompanionImportedIrkFromDpapiFile(argv[5], binding, irkIdentity)
                : HRESULT_FROM_WIN32(profileErr ? profileErr : ERROR_INVALID_DATA);
            OpenSidecar::RapportCompanionLinkAdvertisement adv{};
            HRESULT advHr = SUCCEEDED(irkHr)
                ? OpenSidecar::BuildRapportCompanionLinkAdvertisement(irkIdentity.DeviceIrk.data(), hostProfile, adv)
                : irkHr;
            if (SUCCEEDED(advHr) && !OpenSidecar::ValidateRapportCompanionLinkAdvertisement(adv))
                advHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            OpenSidecar::CompanionPairVerifyServer server;
            const HRESULT srvHr = SUCCEEDED(advHr)
                ? OpenSidecar::InitializeCompanionImportedServerFromDpapiFile(argv[3], binding, server)
                : advHr;
            OpenSidecar::NcmNtb16Limits ncmLimits{};
            ncmLimits.MaxSize = 16384;
            ncmLimits.Divisor = 4;
            ncmLimits.Remainder = 0;
            ncmLimits.Alignment = 4;
            ncmLimits.MaxDatagrams = 16;
            ncmLimits.MaxFrame = 2048;
            OpenSidecar::Ipv6UdpEthernetConfig net{};
            net.SourceMac = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
            net.SourceAddress = { 0xFE, 0x80, 0,0,0,0,0,0, 0,0,0,0,0,0,0,1 };
            OpenSidecar::NcmIpv6CompanionLinkAdvertiser advertiser(
                net, ncmLimits, 1, "OpenSidecar", "opensidecar-host.local.", 49160, adv);
            std::vector<uint8_t> advNtb;
            const bool advBuilt = SUCCEEDED(srvHr) && advertiser.IsValid() && advertiser.BuildAnnouncementNtb(advNtb);
            std::string rpMacAscii, rpFlAscii;
            for (const auto& kv : adv.TxtItems)
            {
                if (kv.first == L"rpMac")
                    for (wchar_t c : kv.second) rpMacAscii.push_back(static_cast<char>(c));
                if (kv.first == L"rpFl")
                    for (wchar_t c : kv.second) rpFlAscii.push_back(static_cast<char>(c));
            }
            std::printf("{\"validate_host_irk\":true,\"client_hr\":\"0x%08lX\",\"rd_hr\":\"0x%08lX\",\"profile_ok\":%s,\"irk_hr\":\"0x%08lX\",\"adv_hr\":\"0x%08lX\",\"srv_hr\":\"0x%08lX\",\"adv_ntb_built\":%s,\"adv_ntb_bytes\":%zu,\"rpMac\":\"%s\",\"rpFl\":\"%s\",\"txt_keys\":%zu}\n",
                static_cast<unsigned long>(clientHr), static_cast<unsigned long>(rdHr),
                profileOk ? "true" : "false", static_cast<unsigned long>(irkHr),
                static_cast<unsigned long>(advHr), static_cast<unsigned long>(srvHr),
                advBuilt ? "true" : "false", advNtb.size(),
                rpMacAscii.c_str(), rpFlAscii.c_str(), adv.TxtItems.size());
            winrt::uninit_apartment();
            return (SUCCEEDED(clientHr) && SUCCEEDED(rdHr) && SUCCEEDED(srvHr) && advBuilt) ? 0 : 5;
        }
        catch (...)
        {
            std::printf("{\"validate_host_irk\":false,\"exception\":true}\n");
            return 2;
        }
    }
    if (argc == 2 && wcscmp(argv[1], L"--check-pairing-runtime") == 0)
    {
        OpenSidecar::Companion::CompanionSrp3072Client provider;
        const bool available = provider.ProviderAvailable();
        std::wprintf(L"{\"pairing_runtime_ready\":%s,\"device_accessed\":false}\n",
            available ? L"true" : L"false");
        return available ? 0 : 2;
    }
    if (argc == 2 && wcscmp(argv[1], L"--sidecar-display-init-profile-self-test") == 0)
    {
        if (!TestSidecarDisplayInitProfileLoader())
        {
            std::fwprintf(stderr, L"Sidecar display-init profile loader self-test failed.\n");
            return 1;
        }
        std::wprintf(L"Observed display-init profile encoding and validation passed without device access.\n");
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--validate-sidecar-display-init-profile") == 0)
    {
        OpenSidecar::SidecarDisplayInit profile{};
        std::string versionStorage;
        DWORD profileError = ERROR_SUCCESS;
        if (!LoadSidecarDisplayInitProfile(argv[2], profile, versionStorage, profileError))
        {
            std::fwprintf(stderr, L"Invalid observed Sidecar display-init profile (Win32 error %lu). No device request was sent.\n",
                static_cast<unsigned long>(profileError));
            return 2;
        }
        std::wprintf(L"{\"profile_valid\":true,\"avc_offer_bytes\":%zu,\"defaults_fields\":%zu,\"sidecar_version_length\":%zu,\"device_accessed\":false}\n",
            profile.AvcOffer.size(), profile.Defaults.Dictionary.size(), versionStorage.size());
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--ncm-notification-self-test") == 0)
    {
        OpenSidecar::NcmNotificationDrainResult drain{};
        UCHAR link[] = {0xA1, 0, 1, 0, 4, 0, 0, 0};
        UCHAR speed[16] = {0xA1, 0x2A, 0, 0, 4, 0, 8, 0};
        drain.Record(link, sizeof(link), 4);
        const bool linkUp = drain.LastNetworkConnectValue == 1;
        link[2] = 0;
        drain.Record(link, 3, 4);
        drain.Record(link, sizeof(link), 5);
        drain.Record(speed, 8, 4);
        const bool retainedLink = drain.LastNetworkConnectValue == 1;
        drain.Record(link, sizeof(link), 4);
        drain.Record(speed, sizeof(speed), 4);
        const bool ok = linkUp && retainedLink && drain.LastNetworkConnectValue == 0 &&
            drain.Drained == 6 && drain.NetworkConnection == 2 &&
            drain.ConnectionSpeedChange == 1 && drain.Other == 3;
        std::wprintf(L"NCM notification classification %ls.\n", ok ? L"passed" : L"failed");
        return ok ? 0 : 1;
    }
    if (argc == 2 && wcscmp(argv[1], L"--ncm-ra-self-test") == 0)
    {
        const std::array<uint8_t, 6> hostMac{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
        const std::array<uint8_t, 16> hostIp{ 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE };
        const auto prefix = OpenSidecar::DeriveNcmHostUlaPrefix64(hostIp);
        std::vector<uint8_t> raFrame;
        OpenSidecar::Ipv6Icmpv6EthernetPacket parsed{};
        const bool ok = prefix[0] == 0xFD && prefix[7] == 0x01 &&
            OpenSidecar::BuildIpv6RouterAdvertisementEthernetFrame(hostMac, hostIp, prefix, raFrame) &&
            OpenSidecar::ParseIpv6Icmpv6EthernetFrame(raFrame.data(), raFrame.size(), parsed) &&
            parsed.HopLimit == 255 && parsed.Payload.size() == 56 &&
            parsed.Payload[0] == 134 && parsed.Payload[16] == 1 && parsed.Payload[24] == 3 &&
            parsed.Payload[26] == 64 && parsed.Payload[27] == 0xC0 &&
            std::equal(prefix.begin(), prefix.end(), parsed.Payload.begin() + 40);
        std::wprintf(L"NCM IPv6 Router Advertisement self-test %ls.\n", ok ? L"passed" : L"failed");
        return ok ? 0 : 1;
    }
    if (argc == 2 && wcscmp(argv[1], L"--ncm-neighbor-retry-self-test") == 0)
    {
        if (!TestNcmNeighborRetrySelfTest())
        {
            std::fwprintf(stderr, L"NCM neighbor retry and discovery ordering checks failed.\n");
            return 1;
        }
        std::wprintf(L"NCM endpoint tuple ordering, delayed-candidate wait, RDLink wait ordering, and retransmission sequencing passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--remoted-rsd-self-test") == 0)
    {
        if (!OpenSidecar::RemoteXpc::RunRemoteXpcRsdSelfTest())
        {
            std::fwprintf(stderr, L"RemoteXPC RSD HTTP/2 handshake self-test failed.\n");
            return 1;
        }
        std::wprintf(L"RemoteXPC binary encoding and HTTP/2 RSD handshake self-test passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--hidrelay-input-bridge-self-test") == 0)
    {
        if (!OpenSidecar::TestHidRelayInputBridge())
        {
            std::fwprintf(stderr, L"HIDRelay input regression failed.\n");
            return 1;
        }
        std::wprintf(L"HIDRelay input bridge self-test passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--companion-homekit-profile-self-test") == 0)
    {
        if (!TestCompanionHostHomeKitProfileValidation())
        {
            std::fwprintf(stderr, L"Companion HomeKit host-profile validation failed.\n");
            return 1;
        }
        std::wprintf(L"Companion HomeKit host-profile validation passed.\n");
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--validate-nwpath-stream-profile") == 0)
    {
        NwPathStreamProfile profile{};
        DWORD profileError = ERROR_SUCCESS;
        if (!LoadNwPathStreamProfile(argv[2], profile, profileError))
        {
            std::fwprintf(stderr, L"Invalid NWPath stream profile (Win32 error %lu). No device request was sent.\n",
                static_cast<unsigned long>(profileError));
            return 2;
        }
        std::wprintf(L"{\"profile_valid\":true,\"stream_id_length\":%zu,\"stream_flags\":%lu,\"traffic_flags\":%lu,\"service_type_present\":%ls,\"rtp_packetizer_profile_present\":%ls}\n",
            profile.StreamId.size(), static_cast<unsigned long>(profile.StreamFlags),
            static_cast<unsigned long>(profile.TrafficFlags), profile.ServiceType ? L"true" : L"false",
            profile.RtpPayloadType && profile.RtpMaxPacketSize ? L"true" : L"false");
        return 0;
    }
    const bool companionPairing = argc >= 2 &&
        (wcscmp(argv[1], L"--companion-pair-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-pair-ncm2") == 0 ||
            wcscmp(argv[1], L"--companion-resume-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-resume-ncm2") == 0 ||
            wcscmp(argv[1], L"--companion-pair-type10-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-resume-type10-ncm4") == 0);
    const bool detailedPairingResult = argc == 9 &&
        wcscmp(argv[1], L"--companion-pair-ncm4") == 0 &&
        wcscmp(argv[8], L"--detailed-result") == 0;
    const bool type10Pairing = argc >= 2 &&
        (wcscmp(argv[1], L"--companion-pair-type10-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-resume-type10-ncm4") == 0);
    const bool companionResume = argc >= 2 &&
        (wcscmp(argv[1], L"--companion-resume-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-resume-ncm2") == 0 ||
            wcscmp(argv[1], L"--companion-resume-type10-ncm4") == 0);
    const bool rdLinkRouteDiscovery = argc >= 2 &&
        (wcscmp(argv[1], L"--rdlink-route-ncm4") == 0 || wcscmp(argv[1], L"--rdlink-route-ncm2") == 0);
    const bool discoveryOnly = argc >= 2 &&
        (wcscmp(argv[1], L"--ncm4") == 0 || wcscmp(argv[1], L"--ncm2") == 0 || rdLinkRouteDiscovery);
    const bool ncmWatch = argc >= 2 &&
        (wcscmp(argv[1], L"--winusb-ncm-watch-preflight") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-admission") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-route") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-route-pump") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-relay-open") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-display-service") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-display-init") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-display-media") == 0);
    const bool ncmWatchAdmission = argc >= 2 &&
        wcscmp(argv[1], L"--winusb-ncm-watch-admission") == 0;
    const bool ncmWatchRelayOpen = argc >= 2 &&
        wcscmp(argv[1], L"--winusb-ncm-watch-relay-open") == 0;
    const bool ncmWatchDisplayServiceRequest = argc >= 2 &&
        (wcscmp(argv[1], L"--winusb-ncm-watch-display-service") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-display-init") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-display-media") == 0);
    const bool ncmWatchDisplayInit = argc >= 2 &&
        (wcscmp(argv[1], L"--winusb-ncm-watch-display-init") == 0 ||
            wcscmp(argv[1], L"--winusb-ncm-watch-display-media") == 0);
    const bool ncmWatchDisplayMedia = argc >= 2 &&
        wcscmp(argv[1], L"--winusb-ncm-watch-display-media") == 0;
    const bool ncmWatchRoutePump = argc >= 2 &&
        wcscmp(argv[1], L"--winusb-ncm-watch-route-pump") == 0;
    const bool ncmWatchRoute = argc >= 2 &&
        (wcscmp(argv[1], L"--winusb-ncm-watch-route") == 0 ||
            ncmWatchRelayOpen || ncmWatchRoutePump || ncmWatchDisplayServiceRequest);
    const bool remoteDisplayConnect = argc >= 2 &&
        (wcscmp(argv[1], L"--remoted-connect-ncm4") == 0 ||
            wcscmp(argv[1], L"--remoted-connect-ncm2") == 0);
    const bool remotedRsdConnect = argc >= 2 &&
        (wcscmp(argv[1], L"--remoted-rsd-ncm4") == 0 ||
            wcscmp(argv[1], L"--remoted-rsd-ncm2") == 0);
    const bool companionVerify = argc >= 2 &&
        (wcscmp(argv[1], L"--companion-verify-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-verify-ncm2") == 0);
    const bool rdLinkHostAdvertise = argc >= 2 &&
        (wcscmp(argv[1], L"--rdlink-host-discover-ncm4") == 0 ||
            wcscmp(argv[1], L"--rdlink-host-relay-display-ncm4") == 0);
    const bool rdLinkDiscoveryOnly =
        (argc >= 2 && wcscmp(argv[1], L"--rdlink-host-discover-ncm4") == 0) ||
        (argc >= 2 && wcscmp(argv[1], L"--rdlink-discover-ncm4") == 0);
    const bool enrolledDisplay = argc >= 2 &&
        wcscmp(argv[1], L"--rdlink-enrolled-relay-display-ncm4") == 0;
    const bool rdLinkRelayDisplay = argc >= 2 &&
        (enrolledDisplay || wcscmp(argv[1], L"--rdlink-relay-display-auto-ncm4") == 0 ||
            wcscmp(argv[1], L"--rdlink-host-relay-display-ncm4") == 0);
    const bool rdLinkAutoSystemInfo = rdLinkRelayDisplay ||
        (argc >= 2 && wcscmp(argv[1], L"--rdlink-systeminfo-auto-ncm4") == 0);
    const bool rdLinkUnicastDiscovery = rdLinkDiscoveryOnly || rdLinkAutoSystemInfo;
    const bool rdLinkSystemInfoProbe = argc >= 2 &&
        (wcscmp(argv[1], L"--rdlink-systeminfo-ncm4") == 0 || rdLinkAutoSystemInfo);
    uint16_t diagnosticRdLinkPort = 0;
    if (rdLinkSystemInfoProbe && !rdLinkAutoSystemInfo)
    {
        if (argc != 6) return 2;
        wchar_t* portEnd = nullptr;
        const unsigned long port = wcstoul(argv[5], &portEnd, 10);
        if (!argv[5][0] || !portEnd || *portEnd || port == 0 || port > 65535) return 2;
        diagnosticRdLinkPort = static_cast<uint16_t>(port);
    }
    const bool rdLinkStreamStart = argc >= 2 &&
        (wcscmp(argv[1], L"--rdlink-streamstart-ncm4") == 0 ||
            wcscmp(argv[1], L"--rdlink-streamstart-ncm2") == 0);
    const bool rdLinkMediaRuntimeRequested = rdLinkStreamStart && argc == 7 &&
        OpenSidecar::GetDiagnosticUnverifiedMediaUuidArgument(argv[6]) != nullptr;
    const bool rdLinkVerify = argc >= 2 &&
        (wcscmp(argv[1], L"--rdlink-verify-ncm4") == 0 ||
            wcscmp(argv[1], L"--rdlink-verify-ncm2") == 0 || rdLinkStreamStart || rdLinkSystemInfoProbe || rdLinkUnicastDiscovery);
    const bool companionHost = argc >= 2 &&
        (wcscmp(argv[1], L"--companion-host-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-host-ncm2") == 0 ||
            wcscmp(argv[1], L"--companion-host-pointer-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-host-pointer-ncm2") == 0 ||
            wcscmp(argv[1], L"--winusb-companion-host-ncm4") == 0 ||
            wcscmp(argv[1], L"--winusb-companion-host-pointer-ncm4") == 0);
    const bool winUsbHost = argc >= 2 &&
        (wcscmp(argv[1], L"--winusb-companion-host-ncm4") == 0 ||
            wcscmp(argv[1], L"--winusb-companion-host-pointer-ncm4") == 0);
    const bool companionPointerInputRequested = argc >= 2 &&
        (wcscmp(argv[1], L"--companion-host-pointer-ncm4") == 0 ||
            wcscmp(argv[1], L"--companion-host-pointer-ncm2") == 0 ||
            wcscmp(argv[1], L"--winusb-companion-host-pointer-ncm4") == 0);
    const bool companionHostMediaRuntimeRequested = companionHost && argc == 9 &&
        OpenSidecar::GetDiagnosticUnverifiedMediaUuidArgument(argv[8]) != nullptr;
    const bool verifyCommand = companionVerify || rdLinkVerify;
    bool companionVerifySignatureOnly = false;
    bool companionVerifyOmitAuth = false;
    bool callbackFlags1 = false;
    bool callbackSessionStart = false;
    bool companionVerifyM3ProfileValid = true;
    bool seenM3 = false, seenAuth = false;
    if (companionVerify) for (int i = 5; i < argc; ++i)
    {
        if (!seenM3 && (wcscmp(argv[i], L"--m3-profile=signature-only") == 0 ||
            wcscmp(argv[i], L"--m3-profile=ordinary") == 0))
        {
            seenM3 = true;
            companionVerifySignatureOnly = wcscmp(argv[i], L"--m3-profile=signature-only") == 0;
        }
        else if (!seenAuth && wcscmp(argv[i], L"--auth-field=omit") == 0)
        { seenAuth = true; companionVerifyOmitAuth = true; }
        else if (!callbackFlags1 && wcscmp(argv[i], L"--callback-flags1") == 0)
        { callbackFlags1 = true; }
        else if (!callbackSessionStart && wcscmp(argv[i], L"--session-start") == 0)
        { callbackSessionStart = true; }
        else companionVerifyM3ProfileValid = false;
    }
    if (callbackSessionStart && !callbackFlags1) companionVerifyM3ProfileValid = false;
    if (callbackFlags1) { companionVerifyOmitAuth = true; companionVerifySignatureOnly = true; }
    // A Windows enrollment must use ordinary authenticated Pair-Verify on
    // both connections. Keep the existing profile limited to import commands.
    if (rdLinkVerify && !enrolledDisplay) {
        callbackFlags1 = true;
        companionVerifyOmitAuth = true;
        companionVerifySignatureOnly = true;
    }
    if ((!discoveryOnly && !ncmWatch && !remoteDisplayConnect && !remotedRsdConnect && !verifyCommand && !companionPairing && !companionHost) ||
        (discoveryOnly && (argc < 2 || argc > 3)) ||
        (ncmWatch && (ncmWatchDisplayInit ? argc != 8 :
            (ncmWatchRoute ? argc != 7 : argc != 6))) ||
        ((remoteDisplayConnect || remotedRsdConnect) && (argc < 2 || argc > 3)) ||
        (verifyCommand && (rdLinkStreamStart ? (argc != 6 && argc != 7)
            : (companionVerify ? (argc < 5 || argc > 9)
                : (rdLinkHostAdvertise ? argc != 7
                    : (rdLinkSystemInfoProbe && !rdLinkAutoSystemInfo ? argc != 6 : argc != 5))))) ||
        (companionVerify && !companionVerifyM3ProfileValid) ||
        (rdLinkStreamStart && argc == 7 && !rdLinkMediaRuntimeRequested) ||
        (companionPairing && argc != 8 && !detailedPairingResult) ||
        (companionHost && argc != 7 && argc != 8 && argc != 9) ||
        (companionHost && argc == 9 && !companionHostMediaRuntimeRequested))
    {
        std::fwprintf(stderr, L"Usage:\n"
            L"  OpenSidecarNativeProbe.exe --check-pairing-runtime (offline OpenSSL 3 availability check)\n"
            L"  OpenSidecarNativeProbe.exe --rdlink-enrolled-relay-display-ncm4 <seconds> <target.json> <enrolled-result.dpapi>\n"
            L"  OpenSidecarNativeProbe.exe --sidecar-display-init-profile-self-test (offline profile-loader check)\n"
            L"  OpenSidecarNativeProbe.exe --validate-sidecar-display-init-profile <observed-display-init.json> (no device access)\n"
            L"  OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile <profile.json> (no device access)\n"
            L"  OpenSidecarNativeProbe.exe --ncm4|--ncm2 [seconds 3..30]\n"
            L"  OpenSidecarNativeProbe.exe --remoted-connect-ncm4|--remoted-connect-ncm2 [seconds 5..30] (TCP handshake only)\n"
            L"  OpenSidecarNativeProbe.exe --remoted-rsd-ncm4|--remoted-rsd-ncm2 [seconds 5..30] (RemoteXPC HTTP/2 RSD handshake)\n"
            L"  OpenSidecarNativeProbe.exe --remoted-rsd-self-test (offline RemoteXPC RSD self-test)\n"
            L"  OpenSidecarNativeProbe.exe --companion-verify-ncm4|--companion-verify-ncm2 <seconds 5..30> <credential-target.json> <credential-result.dpapi> [--m3-profile=signature-only|--m3-profile=ordinary] [--auth-field=omit] [--callback-flags1 [--session-start]]\n"
            L"  OpenSidecarNativeProbe.exe --rdlink-verify-ncm4|--rdlink-verify-ncm2 <seconds 5..30> <credential-target.json> <credential-result.dpapi>\n"
            L"  OpenSidecarNativeProbe.exe --rdlink-streamstart-ncm4|--rdlink-streamstart-ncm2 <seconds 5..30> <credential-target.json> <credential-result.dpapi> <nwpath-stream-profile.json> [--diagnostic-unverified-media-uuid=<uuid>]\n"
            L"  OpenSidecarNativeProbe.exe --companion-host-ncm4|--companion-host-ncm2 <seconds 10..300> <credential-target.json> <credential-result.dpapi> <host-profile.json> <native-self-info.json> [nwpath-stream-profile.json [--diagnostic-unverified-media-uuid=<uuid>]]\n"
            L"  OpenSidecarNativeProbe.exe --winusb-companion-host-ncm4 <same arguments; requires MI_04/MI_05 already bound to WinUSB and its application interface GUID registered>\n"
            L"  OpenSidecarNativeProbe.exe --winusb-companion-host-pointer-ncm4 <same arguments; opt-in case-4 pointer injection over WinUSB to one attached OpenSidecar display>\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-preflight <credential-target.json> <credential-result.dpapi> <host-profile.json> <native-self-info.json> (watch for Apple NCM MI_04/MI_05; opens the exact discovered pair and performs NCM setup when present; Ctrl+C stops)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-admission <same arguments> (opt-in: additionally sends IPv6 DAD and attempts Companion Link admission for up to 120 seconds when a pair appears; does not start Sidecar media)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-route <credential-target.json> <credential-result.dpapi> <host-profile.json> <native-self-info.json> <nwpath-stream-profile.json> (opt-in: discovery, Companion admission, Rapport control, and authenticated RDLink route only; never starts media)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-route-pump <same arguments> (opt-in: keep authenticated Companion and RDLink Rapport sessions alive; answer only validated _systemInfo requests; no SidecarCore transfer or media)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-relay-open <same arguments> (diagnostic: sends one Relay type-3 open, then receives bounded same-channel type-7 transfers; reports metadata only, no init/media send or admission/video claim)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-display-service <same arguments> (opt-in: sends Relay open then SidecarCore Display type-1 and waits for matching type-2 accept; no display-init transfer or video claim)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-display-init <credential-target.json> <credential-result.dpapi> <host-profile.json> <native-self-info.json> <nwpath-stream-profile.json> <observed-display-init.json> (opt-in: after correlated type-2, sends one observed init and waits for its correlated AVC answer; does not claim admission or video)\n"
            L"  OpenSidecarNativeProbe.exe --winusb-ncm-watch-display-media <same arguments as display-init; NWPath profile must also include observed RTP fields> (opt-in: after a correlated AVC answer, prepares the same-session media runtime and bridges UMDF AVC frames over NCM; admission and displayed video remain unverified)\n"
            L"  OpenSidecarNativeProbe.exe --companion-host-pointer-ncm4|--companion-host-pointer-ncm2 <same arguments; opt-in case-4 pointer injection to one attached OpenSidecar display>\n"
            L"  OpenSidecarNativeProbe.exe --companion-pair-ncm4|--companion-pair-ncm2 <discovery-seconds 3..30> <pairing-seconds 5..300> <credential-target.json> <native-self-info.json> <new-pending.dpapi> <new-result.dpapi> [--detailed-result (NCM4 only)]\n"
            L"  OpenSidecarNativeProbe.exe --companion-resume-ncm4|--companion-resume-ncm2 <discovery-seconds 3..30> <pairing-seconds 5..300> <credential-target.json> <native-self-info.json> <existing-pending.dpapi> <new-result.dpapi>\n"
            L"  OpenSidecarNativeProbe.exe --companion-pair-type10-ncm4|--companion-resume-type10-ncm4 <same arguments as pair/resume>\n"
            L"Diagnostic commands require the diagnostic driver already bound; WinUSB host mode requires its user-mode interfaces already bound and registered. Both require configuration 5 selected and NCM active.\n"
            L"The verify command additionally requires a matching, user-protected Companion auth-8 enrollment result.\n"
            L"Optional media mode is diagnostic only. Its CLI UUID is unverified and is not proven to belong to the authenticated peer/session; it does not accept streamID or Companion counters. It sends the driver AVC pipe to the iPad but does not itself verify admission or displayed video.\n"
            L"RDLink verify also requires discovery to resolve both service routes and the same trusted credential to verify both flows; the authenticated Companion Link remains active during RDLink Pair-Verify.\n"
            L"Pair-Verify sends M1 only after the credential and USB binding have been validated. The Companion verify-only operation stops at Companion authentication; the RDLink verify operation checks the second Pair-Verify separately.\n"
            L"Type 10 requires a trusted externally provisioned UUIDString secret; it is never generated or logged.\n"
            L"The Pair-Setup operation tries source-guided _sessionStart and _systemInfo, then listens 15 seconds for an iPad-originated Rapport request; none proves Sidecar admission or video.\n");
        return 2;
    }
    if (ncmWatch)
    {
        NwPathStreamProfile streamProfile{};
        DWORD profileError = ERROR_SUCCESS;
        if (ncmWatchRoute && !LoadNwPathStreamProfile(argv[6], streamProfile, profileError))
        {
            std::fwprintf(stderr, L"Invalid NWPath stream profile (Win32 error %lu). No device request was sent.\n",
                static_cast<unsigned long>(profileError));
            return 2;
        }
        if (ncmWatchRoute && streamProfile.StreamId.size() > 128)
        {
            std::fwprintf(stderr, L"NWPath stream ID exceeds the route protocol limit of 128 bytes. No device request was sent.\n");
            return 2;
        }
        if (ncmWatchDisplayMedia && !streamProfile.HasObservedRtpProfile())
        {
            std::fwprintf(stderr, L"Display-media mode requires explicit observed RTP payload type, packet size, SSRC, initial sequence, rollover counter, and clear-prefix length in the NWPath profile. No device request was sent.\n");
            return 2;
        }
        OpenSidecar::SidecarDisplayInit displayInitProfile{};
        std::string displayInitVersionStorage;
        if (ncmWatchDisplayInit && !LoadSidecarDisplayInitProfile(argv[7],
                displayInitProfile, displayInitVersionStorage, profileError))
        {
            std::fwprintf(stderr, L"Invalid observed Sidecar display-init profile (Win32 error %lu). No device request was sent.\n",
                static_cast<unsigned long>(profileError));
            return 2;
        }
        if (ncmWatchDisplayInit)
            displayInitProfile.Version = displayInitVersionStorage;
        OpenSidecar::H264RtpPacketizerConfig observedPacketizer{};
        size_t observedRtpClearPrefixLength = 0;
        if (streamProfile.HasObservedRtpProfile())
        {
            observedPacketizer.PayloadType = *streamProfile.RtpPayloadType;
            observedPacketizer.Ssrc = *streamProfile.RtpSsrc;
            observedPacketizer.MaxPacketSize = *streamProfile.RtpMaxPacketSize;
            observedPacketizer.InitialSequence = *streamProfile.RtpInitialSequence;
            observedPacketizer.InitialRolloverCounter = *streamProfile.RtpInitialRolloverCounter;
            observedRtpClearPrefixLength = *streamProfile.RtpClearPrefixLength;
        }
        return static_cast<int>(RunNcmWatchMode(std::wstring(argv[2]),
            std::wstring(argv[3]), std::wstring(argv[4]), std::wstring(argv[5]),
            ncmWatchAdmission, ncmWatchRoute,
            ncmWatchRelayOpen || ncmWatchDisplayServiceRequest,
            ncmWatchRoutePump, ncmWatchDisplayServiceRequest,
            ncmWatchDisplayInit, ncmWatchDisplayMedia,
            std::move(displayInitProfile),
            std::move(displayInitVersionStorage),
            std::move(streamProfile.StreamId),
            streamProfile.StreamFlags, streamProfile.TrafficFlags,
            std::move(streamProfile.ServiceType),
            observedPacketizer, observedRtpClearPrefixLength));
    }
    DWORD budgetMs = 8000;
    DWORD pairSetupBudgetMs = 0;
    if ((discoveryOnly && argc == 3 && !ParseSeconds(argv[2], budgetMs)) ||
        ((remoteDisplayConnect || remotedRsdConnect) && argc == 3 && !ParseVerifySeconds(argv[2], budgetMs)) ||
        (verifyCommand && !ParseVerifySeconds(argv[2], budgetMs)) ||
        (companionHost && !ParseCompanionHostSeconds(argv[2], budgetMs)) ||
        (companionPairing && (!ParseSeconds(argv[2], budgetMs) ||
            !ParsePairSetupSeconds(argv[3], pairSetupBudgetMs))))
    {
        std::fwprintf(stderr, L"Invalid duration: discovery 3..30 seconds, Pair-Verify 5..30 seconds, Pair-Setup 5..300 seconds, Companion host 10..300 seconds.\n");
        return 2;
    }
    if (companionHost && argc >= 8 && budgetMs < 15000)
    {
        std::fwprintf(stderr, L"RDLink-enabled Companion host mode requires at least 15 seconds: 5 seconds for RDLink discovery and 10 seconds for the host session. No device request was sent.\n");
        return 2;
    }
    OpenSidecar::CallerSuppliedSidecarSessionId mediaSessionId{};
    if (rdLinkMediaRuntimeRequested || companionHostMediaRuntimeRequested)
    {
        std::string mediaSessionUuid;
        const wchar_t* mediaUuidArgument = OpenSidecar::GetDiagnosticUnverifiedMediaUuidArgument(
            rdLinkMediaRuntimeRequested ? argv[6] : argv[8]);
        std::fwprintf(stderr, L"DIAGNOSTIC MEDIA MODE: the supplied media UUID is unverified and must not be treated as production-correlated identity. Admission and displayed video remain unverified.\n");
        for (const wchar_t* c = mediaUuidArgument; *c; ++c)
        {
            if (*c > 0x7f)
            {
                std::fwprintf(stderr, L"Media UUID must be an ASCII UUIDString. No device request was sent.\n");
                return 2;
            }
            mediaSessionUuid.push_back(static_cast<char>(*c));
        }
        if (FAILED(OpenSidecar::CallerSuppliedSidecarSessionId::Parse(
                mediaSessionUuid, mediaSessionId)))
        {
            std::fwprintf(stderr, L"Media UUID is invalid. No device request was sent.\n");
            return 2;
        }
    }
    std::wstring pendingCredentialPath, resultCredentialPath;
    if (companionPairing && !PrepareCredentialPaths(argv[6], argv[7], companionResume,
            pendingCredentialPath, resultCredentialPath))
    {
        std::fwprintf(stderr, L"Fresh pairing requires two distinct new files; resume requires one existing regular pending file and a distinct new result file in non-reparse directories. No device request was sent.\n");
        return 2;
    }
    NwPathStreamProfile nwPathStreamProfile{};
    DWORD nwPathStreamProfileError = ERROR_SUCCESS;
    const bool outboundNwPathEnabled = companionHost && argc >= 8;
    const bool rdLinkStreamProfileEnabled = rdLinkStreamStart;
    if ((outboundNwPathEnabled || rdLinkStreamProfileEnabled) && !LoadNwPathStreamProfile(
            std::wstring(argv[outboundNwPathEnabled ? 7 : 5]),
            nwPathStreamProfile, nwPathStreamProfileError))
    {
        std::fwprintf(stderr, L"Invalid NWPath stream profile (Win32 error %lu). No device request was sent.\n",
            static_cast<unsigned long>(nwPathStreamProfileError));
        return 2;
    }
    if ((rdLinkMediaRuntimeRequested || companionHostMediaRuntimeRequested) &&
        (!nwPathStreamProfile.RtpPayloadType || !nwPathStreamProfile.RtpMaxPacketSize))
    {
        std::fwprintf(stderr, L"Media mode requires rtpPayloadType and rtpMaxPacketSize from a measured Sidecar media profile. No device request was sent.\n");
        return 2;
    }
    if (companionPairing && !HasInteractiveOperatorConsole())
    {
        std::fwprintf(stderr, L"Auth-8 Pair-Setup requires an interactive console for user-mediated secret entry. No device request was sent.\n");
        return 2;
    }
    if (companionPairing)
    {
        OpenSidecar::Companion::CompanionSrp3072Client srpProvider;
        if (!srpProvider.ProviderAvailable())
        {
            std::fwprintf(stderr, L"Pair-Setup cannot start: OpenSSL 3 %ls is missing or lacks required BIGNUM exports beside this executable. No device request was sent.\n",
                OpenSidecar::Companion::OpenSslCryptoDll);
            return 2;
        }
    }

    OpenSidecar::NativeProbeNcmChannel channel(winUsbHost);
    OpenSidecar::NativeSidecarNcmHostController<OpenSidecar::NativeProbeNcmChannel>
        hostController;
    bool hostConfigPrepared = false;
    bool hostConfigLoaded = false;
    bool hostTargetMatches = false;
    bool hostProfileLoaded = false;
    bool hostSelfInfoLoaded = false;
    DWORD hostConfigError = ERROR_SUCCESS;
    HRESULT hostCredentialHr = E_PENDING;
    DWORD error = ERROR_SUCCESS;
    const unsigned function = (wcscmp(argv[1], L"--ncm4") == 0 ||
        wcscmp(argv[1], L"--rdlink-route-ncm4") == 0 ||
        wcscmp(argv[1], L"--companion-host-ncm4") == 0 ||
        wcscmp(argv[1], L"--companion-host-pointer-ncm4") == 0 ||
        wcscmp(argv[1], L"--winusb-companion-host-pointer-ncm4") == 0 ||
        wcscmp(argv[1], L"--companion-verify-ncm4") == 0 ||
        wcscmp(argv[1], L"--rdlink-verify-ncm4") == 0 || rdLinkSystemInfoProbe || rdLinkUnicastDiscovery ||
        wcscmp(argv[1], L"--rdlink-streamstart-ncm4") == 0 ||
        wcscmp(argv[1], L"--remoted-connect-ncm4") == 0 ||
        wcscmp(argv[1], L"--remoted-rsd-ncm4") == 0 ||
        wcscmp(argv[1], L"--companion-pair-ncm4") == 0 ||
        wcscmp(argv[1], L"--companion-resume-ncm4") == 0 || type10Pairing ||
        winUsbHost) ? 1 : 0;
    bool winrtApartmentReady = false;
    if (winUsbHost)
    {
        if (!channel.Discover(function, error))
        {
            std::fwprintf(stderr, L"WinUSB NCM interface discovery failed (Win32 error %lu). No device request was sent.\n",
                static_cast<unsigned long>(error));
            return 3;
        }
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            winrtApartmentReady = true;
        }
        catch (const winrt::hresult_error& apartmentError)
        {
            std::wprintf(L"{\"companion_host\":\"not_started\",\"winrt_hresult\":0x%08lX}\n",
                static_cast<unsigned long>(apartmentError.code()));
            return 4;
        }
        OpenSidecar::HostConfig::LoadedHostConfig hostConfig{};
        hostConfigLoaded = OpenSidecar::HostConfig::LoadHostConfigFiles(
            std::wstring(argv[3]), std::wstring(argv[5]), std::wstring(argv[6]),
            channel.DeviceInstanceId(), hostConfig);
        hostTargetMatches = hostConfig.CredentialTargetLoaded;
        hostProfileLoaded = hostConfig.ProfileLoaded;
        hostSelfInfoLoaded = hostConfig.SelfInfoLoaded;
        hostConfigError = hostConfig.Error;
        hostCredentialHr = hostConfigLoaded
            ? hostController.Initialize(std::move(hostConfig), std::wstring(argv[4]),
                outboundNwPathEnabled) : HRESULT_FROM_WIN32(hostConfigError);
        hostConfigPrepared = true;
        if (!hostTargetMatches || !hostProfileLoaded || !hostSelfInfoLoaded ||
            FAILED(hostCredentialHr))
        {
            const DWORD code = !hostConfigLoaded ? hostConfigError :
                (HRESULT_FACILITY(hostCredentialHr) == FACILITY_WIN32
                    ? HRESULT_CODE(hostCredentialHr) : ERROR_GEN_FAILURE);
            std::wprintf(L"{\"companion_host\":\"not_started\",\"usb_target_matches\":%s,\"profile_loaded\":%s,\"self_info_loaded\":%s,\"credential_loaded\":false,\"win32_error\":%lu,\"credential_hresult\":\"0x%08lX\",\"advertisement_sent\":false}\n",
                hostTargetMatches ? L"true" : L"false",
                hostProfileLoaded ? L"true" : L"false",
                hostSelfInfoLoaded ? L"true" : L"false",
                static_cast<unsigned long>(code),
                static_cast<unsigned long>(hostCredentialHr));
            winrt::uninit_apartment();
            return 4;
        }
    }
    if (!channel.Open(function, error))
    {
        if (winUsbHost)
            std::fwprintf(stderr, channel.DeviceStateMayHaveChanged()
                ? L"WinUSB NCM session failed at %ls (Win32 error %lu). NCM settings may be partially applied; reconnect the iPad before retrying.\n"
                : L"WinUSB NCM session failed at %ls (Win32 error %lu). Read-only or initial NCM control requests may have reached the iPad.\n",
                channel.FailureStage(), static_cast<unsigned long>(error));
        else
            std::fwprintf(stderr, L"NCM interface unavailable at %ls (Win32 error %lu). No device request was sent.\n",
                channel.FailureStage(), static_cast<unsigned long>(error));
        if (winrtApartmentReady) winrt::uninit_apartment();
        return 3;
    }

    if (winUsbHost)
    {
        // Sanitized evidence for the interrupt-IN notification drain: endpoint
        // presence/count (device-free check) plus the live drain outcome. Counts
        // and a 0/1 connect flag only; no device identifiers.
        const auto drain = channel.NotificationDrain();
        std::fwprintf(stderr,
            L"WinUSB NCM notification drain: pipe=%ls endpoints=%u drained=%lu net_connection=%lu speed_change=%lu other=%lu last_connect=%u drain_error=%lu\n",
            drain.PipePresent ? L"present" : L"absent",
            static_cast<unsigned>(drain.InterruptEndpointCount),
            static_cast<unsigned long>(drain.Drained),
            static_cast<unsigned long>(drain.NetworkConnection),
            static_cast<unsigned long>(drain.ConnectionSpeedChange),
            static_cast<unsigned long>(drain.Other),
            static_cast<unsigned>(drain.LastNetworkConnectValue),
            static_cast<unsigned long>(channel.NotificationDrainError()));
    }

    if (companionHost)
    {
        if (!winrtApartmentReady)
        {
            try
            {
                winrt::init_apartment(winrt::apartment_type::multi_threaded);
                winrtApartmentReady = true;
            }
            catch (const winrt::hresult_error& apartmentError)
            {
                std::wprintf(L"{\"companion_host\":\"not_started\",\"winrt_hresult\":0x%08lX}\n",
                    static_cast<unsigned long>(apartmentError.code()));
                return 4;
            }
        }
        if (!hostConfigPrepared)
        {
            OpenSidecar::HostConfig::LoadedHostConfig hostConfig{};
            hostConfigLoaded = OpenSidecar::HostConfig::LoadHostConfigFiles(
                std::wstring(argv[3]), std::wstring(argv[5]), std::wstring(argv[6]),
                channel.DeviceInstanceId(), hostConfig);
            hostTargetMatches = hostConfig.CredentialTargetLoaded;
            hostProfileLoaded = hostConfig.ProfileLoaded;
            hostSelfInfoLoaded = hostConfig.SelfInfoLoaded;
            hostConfigError = hostConfig.Error;
            hostCredentialHr = hostConfigLoaded
                ? hostController.Initialize(std::move(hostConfig), std::wstring(argv[4]),
                    outboundNwPathEnabled) : HRESULT_FROM_WIN32(hostConfigError);
            hostConfigPrepared = true;
        }
        const auto& validatedHostConfig = hostController.Config();
        auto& sessionWorker = hostController.Worker();
        auto& rdLinkClient = sessionWorker.RdLinkClient();
        const HRESULT verifierHr = hostCredentialHr;
        const HRESULT rdLinkClientHr = outboundNwPathEnabled ? hostCredentialHr : S_OK;
        const HRESULT advertisementHr = hostCredentialHr;
        if (!hostTargetMatches || !hostProfileLoaded || !hostSelfInfoLoaded || FAILED(verifierHr) ||
            FAILED(rdLinkClientHr) || FAILED(advertisementHr))
        {
            const DWORD code = !hostConfigLoaded ? hostConfigError :
                FAILED(verifierHr) ? (HRESULT_FACILITY(verifierHr) == FACILITY_WIN32
                    ? HRESULT_CODE(verifierHr) : ERROR_GEN_FAILURE) :
                FAILED(rdLinkClientHr) ? (HRESULT_FACILITY(rdLinkClientHr) == FACILITY_WIN32
                    ? HRESULT_CODE(rdLinkClientHr) : ERROR_GEN_FAILURE) :
                FAILED(advertisementHr) ? (HRESULT_FACILITY(advertisementHr) == FACILITY_WIN32
                    ? HRESULT_CODE(advertisementHr) : ERROR_GEN_FAILURE) : ERROR_INVALID_DATA;
            std::wprintf(L"{\"companion_host\":\"not_started\",\"usb_target_matches\":%s,\"profile_loaded\":%s,\"self_info_loaded\":%s,\"credential_loaded\":false,\"win32_error\":%lu,\"credential_hresult\":\"0x%08lX\",\"advertisement_sent\":false}\n",
                hostTargetMatches ? L"true" : L"false",
                hostProfileLoaded ? L"true" : L"false",
                hostSelfInfoLoaded ? L"true" : L"false",
                static_cast<unsigned long>(code),
                static_cast<unsigned long>(hostCredentialHr));
            winrt::uninit_apartment();
            return 4;
        }

        const ULONGLONG discoveryStartedAt = GetTickCount64();
        DWORD hostBudgetMs = budgetMs;
        OpenSidecar::NativeNcmIpv6DadReport dad{};
        OpenSidecar::NativeNcmDiscoveryReport rdLinkDiscovery{};
        const OpenSidecar::DnsSdEndpoint* selectedRdLinkCandidate = nullptr;
        if (outboundNwPathEnabled)
        {
            const bool discovered = OpenSidecar::RunNativeNcmDiscovery(
                channel, 5000, rdLinkDiscovery, true, false) &&
                rdLinkDiscovery.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved &&
                HasUniqueNcmRdLinkCandidate(rdLinkDiscovery, selectedRdLinkCandidate);
            const ULONGLONG elapsed = GetTickCount64() - discoveryStartedAt;
            if (!discovered || elapsed >= budgetMs || budgetMs - elapsed < 10000)
            {
                std::wprintf(L"{\"companion_host\":\"not_started\",\"rdlink_discovery\":\"failed_or_ambiguous\",\"rdlink_route_resolved\":%s,\"win32_error\":%lu}\n",
                    rdLinkDiscovery.RdLinkNeighborResolved ? L"true" : L"false",
                    static_cast<unsigned long>(rdLinkDiscovery.Win32Error));
                winrt::uninit_apartment();
                return 5;
            }
            hostBudgetMs = static_cast<DWORD>(budgetMs - elapsed);
            dad.Status = OpenSidecar::NativeNcmIpv6DadReport::Result::Ready;
            dad.Win32Error = ERROR_SUCCESS;
            dad.InputTransferCount = rdLinkDiscovery.InputNtbCount;
            dad.OutputNtbCount = rdLinkDiscovery.OutputNtbCount;
            dad.LocalMac = rdLinkDiscovery.LocalMac;
            dad.LocalAddress = rdLinkDiscovery.LocalAddress;
        }
        else
        {
            dad = OpenSidecar::PrepareNativeNcmIpv6ServerAddress(channel);
        }
        if (dad.Status != OpenSidecar::NativeNcmIpv6DadReport::Result::Ready)
        {
            std::wprintf(L"{\"companion_host\":\"not_started\",\"ipv6_dad\":\"failed\",\"win32_error\":%lu}\n",
                static_cast<unsigned long>(dad.Win32Error));
            winrt::uninit_apartment();
            return 5;
        }
        const ULONGLONG startedAt = GetTickCount64();
        uint8_t random[10]{};
        if (BCryptGenRandom(nullptr, random, sizeof(random),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            std::wprintf(L"{\"companion_host\":\"not_started\",\"win32_error\":31}\n");
            winrt::uninit_apartment();
            return 5;
        }
        const uint16_t port = static_cast<uint16_t>(49152u +
            ((((uint16_t(random[0]) << 8) | random[1])) % 16384u));
        const uint32_t initialSequence = (uint32_t(random[2]) << 24) |
            (uint32_t(random[3]) << 16) | (uint32_t(random[4]) << 8) | random[5];
        SecureZeroMemory(random, sizeof(random));
        wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD computerNameLength = static_cast<DWORD>(std::size(computerName));
        if (!GetComputerNameW(computerName, &computerNameLength) || computerNameLength == 0)
        {
            std::wprintf(L"{\"companion_host\":\"not_started\",\"win32_error\":%lu}\n",
                static_cast<unsigned long>(GetLastError()));
            winrt::uninit_apartment();
            return 5;
        }
        std::string hostName;
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, computerName,
                static_cast<int>(computerNameLength), nullptr, 0, nullptr, nullptr))
        {
            std::wprintf(L"{\"companion_host\":\"not_started\",\"win32_error\":87}\n");
            winrt::uninit_apartment();
            return 5;
        }
        const int hostNameSize = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            computerName, static_cast<int>(computerNameLength), nullptr, 0, nullptr, nullptr);
        if (hostNameSize <= 0 || hostNameSize > 240)
        {
            winrt::uninit_apartment();
            return 5;
        }
        hostName.resize(static_cast<size_t>(hostNameSize));
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, computerName,
                static_cast<int>(computerNameLength), hostName.data(), hostNameSize,
                nullptr, nullptr) != hostNameSize)
        {
            winrt::uninit_apartment();
            return 5;
        }
        hostName += ".local.";
        OpenSidecar::Ipv6UdpEthernetConfig network{};
        network.SourceMac = dad.LocalMac;
        network.SourceAddress = dad.LocalAddress;
        const HRESULT admissionHr = hostController.Start(channel, network, "CLink",
            hostName, port, initialSequence, static_cast<uint16_t>(dad.OutputNtbCount),
            hostBudgetMs);
        const auto& host = hostController.Report();
        auto* authenticatedConnection = hostController.AuthenticatedConnection();
        const bool verified = SUCCEEDED(admissionHr) && authenticatedConnection != nullptr &&
            host.Status == OpenSidecar::NativeNcmCompanionLinkServerReport::Result::CompanionVerified;
        bool sessionStartResponse = false, systemInfoResponse = false;
        bool inboundRapportRequest = false, inboundStreamStart = false, inboundStreamStartValid = false;
        bool inboundStreamStartResponseSent = false, inboundMediaRouteValid = false;
        bool inboundVideoObserveStarted = false;
        bool inboundMediaRuntimeReady = false;
        HRESULT inboundMediaRuntimeHr = S_FALSE;
        HRESULT inboundMediaBridgeHr = E_PENDING;
        OpenSidecar::NativeSidecarAvcIpcPumpStats inboundMediaStats{};
        uint64_t inboundVideoRtpPackets = 0, inboundVideoRtpBytesAfterBaseHeader = 0;
        uint64_t inboundVideoInvalidRtpPackets = 0;
        uint64_t inboundVideoMatchingUdpDatagrams = 0, inboundVideoUnrelatedFrames = 0;
        uint8_t inboundVideoPayloadType = 0;
        bool inboundVideoPayloadTypeObserved = false, inboundVideoPayloadTypeChanged = false;
        DWORD inboundVideoObserveError = ERROR_SUCCESS;
        uint16_t inboundStreamStartLocalPort = 0;
        HRESULT inboundStreamStartResponseResult = E_PENDING;
        bool inboundHidRelayStreamStart = false, inboundHidRelayTcpAccepted = false;
        size_t inboundHidRelayEncryptedMessages = 0, inboundHidRelayHandlerInvocations = 0;
        size_t inboundHidRelayEncryptedPayloadBytes = 0;
        size_t inboundHidRelayOpackPayloads = 0, inboundHidRelayOpackDictionaries = 0;
        size_t inboundHidRelayOpackArrays = 0, inboundHidRelayOpackData = 0;
        size_t inboundHidRelayOpackOther = 0;
        size_t inboundHidRelaySidecarEventEnvelopes = 0;
        size_t inboundHidRelaySidecarInnerOpackPayloads = 0;
        size_t inboundHidRelaySidecarInnerOpackDictionaries = 0;
        size_t inboundHidRelaySidecarInnerOpackArrays = 0;
        size_t inboundHidRelaySidecarInnerOpackData = 0;
        size_t inboundHidRelaySidecarInnerOpackOther = 0;
        size_t inboundHidRelayReportMapCandidates = 0;
        size_t inboundHidRelayCase4ReportCandidates = 0;
        size_t inboundHidRelaySidecarEventDirectReportShapeCandidates = 0;
        uint8_t inboundHidRelaySidecarEventDirectReportCaseMask = 0;
        size_t inboundHidRelayTransportTag08Messages = 0, inboundHidRelayTransportTag0CMessages = 0;
        size_t inboundHidRelayOtherTransportTagMessages = 0;
        size_t inboundHidRelayMinPayloadBytes = 0, inboundHidRelayMaxPayloadBytes = 0;
        size_t inboundHidRelayHidRequestCandidates = 0;
        uint16_t inboundHidRelayHidRequestDiscriminantMask = 0;
        size_t inboundHidRelayDirectReportShapeCandidates = 0;
        uint8_t inboundHidRelayDirectReportCaseMask = 0;
        size_t inboundHidRelayPenVendorRecordCandidates = 0;
        size_t inboundHidRelaySidecarEventPenVendorRecordCandidates = 0;
        uint16_t inboundHidRelayLocalTcpPort = 0;
        HRESULT inboundHidRelayAcceptanceResult = E_PENDING;
        DWORD inboundHidRelayPumpError = ERROR_SUCCESS;
        OpenSidecar::NativeSidecarInputSink inboundPointerSink;
        bool inboundPointerInputReady = false;
        HRESULT inboundPointerInputResult = E_PENDING;
        size_t inboundPointerInputEvents = 0;
        bool outboundStreamStartAttempted = false, outboundStreamStartResponse = false;
        bool outboundStreamStartValid = false;
        bool outboundMediaTransportConfigValid = false;
        bool outboundMediaRuntimeReady = false;
        HRESULT outboundMediaRuntimeHr = S_FALSE;
        OpenSidecar::NativeSidecarAvcIpcPumpStats outboundMediaStats{};
        OpenSidecar::NativeNcmEstablishedSessionPumpReport outboundControlPump{};
        DWORD sessionStartError = ERROR_SUCCESS, systemInfoError = ERROR_SUCCESS;
        DWORD outboundStreamStartError = ERROR_SUCCESS;
        uint16_t outboundStreamStartLocalPort = 0;
        bool rdLinkTcpConnected = false;
        bool rdLinkPairVerifyAuthenticated = false;
        bool rdLinkPeerIdentityMatched = false;
        DWORD rdLinkConnectError = ERROR_SUCCESS;
        uint32_t nativeSessionId = 0;
        uint64_t combinedSessionId = 0;
        OpenSidecar::NativeRapportRequestReport sessionStartReport{};
        OpenSidecar::NativeSidecarControlReport outboundRouteControl{};
        OpenSidecar::NativeNcmSidecarLinkHandoff verifiedNcmHandoff{};
        HRESULT ncmHandoffResult = E_PENDING;
        OpenSidecar::UdpNwPathStreamStartRequest streamStartRequest{};
        HRESULT streamStartParseResult = E_PENDING;
        OpenSidecar::NativeUdpNwPathStreamStartReport outboundStreamStart{};
        if (verified)
        {
            auto& connection = *authenticatedConnection;
            const ULONGLONG elapsed = GetTickCount64() - startedAt;
            DWORD remaining = elapsed < hostBudgetMs ? static_cast<DWORD>(hostBudgetMs - elapsed) : 0;
            if (remaining >= 5000)
            {
                nativeSessionId = OpenSidecar::NextNativeRapportSessionId(0);
                outboundRouteControl = sessionWorker.RunControl(channel,
                    connection.PairVerify, validatedHostConfig.SelfInfo, nativeSessionId, remaining,
                    false, false, 0x0C);
                sessionStartReport = outboundRouteControl.SessionStart;
                sessionStartResponse = sessionStartReport.Status ==
                    OpenSidecar::NativeRapportRequestReport::Result::ResponseReceived;
                sessionStartError = sessionStartReport.Win32Error;
                combinedSessionId = sessionStartReport.CombinedSessionId;
                const ULONGLONG afterStart = GetTickCount64() - startedAt;
                remaining = afterStart < hostBudgetMs ? static_cast<DWORD>(hostBudgetMs - afterStart) : 0;
                if (sessionStartResponse && remaining >= 5000)
                {
                    const auto& systemInfo = outboundRouteControl.SystemInfo;
                    systemInfoResponse = systemInfo.Status ==
                        OpenSidecar::NativeRapportRequestReport::Result::ResponseReceived;
                    systemInfoError = systemInfo.Win32Error;
                    const ULONGLONG afterInfo = GetTickCount64() - startedAt;
                    remaining = afterInfo < hostBudgetMs ? static_cast<DWORD>(hostBudgetMs - afterInfo) : 0;
                    if (systemInfoResponse && remaining >= 1000)
                    {
                        if (outboundNwPathEnabled)
                        {
                            uint8_t rdLinkRandom[6]{};
                            if (!selectedRdLinkCandidate || !rdLinkDiscovery.RdLinkNeighborResolved ||
                                BCryptGenRandom(nullptr, rdLinkRandom, sizeof(rdLinkRandom),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                            {
                                rdLinkConnectError = ERROR_INVALID_DATA;
                            }
                            else
                            {
                                OpenSidecar::Ipv6TcpEthernetConfig rdLinkEndpoint{};
                                rdLinkEndpoint.SourceMac = dad.LocalMac;
                                rdLinkEndpoint.DestinationMac = rdLinkDiscovery.RdLinkPeerMac;
                                rdLinkEndpoint.SourceAddress = dad.LocalAddress;
                                rdLinkEndpoint.DestinationAddress = rdLinkDiscovery.RdLinkPeerAddress;
                                rdLinkEndpoint.DestinationPort = rdLinkDiscovery.RdLinkPort;
                                rdLinkEndpoint.SourcePort = static_cast<uint16_t>(49152u +
                                    ((((uint16_t(rdLinkRandom[0]) << 8) | rdLinkRandom[1])) & 0x3FFFu));
                                uint16_t mediaPort = static_cast<uint16_t>(49152u +
                                    ((((uint16_t(rdLinkRandom[2]) << 8) | rdLinkRandom[3])) & 0x3FFFu));
                                if (mediaPort == rdLinkEndpoint.SourcePort)
                                    mediaPort = static_cast<uint16_t>(49152u +
                                        ((mediaPort - 49152u + 1u) & 0x3FFFu));
                                const uint32_t rdLinkInitialSequence =
                                    (uint32_t(rdLinkRandom[2]) << 24) | (uint32_t(rdLinkRandom[3]) << 16) |
                                    (uint32_t(rdLinkRandom[4]) << 8) | rdLinkRandom[5];
                                SecureZeroMemory(rdLinkRandom, sizeof(rdLinkRandom));
                                if (remaining < 5000)
                                {
                                    rdLinkConnectError = WAIT_TIMEOUT;
                                }
                                else
                                {
                                    auto rdLinkOpen = OpenSidecar::RunNativeNcmTcpActiveOpen(
                                        channel, rdLinkEndpoint, rdLinkInitialSequence, remaining,
                                        static_cast<uint16_t>(dad.OutputNtbCount), connection.PairVerify);
                                    rdLinkTcpConnected = rdLinkOpen.Status ==
                                        OpenSidecar::NativeNcmTcpActiveOpenReport::Result::Connected &&
                                        rdLinkOpen.Stream;
                                    rdLinkConnectError = rdLinkOpen.Win32Error;
                                    if (rdLinkTcpConnected)
                                    {
                                        OpenSidecar::CompanionNcmDuplexPairVerify rdLinkSession(
                                            rdLinkClient, *rdLinkOpen.Stream, true);
                                        if (GetTickCount64() - startedAt < hostBudgetMs)
                                        {
                                            remaining = static_cast<DWORD>(hostBudgetMs -
                                                (GetTickCount64() - startedAt));
                                            if (remaining >= 5000)
                                            {
                                                outboundStreamStartLocalPort = mediaPort;
                                                OpenSidecar::NativeSidecarRouteRequest request{};
                                                request.StreamId = nwPathStreamProfile.StreamId;
                                                request.LocalPort = mediaPort;
                                                request.StreamFlags = nwPathStreamProfile.StreamFlags;
                                                request.TrafficFlags = nwPathStreamProfile.TrafficFlags;
                                                if (nwPathStreamProfile.ServiceType)
                                                    request.ServiceType = *nwPathStreamProfile.ServiceType;
                                                const auto persistentRoute =
                                                    OpenSidecar::ContinueNativeSidecarPersistentRouteStage(
                                                        channel, connection.PairVerify, rdLinkSession,
                                                        outboundRouteControl, rdLinkDiscovery,
                                                        selectedRdLinkCandidate
                                                            ? &*selectedRdLinkCandidate : nullptr,
                                                        request,
                                                        channel.OutputLimits(), nativeSessionId,
                                                        remaining, false, 0x0C);
                                                const auto& coordinatedRoute = persistentRoute.Route;
                                                rdLinkPairVerifyAuthenticated =
                                                    persistentRoute.RdLinkPairVerify.Status ==
                                                        OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified;
                                                ncmHandoffResult = coordinatedRoute.HandoffResult;
                                                outboundStreamStartAttempted =
                                                    coordinatedRoute.StreamStartAttempted;
                                                rdLinkPeerIdentityMatched = SUCCEEDED(
                                                    coordinatedRoute.PeerIdentityResult) &&
                                                    SUCCEEDED(coordinatedRoute.HandoffResult);
                                                verifiedNcmHandoff = coordinatedRoute.Handoff;
                                                outboundStreamStart = coordinatedRoute.StreamStart;
                                                outboundStreamStartResponse = outboundStreamStart.Request.Status ==
                                                    OpenSidecar::NativeRapportRequestReport::Result::ResponseReceived;
                                                outboundStreamStartValid = outboundStreamStart.IsComplete();
                                                outboundStreamStartError = outboundStreamStart.Request.Win32Error;
                                                if (outboundStreamStartValid)
                                                {
                                                    outboundMediaTransportConfigValid = SUCCEEDED(
                                                        coordinatedRoute.RouteResult);
                                                }
                                                    if (companionHostMediaRuntimeRequested)
                                                    {
                                                        if (!outboundStreamStartValid ||
                                                            !outboundMediaTransportConfigValid)
                                                        {
                                                            outboundMediaRuntimeHr = E_ACCESSDENIED;
                                                        }
                                                        else
                                                        {
                                                            OpenSidecar::H264RtpPacketizerConfig packetizer{};
                                                            packetizer.PayloadType = *nwPathStreamProfile.RtpPayloadType;
                                                            packetizer.MaxPacketSize = *nwPathStreamProfile.RtpMaxPacketSize;
                                                            // Sidecar AVConference clocks video at 24 kHz.
                                                            packetizer.RtpClockRateHz = 24000;
                                                            OpenSidecar::NativeSidecarAvcRuntime mediaRuntime;
                                                            outboundMediaRuntimeHr =
                                                                mediaRuntime.InitializeFromAuthenticatedHandoffWithCallerSuppliedSessionId(
                                                                    outboundStreamStart, verifiedNcmHandoff,
                                                                    mediaSessionId, packetizer, 12, mediaPort,
                                                                    channel.OutputLimits(), channel.NextOutputSequence(),
                                                                    OpenSidecar::NcmBulkChannel::WriteNtbCallback,
                                                                    static_cast<OpenSidecar::NcmBulkChannel*>(&channel));
                                                            if (SUCCEEDED(outboundMediaRuntimeHr))
                                                            {
                                                                outboundMediaRuntimeReady = true;
                                                                const ULONGLONG mediaElapsed = GetTickCount64() - startedAt;
                                                                const DWORD bridgeBudget = mediaElapsed < hostBudgetMs
                                                                    ? static_cast<DWORD>(hostBudgetMs - mediaElapsed) : 0;
                                                                if (bridgeBudget == 0)
                                                                {
                                                                    outboundMediaRuntimeHr = HRESULT_FROM_WIN32(WAIT_TIMEOUT);
                                                                }
                                                                else
                                                                {
                                                                    std::atomic<bool> bridgeFinished{ false };
                                                                    std::thread mediaBridgeThread([&]()
                                                                    {
                                                                        outboundMediaRuntimeHr = mediaRuntime.RunInputBridge(
                                                                            &outboundMediaStats);
                                                                        bridgeFinished.store(true, std::memory_order_release);
                                                                    });
                                                                    auto handleEstablishedRapportRequest =
                                                                        [&](auto& session, const auto& pending,
                                                                            std::vector<uint8_t>& responseNtb) -> HRESULT
                                                                    {
                                                                        if (!session.CanSendRapportResponse())
                                                                            return S_FALSE;
                                                                        if (pending.Envelope.RequestId != "_systemInfo")
                                                                            return S_FALSE;
                                                                        return session.SendRapportResponse(
                                                                            pending, validatedHostConfig.SelfInfo, responseNtb)
                                                                            ? S_OK
                                                                            : HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
                                                                    };
                                                                    outboundControlPump =
                                                                        OpenSidecar::RunNativeNcmEstablishedSessionPump(
                                                                            channel, connection.PairVerify,
                                                                            rdLinkSession, bridgeFinished,
                                                                            bridgeBudget,
                                                                            handleEstablishedRapportRequest);
                                                                    if (!bridgeFinished.load(std::memory_order_acquire))
                                                                    {
                                                                        (void)mediaRuntime.RequestInputBridgeStop();
                                                                        const HANDLE worker =
                                                                            mediaBridgeThread.native_handle();
                                                                        // The bridge can move between synchronous pipe operations
                                                                        // after a cancellation request. Retry until its thread handle
                                                                        // is signaled so a missed cancellation cannot strand join().
                                                                        while (WaitForSingleObject(worker, 100) == WAIT_TIMEOUT)
                                                                            (void)CancelSynchronousIo(worker);
                                                                    }
                                                                    mediaBridgeThread.join();
                                                                    if (outboundControlPump.Status !=
                                                                            OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Stopped &&
                                                                        SUCCEEDED(outboundMediaRuntimeHr))
                                                                    {
                                                                        outboundMediaRuntimeHr = outboundControlPump.Win32Error
                                                                            ? HRESULT_FROM_WIN32(outboundControlPump.Win32Error)
                                                                            : E_FAIL;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        mediaSessionId.Clear();
                                                        std::wprintf(L"{\"outbound_media_runtime_ready\":%s,\"diagnostic_media_uuid_unverified\":true,\"media_bridge_hresult\":0x%08lX,\"access_units_sent\":%llu,\"bytes_sent\":%llu,\"control_pump_stopped\":%s,\"control_pump_error\":%lu,\"control_input_transfers\":%llu,\"control_output_ntbs\":%llu,\"clink_pending_requests_max\":%llu,\"rdlink_pending_requests_max\":%llu,\"clink_handled_requests\":%llu,\"rdlink_handled_requests\":%llu,\"clink_pending_events_max\":%llu,\"rdlink_pending_events_max\":%llu,\"clink_handled_events\":%llu,\"rdlink_handled_events\":%llu,\"sidecar_admitted\":false,\"video_verified\":false}\n",
                                                            outboundMediaRuntimeReady ? L"true" : L"false",
                                                            static_cast<unsigned long>(outboundMediaRuntimeHr),
                                                            static_cast<unsigned long long>(outboundMediaStats.AccessUnitsSent),
                                                            static_cast<unsigned long long>(outboundMediaStats.BytesSent),
                                                            outboundControlPump.Status ==
                                                                OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Stopped ? L"true" : L"false",
                                                            static_cast<unsigned long>(outboundControlPump.Win32Error),
                                                            static_cast<unsigned long long>(outboundControlPump.InputTransferCount),
                                                            static_cast<unsigned long long>(outboundControlPump.OutputNtbCount),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionAPendingRapportRequests),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionBPendingRapportRequests),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionAHandledRapportRequests),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionBHandledRapportRequests),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionAPendingRapportEvents),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionBPendingRapportEvents),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionAHandledRapportEvents),
                                                            static_cast<unsigned long long>(outboundControlPump.SessionBHandledRapportEvents));
                                                    }
                                                }
                                                else outboundStreamStartError = WAIT_TIMEOUT;
                                            }
                                        rdLinkSession.Cancel();
                                    }
                                }
                            }
                        }
                        else
                        {
                            OpenSidecar::CompanionNcmDuplexPairVerify::PendingRapportRequest pending{};
                            const auto wait = OpenSidecar::WaitForNativeRapportInboundRequest(
                                channel, connection.PairVerify,
                                static_cast<DWORD>(std::min<ULONGLONG>(15000, remaining)), pending);
                            inboundRapportRequest = wait.Status ==
                                OpenSidecar::NativeRapportInboundWaitReport::Result::RequestReceived;
                            inboundStreamStart = inboundRapportRequest &&
                                pending.Envelope.RequestId == "_streamStart";
                            if (inboundStreamStart)
                            {
                                OpenSidecar::HidRelayStreamStartRequest hidRelayRequest{};
                                const HRESULT hidRelayParseResult =
                                    OpenSidecar::ParseHidRelayStreamStartRequest(
                                        pending.Envelope, hidRelayRequest);
                                inboundHidRelayStreamStart = SUCCEEDED(hidRelayParseResult);
                                if (inboundHidRelayStreamStart)
                                {
                                    std::array<uint8_t, 6> tcpRandom{};
                                    if (BCryptGenRandom(nullptr, tcpRandom.data(),
                                            static_cast<ULONG>(tcpRandom.size()),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                                    {
                                        inboundHidRelayAcceptanceResult =
                                            HRESULT_FROM_WIN32(ERROR_GEN_FAILURE);
                                        SecureZeroMemory(tcpRandom.data(), tcpRandom.size());
                                    }
                                    else
                                    {
                                        inboundHidRelayLocalTcpPort = static_cast<uint16_t>(49152u +
                                            ((((uint16_t(tcpRandom[0]) << 8) | tcpRandom[1])) & 0x3FFFu));
                                        const uint32_t tcpInitialSequence =
                                            (uint32_t(tcpRandom[2]) << 24) | (uint32_t(tcpRandom[3]) << 16) |
                                            (uint32_t(tcpRandom[4]) << 8) | tcpRandom[5];
                                        SecureZeroMemory(tcpRandom.data(), tcpRandom.size());
                                        OpenSidecar::NcmIpv6TcpPassiveOpen hidRelayListener(
                                            dad.LocalMac, dad.LocalAddress, inboundHidRelayLocalTcpPort,
                                            tcpInitialSequence, channel.InputLimits(), channel.OutputLimits(),
                                            static_cast<uint16_t>(dad.OutputNtbCount));
                                        OpenSidecar::NativeHidRelayStreamStartAcceptance acceptance{};
                                        std::optional<OpenSidecar::NcmIpv6TcpDuplexStream> hidRelayTcp;
                                        OpenSidecar::HidRelayEncryptedTcpStream hidRelayEncrypted;
                                        const ULONGLONG afterWait = GetTickCount64() - startedAt;
                                        remaining = afterWait < hostBudgetMs
                                            ? static_cast<DWORD>(hostBudgetMs - afterWait) : 0;
                                        if (remaining >= 1000)
                                        {
                                            const auto acceptReport =
                                                OpenSidecar::RunNativeHidRelayTcpAcceptAlongsideRapport(
                                                    channel, connection.PairVerify, pending,
                                                    hidRelayListener, "HIDRelay", remaining,
                                                    acceptance, hidRelayTcp, hidRelayEncrypted);
                                            inboundHidRelayTcpAccepted = acceptReport.Status ==
                                                OpenSidecar::NativeHidRelayTcpAcceptReport::Result::Accepted;
                                            inboundHidRelayPumpError = acceptReport.Win32Error;
                                            inboundHidRelayAcceptanceResult = acceptance.Status;
                                            inboundStreamStartValid = SUCCEEDED(hidRelayParseResult);
                                            inboundStreamStartResponseSent = SUCCEEDED(acceptance.Status) &&
                                                acceptReport.OutputNtbCount != 0;
                                            inboundStreamStartLocalPort = inboundHidRelayLocalTcpPort;
                                            if (companionPointerInputRequested && inboundHidRelayTcpAccepted &&
                                                hidRelayEncrypted.IsUsable())
                                            {
                                                RECT inputTarget{};
                                                DWORD displayError = ERROR_SUCCESS;
                                                if (!ResolveUniqueOpenSidecarInputTarget(
                                                        inputTarget, displayError))
                                                {
                                                    inboundPointerInputResult = HRESULT_FROM_WIN32(
                                                        displayError ? displayError : ERROR_NOT_FOUND);
                                                }
                                                else
                                                {
                                                    inboundPointerInputResult = inboundPointerSink.Begin(
                                                        inputTarget);
                                                    inboundPointerInputReady =
                                                        SUCCEEDED(inboundPointerInputResult);
                                                }
                                            }
                                            if (inboundHidRelayTcpAccepted &&
                                                GetTickCount64() - startedAt < hostBudgetMs)
                                            {
                                                const ULONGLONG afterAccept = GetTickCount64() - startedAt;
                                                remaining = afterAccept < hostBudgetMs
                                                    ? static_cast<DWORD>(hostBudgetMs - afterAccept) : 0;
                                                if (remaining >= 500)
                                                {
                                                    const auto pumpReport =
                                                        OpenSidecar::RunNativeHidRelayTcpPumpAlongsideRapport(
                                                            channel, connection.PairVerify, *hidRelayTcp,
                                                            hidRelayEncrypted, remaining,
                                                            [&](const OpenSidecar::HidRelayTcpMessage& message)
                                                            {
                                                                if (!inboundPointerInputReady)
                                                                    return S_OK;
                                                                return OpenSidecar::ConsumeNativeSidecarHidRelayRapportEvent(
                                                                    message.Payload.data(), message.Payload.size(),
                                                                    [&](const std::vector<OpenSidecar::SidecarHidRelayReportData>& reports)
                                                                    {
                                                                        size_t appliedCount = 0;
                                                                        const HRESULT dispatchHr =
                                                                            OpenSidecar::DispatchSidecarHidRelayCase4PointerReports(
                                                                                reports, inboundPointerSink, appliedCount);
                                                                        inboundPointerInputEvents += appliedCount;
                                                                        if (FAILED(dispatchHr))
                                                                        {
                                                                            inboundPointerInputResult = dispatchHr;
                                                                            // A failed input injection makes this input session
                                                                            // unusable. Propagate the failure so the authenticated
                                                                            // HIDRelay pump exits now; its normal return path below
                                                                            // releases any held input instead of silently consuming
                                                                            // the rest of the session while input is disabled.
                                                                            return dispatchHr;
                                                                        }
                                                                        return S_OK;
                                                                    });
                                                            });
                                                    if (inboundPointerInputReady)
                                                    {
                                                        const HRESULT releaseHr = inboundPointerSink.ReleaseAll();
                                                        if (FAILED(releaseHr))
                                                        {
                                                            inboundPointerInputResult = releaseHr;
                                                            inboundPointerInputReady = false;
                                                        }
                                                        else inboundPointerInputReady = false;
                                                    }
                                                    inboundHidRelayEncryptedMessages =
                                                        pumpReport.EncryptedMessageCount;
                                                    inboundHidRelayHandlerInvocations =
                                                        pumpReport.MessageHandlerInvocationCount;
                                                    inboundHidRelayEncryptedPayloadBytes =
                                                        pumpReport.EncryptedPayloadBytes;
                                                    inboundHidRelayOpackPayloads =
                                                        pumpReport.OpackPayloadCount;
                                                    inboundHidRelayOpackDictionaries =
                                                        pumpReport.OpackDictionaryPayloadCount;
                                                    inboundHidRelayOpackArrays =
                                                        pumpReport.OpackArrayPayloadCount;
                                                    inboundHidRelayOpackData =
                                                        pumpReport.OpackDataPayloadCount;
                                                    inboundHidRelayOpackOther =
                                                        pumpReport.OpackOtherPayloadCount;
                                                    inboundHidRelaySidecarEventEnvelopes =
                                                        pumpReport.SidecarEventEnvelopeCount;
                                                    inboundHidRelaySidecarInnerOpackPayloads =
                                                        pumpReport.SidecarInnerOpackPayloadCount;
                                                    inboundHidRelaySidecarInnerOpackDictionaries =
                                                        pumpReport.SidecarInnerOpackDictionaryCount;
                                                    inboundHidRelaySidecarInnerOpackArrays =
                                                        pumpReport.SidecarInnerOpackArrayCount;
                                                    inboundHidRelaySidecarInnerOpackData =
                                                        pumpReport.SidecarInnerOpackDataCount;
                                                    inboundHidRelaySidecarInnerOpackOther =
                                                        pumpReport.SidecarInnerOpackOtherCount;
                                                    inboundHidRelayReportMapCandidates =
                                                        pumpReport.SidecarHidRelayReportMapCandidateCount;
                                                    inboundHidRelayCase4ReportCandidates =
                                                        pumpReport.SidecarHidRelayCase4ReportCandidateCount;
                                                    inboundHidRelayTransportTag08Messages =
                                                        pumpReport.TransportTag08MessageCount;
                                                    inboundHidRelayTransportTag0CMessages =
                                                        pumpReport.TransportTag0CMessageCount;
                                                    inboundHidRelayOtherTransportTagMessages =
                                                        pumpReport.OtherTransportTagMessageCount;
                                                    inboundHidRelayMinPayloadBytes =
                                                        pumpReport.MinAuthenticatedPayloadBytes;
                                                    inboundHidRelayMaxPayloadBytes =
                                                        pumpReport.MaxAuthenticatedPayloadBytes;
                                                    inboundHidRelayHidRequestCandidates =
                                                        pumpReport.HidRequestRecordCandidateCount;
                                                    inboundHidRelayHidRequestDiscriminantMask =
                                                        pumpReport.HidRequestRecordDiscriminantMask;
                                                    inboundHidRelayDirectReportShapeCandidates =
                                                        pumpReport.DirectHidReportShapeCandidateCount;
                                                    inboundHidRelayDirectReportCaseMask =
                                                        pumpReport.DirectHidReportCaseMask;
                                                    inboundHidRelayPenVendorRecordCandidates =
                                                        pumpReport.PenVendorRecordCandidateCount;
                                                    inboundHidRelaySidecarEventPenVendorRecordCandidates =
                                                        pumpReport.SidecarEventPenVendorRecordCandidateCount;
                                                    inboundHidRelaySidecarEventDirectReportShapeCandidates =
                                                        pumpReport.SidecarEventDirectReportShapeCandidateCount;
                                                    inboundHidRelaySidecarEventDirectReportCaseMask =
                                                        pumpReport.SidecarEventDirectReportCaseMask;
                                                    if (pumpReport.Status != OpenSidecar::NativeHidRelayTcpPumpReport::Result::WindowElapsed)
                                                        inboundHidRelayPumpError = pumpReport.Win32Error;
                                                }
                                            }
                                        }
                                        else inboundHidRelayAcceptanceResult =
                                            HRESULT_FROM_WIN32(WAIT_TIMEOUT);
                                    }
                                }
                                else
                                {
                                    streamStartParseResult = OpenSidecar::ParseUdpNwPathStreamStartRequest(
                                        pending.Envelope, streamStartRequest);
                                    inboundStreamStartValid = SUCCEEDED(streamStartParseResult);
                                    if (inboundStreamStartValid)
                                    {
                                    uint8_t portBytes[2]{};
                                    if (BCryptGenRandom(nullptr, portBytes, sizeof(portBytes),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                                    {
                                        SecureZeroMemory(portBytes, sizeof(portBytes));
                                        inboundStreamStartResponseResult =
                                            HRESULT_FROM_WIN32(ERROR_GEN_FAILURE);
                                    }
                                    else
                                    {
                                        inboundStreamStartLocalPort = static_cast<uint16_t>(49152u +
                                            ((((uint16_t(portBytes[0]) << 8) | portBytes[1])) & 0x3FFFu));
                                        SecureZeroMemory(portBytes, sizeof(portBytes));
                                        const std::string localAddress = FormatDnsSdAddress(
                                            dad.LocalAddress, 16);
                                        const auto& tcpRoute = connection.TcpStream.NetworkConfig();
                                        OpenSidecar::NcmIpv6UdpRtpConfig mediaTransport{};
                                        inboundMediaRouteValid = !localAddress.empty() && SUCCEEDED(
                                            OpenSidecar::BuildSidecarMediaNcmConfigForRequest(
                                                streamStartRequest, tcpRoute.DestinationAddress,
                                                inboundStreamStartLocalPort, dad.LocalMac,
                                                dad.LocalAddress, tcpRoute.DestinationMac,
                                                channel.OutputLimits(), mediaTransport));
                                        if (inboundMediaRouteValid)
                                        {
                                            std::vector<uint8_t> responseNtb;
                                            OpenSidecar::NativeUdpNwPathStreamStartAcceptance acceptance{};
                                            struct AcceptanceStreamKeyWiper final
                                            {
                                                std::array<uint8_t, 32>& Key;
                                                ~AcceptanceStreamKeyWiper() noexcept
                                                {
                                                    SecureZeroMemory(Key.data(), Key.size());
                                                }
                                            } acceptanceStreamKeyWiper{ acceptance.LocalStreamKey };
                                            const std::optional<std::array<uint8_t, 6>> localMac = dad.LocalMac;
                                            inboundStreamStartResponseResult =
                                                OpenSidecar::PrepareNativeUdpNwPathStreamStartAcceptance(
                                                    connection.PairVerify, pending, localAddress,
                                                    inboundStreamStartLocalPort, localMac,
                                                    responseNtb, acceptance);
                                            if (SUCCEEDED(inboundStreamStartResponseResult))
                                            {
                                                OpenSidecar::NativeSidecarAvcRuntime mediaRuntime;
                                                if (companionHostMediaRuntimeRequested)
                                                {
                                                    OpenSidecar::H264RtpPacketizerConfig packetizer{};
                                                    packetizer.PayloadType = *nwPathStreamProfile.RtpPayloadType;
                                                    packetizer.MaxPacketSize = *nwPathStreamProfile.RtpMaxPacketSize;
                                                    // Sidecar AVConference clocks video at 24 kHz.
                                                    packetizer.RtpClockRateHz = 24000;
                                                    uint8_t mediaRandom[6]{};
                                                    if (BCryptGenRandom(nullptr, mediaRandom,
                                                            sizeof(mediaRandom),
                                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                                                    {
                                                        inboundMediaRuntimeHr = HRESULT_FROM_WIN32(
                                                            ERROR_GEN_FAILURE);
                                                    }
                                                    else
                                                    {
                                                        packetizer.Ssrc =
                                                            (static_cast<uint32_t>(mediaRandom[0]) << 24) |
                                                            (static_cast<uint32_t>(mediaRandom[1]) << 16) |
                                                            (static_cast<uint32_t>(mediaRandom[2]) << 8) |
                                                            static_cast<uint32_t>(mediaRandom[3]);
                                                        packetizer.InitialSequence =
                                                            static_cast<uint16_t>(
                                                                (static_cast<uint16_t>(mediaRandom[4]) << 8) |
                                                                mediaRandom[5]);
                                                        const auto& authenticatedPeerRoute =
                                                            connection.TcpStream.NetworkConfig();
                                                        OpenSidecar::CallerSuppliedSidecarSessionId responderSessionId =
                                                            mediaSessionId;
                                                        inboundMediaRuntimeHr =
                                                            mediaRuntime.InitializeAsResponderWithCallerSuppliedSessionId(
                                                                streamStartRequest,
                                                                acceptance.LocalStreamKey,
                                                                responderSessionId, packetizer, 12,
                                                                inboundStreamStartLocalPort,
                                                                dad.LocalMac, dad.LocalAddress,
                                                                authenticatedPeerRoute.DestinationAddress,
                                                                authenticatedPeerRoute.DestinationMac,
                                                                channel.OutputLimits(),
                                                                channel.NextOutputSequence(),
                                                                OpenSidecar::NcmBulkChannel::WriteNtbCallback,
                                                                static_cast<OpenSidecar::NcmBulkChannel*>(&channel));
                                                        responderSessionId.Clear();
                                                        mediaSessionId.Clear();
                                                        SecureZeroMemory(mediaRandom,
                                                            sizeof(mediaRandom));
                                                    }
                                                    if (FAILED(inboundMediaRuntimeHr))
                                                        inboundStreamStartResponseResult =
                                                            inboundMediaRuntimeHr;
                                                    else
                                                        inboundMediaRuntimeReady = true;
                                                }

                                                OpenSidecar::NcmIpv6RtpRouteMonitor monitor(
                                                    mediaTransport, channel.InputLimits());
                                                HRESULT monitorHr = E_PENDING;
                                                if (SUCCEEDED(inboundStreamStartResponseResult))
                                                {
                                                    monitorHr = monitor.Initialize();
                                                    if (FAILED(monitorHr))
                                                        inboundStreamStartResponseResult = monitorHr;
                                                }

                                                if (SUCCEEDED(inboundStreamStartResponseResult))
                                                {
                                                    DWORD writeError = ERROR_SUCCESS;
                                                    inboundStreamStartResponseSent = !responseNtb.empty() &&
                                                        channel.WriteNtb(responseNtb.data(),
                                                            responseNtb.size(), writeError);
                                                    if (!inboundStreamStartResponseSent)
                                                        inboundStreamStartResponseResult = HRESULT_FROM_WIN32(
                                                            writeError == ERROR_SUCCESS
                                                                ? ERROR_WRITE_FAULT : writeError);
                                                }
                                                if (inboundStreamStartResponseSent)
                                                {
                                                    if (SUCCEEDED(monitorHr))
                                                    {
                                                        const ULONGLONG afterResponse = GetTickCount64() - startedAt;
                                                        remaining = afterResponse < hostBudgetMs
                                                            ? static_cast<DWORD>(hostBudgetMs - afterResponse) : 0;
                                                        if (remaining >= 500)
                                                        {
                                                            std::atomic<bool> mediaBridgeFinished{ false };
                                                            std::thread mediaBridgeThread;
                                                            if (inboundMediaRuntimeReady)
                                                            {
                                                                std::wprintf(L"{\"inbound_media_runtime_ready\":true,\"authenticated_clink\":true,\"peer_route_matched\":true,\"diagnostic_media_uuid_unverified\":true,\"sidecar_admitted\":false,\"video_verified\":false}\n");
                                                                mediaBridgeThread = std::thread([&]()
                                                                {
                                                                    inboundMediaBridgeHr =
                                                                        mediaRuntime.RunInputBridge(
                                                                            &inboundMediaStats);
                                                                    mediaBridgeFinished.store(true,
                                                                        std::memory_order_release);
                                                                });
                                                            }
                                                            inboundVideoObserveStarted = true;
                                                            const auto observe =
                                                                OpenSidecar::RunNativeVideoRtpObserveAlongsideRapport(
                                                                    channel, connection.PairVerify, monitor, remaining);
                                                            if (observe.Status != OpenSidecar::NativeVideoRtpObserveReport::Result::WindowElapsed)
                                                                inboundVideoObserveError = observe.Win32Error;
                                                            inboundVideoRtpPackets = monitor.Stats().RtpPackets;
                                                            inboundVideoRtpBytesAfterBaseHeader =
                                                                monitor.Stats().RtpBytesAfterBaseHeader;
                                                            inboundVideoInvalidRtpPackets = monitor.Stats().InvalidRtpPackets;
                                                            inboundVideoMatchingUdpDatagrams = monitor.Stats().MatchingUdpDatagrams;
                                                            inboundVideoUnrelatedFrames = monitor.Stats().UnrelatedFrames;
                                                            inboundVideoPayloadType = monitor.Stats().PayloadType;
                                                            inboundVideoPayloadTypeObserved = monitor.Stats().PayloadTypeObserved;
                                                            inboundVideoPayloadTypeChanged = monitor.Stats().PayloadTypeChanged;
                                                            if (mediaBridgeThread.joinable())
                                                            {
                                                                if (!mediaBridgeFinished.load(
                                                                        std::memory_order_acquire))
                                                                {
                                                                    (void)mediaRuntime.RequestInputBridgeStop();
                                                                    const HANDLE worker =
                                                                        mediaBridgeThread.native_handle();
                                                                    for (;;)
                                                                    {
                                                                        const DWORD waitResult =
                                                                            WaitForSingleObject(worker, 100);
                                                                        if (waitResult == WAIT_OBJECT_0) break;
                                                                        if (waitResult == WAIT_FAILED)
                                                                        {
                                                                            inboundMediaBridgeHr =
                                                                                HRESULT_FROM_WIN32(GetLastError());
                                                                            // A wait error does not prove worker exit. Keep the
                                                                            // HANDLE and runtime alive and continue cancellation
                                                                            // until the thread is signaled before joining.
                                                                            (void)CancelSynchronousIo(worker);
                                                                            continue;
                                                                        }
                                                                        (void)CancelSynchronousIo(worker);
                                                                    }
                                                                }
                                                                mediaBridgeThread.join();
                                                                if (inboundMediaBridgeHr == E_PENDING)
                                                                    inboundMediaBridgeHr =
                                                                        inboundMediaRuntimeHr;
                                                                std::wprintf(L"{\"inbound_media_bridge_hresult\":0x%08lX,\"access_units_sent\":%llu,\"bytes_sent\":%llu,\"sidecar_admitted\":false,\"video_verified\":false}\n",
                                                                    static_cast<unsigned long>(
                                                                        inboundMediaBridgeHr),
                                                                    static_cast<unsigned long long>(
                                                                        inboundMediaStats.AccessUnitsSent),
                                                                    static_cast<unsigned long long>(
                                                                        inboundMediaStats.BytesSent));
                                                            }
                                                        }
                                                        else inboundVideoObserveError = WAIT_TIMEOUT;
                                                    }
                                                    else inboundVideoObserveError = HRESULT_CODE(monitorHr);
                                                }
                                            }
                                        }
                                        else inboundStreamStartResponseResult =
                                            HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        }
        SecureZeroMemory(outboundStreamStart.Response.StreamKey.data(),
            outboundStreamStart.Response.StreamKey.size());
        const auto lcidTxtShape = SummarizeDnsSdTxtValueShape(selectedRdLinkCandidate, "lcid");
        const auto rcidTxtShape = SummarizeDnsSdTxtValueShape(selectedRdLinkCandidate, "rcid");
        const auto evalTxtShape = SummarizeDnsSdTxtValueShape(selectedRdLinkCandidate, "eval");
        const auto riftTxtShape = SummarizeDnsSdTxtValueShape(selectedRdLinkCandidate, "rift");
        const auto allLcidTxtShape = SummarizeAllDnsSdTxtValueShapes(rdLinkDiscovery.Candidates, "lcid");
        const auto allRcidTxtShape = SummarizeAllDnsSdTxtValueShapes(rdLinkDiscovery.Candidates, "rcid");
        const auto allEvalTxtShape = SummarizeAllDnsSdTxtValueShapes(rdLinkDiscovery.Candidates, "eval");
        const auto allRiftTxtShape = SummarizeAllDnsSdTxtValueShapes(rdLinkDiscovery.Candidates, "rift");
        const auto companionLcidTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "lcid", "_companion-link._tcp.local.");
        const auto companionRcidTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "rcid", "_companion-link._tcp.local.");
        const auto companionEvalTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "eval", "_companion-link._tcp.local.");
        const auto companionRiftTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "rift", "_companion-link._tcp.local.");
        const auto remotedLcidTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "lcid", "_remoted._tcp.local.");
        const auto remotedRcidTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "rcid", "_remoted._tcp.local.");
        const auto remotedEvalTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "eval", "_remoted._tcp.local.");
        const auto remotedRiftTxtShape = SummarizeAllDnsSdTxtValueShapes(
            rdLinkDiscovery.Candidates, "rift", "_remoted._tcp.local.");
        std::wprintf(L"{\"companion_host\":\"%s\",\"profile_loaded\":true,\"self_info_loaded\":true,\"credential_loaded\":true,\"mdns_responses\":%llu,\"tcp_accept_ntbs\":%llu,\"pairverify_output_ntbs\":%llu,\"session_start_response\":%s,\"session_start_id\":%lu,\"session_start_combined_id\":\"0x%016llX\",\"session_start_win32_error\":%lu,\"systeminfo_response\":%s,\"systeminfo_win32_error\":%lu,\"inbound_rapport_request\":%s,\"inbound_streamstart\":%s,\"inbound_streamstart_valid\":%s,\"inbound_streamstart_response_sent\":%s,\"inbound_media_route_valid\":%s,\"inbound_streamstart_local_port\":%u,\"inbound_streamstart_response_hresult\":0x%08lX,\"inbound_hidrelay_streamstart\":%s,\"inbound_hidrelay_tcp_accepted\":%s,\"inbound_hidrelay_local_tcp_port\":%u,\"inbound_hidrelay_accept_hresult\":0x%08lX,\"inbound_hidrelay_pump_error\":%lu,\"inbound_hidrelay_encrypted_messages\":%llu,\"inbound_hidrelay_handler_invocations\":%llu,\"inbound_hidrelay_encrypted_payload_bytes\":%llu,\"inbound_hidrelay_opack_payloads\":%llu,\"inbound_hidrelay_opack_dictionaries\":%llu,\"inbound_hidrelay_opack_arrays\":%llu,\"inbound_hidrelay_opack_data\":%llu,\"inbound_hidrelay_opack_other\":%llu,\"inbound_hidrelay_sidecar_event_envelopes\":%llu,\"inbound_hidrelay_sidecar_inner_opack_payloads\":%llu,\"inbound_hidrelay_sidecar_inner_opack_dictionaries\":%llu,\"inbound_hidrelay_sidecar_inner_opack_arrays\":%llu,\"inbound_hidrelay_sidecar_inner_opack_data\":%llu,\"inbound_hidrelay_sidecar_inner_opack_other\":%llu,\"inbound_hidrelay_report_map_candidates\":%llu,\"inbound_hidrelay_case4_report_candidates\":%llu,\"case4_pointer_input_requested\":%s,\"case4_pointer_input_setup_hresult\":0x%08lX,\"case4_pointer_input_events\":%llu,\"inbound_hidrelay_hidrequest_record_candidates\":%llu,\"inbound_hidrelay_hidrequest_discriminant_mask\":%u,\"inbound_hidrelay_direct_report_shape_candidates\":%llu,\"inbound_hidrelay_direct_report_case_mask\":%u,\"inbound_hidrelay_pen_vendor_record_candidates\":%llu,\"inbound_hidrelay_sidecar_event_pen_vendor_record_candidates\":%llu,\"inbound_hidrelay_sidecar_event_report_shape_candidates\":%llu,\"inbound_hidrelay_sidecar_event_report_case_mask\":%u,\"inbound_hidrelay_transport_tag_08_messages\":%llu,\"inbound_hidrelay_transport_tag_0c_messages\":%llu,\"inbound_hidrelay_other_transport_tag_messages\":%llu,\"inbound_hidrelay_min_authenticated_payload_bytes\":%llu,\"inbound_hidrelay_max_authenticated_payload_bytes\":%llu,\"inbound_video_observe_started\":%s,\"inbound_video_observe_error\":%lu,\"inbound_video_matching_udp_datagrams\":%llu,\"inbound_video_unrelated_frames\":%llu,\"inbound_video_rtp_packets\":%llu,\"inbound_video_rtp_bytes_after_base_header\":%llu,\"inbound_video_invalid_rtp_packets\":%llu,\"inbound_video_payload_type_observed\":%s,\"inbound_video_payload_type\":%u,\"inbound_video_payload_type_changed\":%s,\"hidrelay_stream_name_candidate\":\"HIDRelay\",\"stream_start_parse_hresult\":0x%08lX,\"stream_start_peer_port\":%u,\"stream_start_flags\":%lu,\"stream_start_traffic_flags\":%lu,\"stream_start_has_peer_address\":%s,\"stream_start_has_peer_mac\":%s,\"stream_start_has_service\":%s,\"rdlink_tcp_connected\":%s,\"rdlink_pairverify_authenticated\":%s,\"rdlink_peer_identity_matched\":%s,\"rdlink_handoff_hresult\":0x%08lX,\"rdlink_connect_error\":%lu,\"outbound_streamstart_attempted\":%s,\"outbound_streamstart_xid\":%lu,\"outbound_streamstart_response\":%s,\"outbound_streamstart_valid\":%s,\"outbound_streamstart_error\":%lu,\"outbound_streamstart_parse_hresult\":0x%08lX,\"outbound_streamstart_local_port\":%u,\"outbound_streamstart_peer_port\":%u,\"outbound_streamstart_has_peer_mac\":%s,\"outbound_media_transport_config_valid\":%s,\"dns_sd_txt_lcid_count\":%llu,\"dns_sd_txt_lcid_min_len\":%llu,\"dns_sd_txt_lcid_max_len\":%llu,\"dns_sd_txt_rcid_count\":%llu,\"dns_sd_txt_rcid_min_len\":%llu,\"dns_sd_txt_rcid_max_len\":%llu,\"dns_sd_txt_eval_count\":%llu,\"dns_sd_txt_eval_min_len\":%llu,\"dns_sd_txt_eval_max_len\":%llu,\"dns_sd_txt_rift_count\":%llu,\"dns_sd_txt_rift_min_len\":%llu,\"dns_sd_txt_rift_max_len\":%llu,\"companion_txt_lcid_count\":%llu,\"companion_txt_rcid_count\":%llu,\"companion_txt_eval_count\":%llu,\"companion_txt_rift_count\":%llu,\"remoted_txt_lcid_count\":%llu,\"remoted_txt_rcid_count\":%llu,\"remoted_txt_eval_count\":%llu,\"remoted_txt_rift_count\":%llu,\"rdlink_txt_lcid_count\":%llu,\"rdlink_txt_lcid_min_len\":%llu,\"rdlink_txt_lcid_max_len\":%llu,\"rdlink_txt_rcid_count\":%llu,\"rdlink_txt_rcid_min_len\":%llu,\"rdlink_txt_rcid_max_len\":%llu,\"rdlink_txt_eval_count\":%llu,\"rdlink_txt_eval_min_len\":%llu,\"rdlink_txt_eval_max_len\":%llu,\"rdlink_txt_rift_count\":%llu,\"rdlink_txt_rift_min_len\":%llu,\"rdlink_txt_rift_max_len\":%llu,\"sidecar_admitted\":false,\"video_verified\":false}\n",
            verified ? L"verified" : L"not_verified",
            static_cast<unsigned long long>(host.MdnsResponseCount),
            static_cast<unsigned long long>(host.TcpAcceptOutputNtbCount),
            static_cast<unsigned long long>(host.PairVerify.PairVerify.OutputNtbCount),
            sessionStartResponse ? L"true" : L"false",
            static_cast<unsigned long>(nativeSessionId),
            static_cast<unsigned long long>(combinedSessionId),
            static_cast<unsigned long>(sessionStartError),
            systemInfoResponse ? L"true" : L"false",
            static_cast<unsigned long>(systemInfoError),
            inboundRapportRequest ? L"true" : L"false",
            inboundStreamStart ? L"true" : L"false",
            inboundStreamStartValid ? L"true" : L"false",
            inboundStreamStartResponseSent ? L"true" : L"false",
            inboundMediaRouteValid ? L"true" : L"false",
            static_cast<unsigned>(inboundStreamStartLocalPort),
            static_cast<unsigned long>(inboundStreamStartResponseResult),
            inboundHidRelayStreamStart ? L"true" : L"false",
            inboundHidRelayTcpAccepted ? L"true" : L"false",
            static_cast<unsigned>(inboundHidRelayLocalTcpPort),
            static_cast<unsigned long>(inboundHidRelayAcceptanceResult),
            static_cast<unsigned long>(inboundHidRelayPumpError),
            static_cast<unsigned long long>(inboundHidRelayEncryptedMessages),
            static_cast<unsigned long long>(inboundHidRelayHandlerInvocations),
            static_cast<unsigned long long>(inboundHidRelayEncryptedPayloadBytes),
            static_cast<unsigned long long>(inboundHidRelayOpackPayloads),
            static_cast<unsigned long long>(inboundHidRelayOpackDictionaries),
            static_cast<unsigned long long>(inboundHidRelayOpackArrays),
            static_cast<unsigned long long>(inboundHidRelayOpackData),
            static_cast<unsigned long long>(inboundHidRelayOpackOther),
            static_cast<unsigned long long>(inboundHidRelaySidecarEventEnvelopes),
            static_cast<unsigned long long>(inboundHidRelaySidecarInnerOpackPayloads),
            static_cast<unsigned long long>(inboundHidRelaySidecarInnerOpackDictionaries),
            static_cast<unsigned long long>(inboundHidRelaySidecarInnerOpackArrays),
            static_cast<unsigned long long>(inboundHidRelaySidecarInnerOpackData),
            static_cast<unsigned long long>(inboundHidRelaySidecarInnerOpackOther),
            static_cast<unsigned long long>(inboundHidRelayReportMapCandidates),
            static_cast<unsigned long long>(inboundHidRelayCase4ReportCandidates),
            companionPointerInputRequested ? L"true" : L"false",
            static_cast<unsigned long>(inboundPointerInputResult),
            static_cast<unsigned long long>(inboundPointerInputEvents),
            static_cast<unsigned long long>(inboundHidRelayHidRequestCandidates),
            static_cast<unsigned>(inboundHidRelayHidRequestDiscriminantMask), static_cast<unsigned long long>(inboundHidRelayDirectReportShapeCandidates), static_cast<unsigned>(inboundHidRelayDirectReportCaseMask),
            static_cast<unsigned long long>(inboundHidRelayPenVendorRecordCandidates),
            static_cast<unsigned long long>(inboundHidRelaySidecarEventPenVendorRecordCandidates),
            static_cast<unsigned long long>(inboundHidRelaySidecarEventDirectReportShapeCandidates),
            static_cast<unsigned>(inboundHidRelaySidecarEventDirectReportCaseMask),
            static_cast<unsigned long long>(inboundHidRelayTransportTag08Messages),
            static_cast<unsigned long long>(inboundHidRelayTransportTag0CMessages),
            static_cast<unsigned long long>(inboundHidRelayOtherTransportTagMessages),
            static_cast<unsigned long long>(inboundHidRelayMinPayloadBytes),
            static_cast<unsigned long long>(inboundHidRelayMaxPayloadBytes),
            inboundVideoObserveStarted ? L"true" : L"false",
            static_cast<unsigned long>(inboundVideoObserveError),
            static_cast<unsigned long long>(inboundVideoMatchingUdpDatagrams),
            static_cast<unsigned long long>(inboundVideoUnrelatedFrames),
            static_cast<unsigned long long>(inboundVideoRtpPackets),
            static_cast<unsigned long long>(inboundVideoRtpBytesAfterBaseHeader),
            static_cast<unsigned long long>(inboundVideoInvalidRtpPackets),
            inboundVideoPayloadTypeObserved ? L"true" : L"false",
            static_cast<unsigned>(inboundVideoPayloadType),
            inboundVideoPayloadTypeChanged ? L"true" : L"false",
            static_cast<unsigned long>(streamStartParseResult),
            static_cast<unsigned>(streamStartRequest.PeerPort),
            static_cast<unsigned long>(streamStartRequest.StreamFlags),
            static_cast<unsigned long>(streamStartRequest.TrafficFlags),
            streamStartRequest.PeerAddress ? L"true" : L"false",
            streamStartRequest.PeerMacAddress ? L"true" : L"false",
            streamStartRequest.ServiceType ? L"true" : L"false",
            rdLinkTcpConnected ? L"true" : L"false",
            rdLinkPairVerifyAuthenticated ? L"true" : L"false",
            rdLinkPeerIdentityMatched ? L"true" : L"false",
            static_cast<unsigned long>(ncmHandoffResult),
            static_cast<unsigned long>(rdLinkConnectError),
            outboundStreamStartAttempted ? L"true" : L"false",
            static_cast<unsigned long>(outboundStreamStart.Request.Xid),
            outboundStreamStartResponse ? L"true" : L"false",
            outboundStreamStartValid ? L"true" : L"false",
            static_cast<unsigned long>(outboundStreamStartError),
            static_cast<unsigned long>(outboundStreamStart.ResponseParseResult),
            static_cast<unsigned>(outboundStreamStartLocalPort),
            static_cast<unsigned>(outboundStreamStart.Response.Port),
            outboundStreamStart.Response.MacAddress ? L"true" : L"false",
            outboundMediaTransportConfigValid ? L"true" : L"false",
            static_cast<unsigned long long>(allLcidTxtShape.Count),
            static_cast<unsigned long long>(allLcidTxtShape.MinimumLength),
            static_cast<unsigned long long>(allLcidTxtShape.MaximumLength),
            static_cast<unsigned long long>(allRcidTxtShape.Count),
            static_cast<unsigned long long>(allRcidTxtShape.MinimumLength),
            static_cast<unsigned long long>(allRcidTxtShape.MaximumLength),
            static_cast<unsigned long long>(allEvalTxtShape.Count),
            static_cast<unsigned long long>(allEvalTxtShape.MinimumLength),
            static_cast<unsigned long long>(allEvalTxtShape.MaximumLength),
            static_cast<unsigned long long>(allRiftTxtShape.Count),
            static_cast<unsigned long long>(allRiftTxtShape.MinimumLength),
            static_cast<unsigned long long>(allRiftTxtShape.MaximumLength),
            static_cast<unsigned long long>(companionLcidTxtShape.Count),
            static_cast<unsigned long long>(companionRcidTxtShape.Count),
            static_cast<unsigned long long>(companionEvalTxtShape.Count),
            static_cast<unsigned long long>(companionRiftTxtShape.Count),
            static_cast<unsigned long long>(remotedLcidTxtShape.Count),
            static_cast<unsigned long long>(remotedRcidTxtShape.Count),
            static_cast<unsigned long long>(remotedEvalTxtShape.Count),
            static_cast<unsigned long long>(remotedRiftTxtShape.Count),
            static_cast<unsigned long long>(lcidTxtShape.Count),
            static_cast<unsigned long long>(lcidTxtShape.MinimumLength),
            static_cast<unsigned long long>(lcidTxtShape.MaximumLength),
            static_cast<unsigned long long>(rcidTxtShape.Count),
            static_cast<unsigned long long>(rcidTxtShape.MinimumLength),
            static_cast<unsigned long long>(rcidTxtShape.MaximumLength),
            static_cast<unsigned long long>(evalTxtShape.Count),
            static_cast<unsigned long long>(evalTxtShape.MinimumLength),
            static_cast<unsigned long long>(evalTxtShape.MaximumLength),
            static_cast<unsigned long long>(riftTxtShape.Count),
            static_cast<unsigned long long>(riftTxtShape.MinimumLength),
            static_cast<unsigned long long>(riftTxtShape.MaximumLength));
        winrt::uninit_apartment();
        return systemInfoResponse && (!outboundNwPathEnabled ||
            (rdLinkPeerIdentityMatched && outboundStreamStartValid &&
                outboundMediaTransportConfigValid)) ? 0 : 5;
    }

    if (companionPairing)
    {
        try { winrt::init_apartment(winrt::apartment_type::multi_threaded); }
        catch (const winrt::hresult_error& apartmentError)
        {
            std::wprintf(L"{\"pairsetup\":\"not_started\",\"winrt_hresult\":0x%08lX,\"m1_sent\":false}\n",
                static_cast<unsigned long>(apartmentError.code()));
            return 4;
        }
        DWORD targetError = ERROR_SUCCESS, selfInfoError = ERROR_SUCCESS;
        std::string binding;
        const bool targetMatches = OpenSidecar::HostConfig::LoadCredentialTarget(std::wstring(argv[4]),
            channel.DeviceInstanceId(), binding, targetError);
        OpenSidecar::RapportOpackValue selfInfo{};
        const bool selfInfoLoaded = targetMatches && OpenSidecar::HostConfig::LoadPairingSelfInfo(
            std::wstring(argv[5]), selfInfo, selfInfoError);
        OpenSidecar::CompanionLocalIdentity identity;
        const HRESULT identityResult = selfInfoLoaded
            ? (companionResume
                ? OpenSidecar::InitializeCompanionPendingIdentityFromDpapiFile(
                    pendingCredentialPath, binding, identity)
                : OpenSidecar::GenerateCompanionLocalIdentity(identity))
            : E_PENDING;
        if (!targetMatches || !selfInfoLoaded || FAILED(identityResult))
        {
            const DWORD code = !targetMatches ? targetError :
                (!selfInfoLoaded ? selfInfoError : HRESULT_CODE(identityResult));
            std::wprintf(L"{\"pairsetup\":\"not_started\",\"usb_target_matches\":%s,"
                L"\"self_info_loaded\":%s,\"win32_error\":%lu,\"m1_sent\":false}\n",
                targetMatches ? L"true" : L"false", selfInfoLoaded ? L"true" : L"false",
                static_cast<unsigned long>(code));
            winrt::uninit_apartment();
            return 4;
        }

        bool codeRequested = false;
        bool codeEntered = false;
        const OpenSidecar::CompanionPairSetupPinProvider pinProvider =
            [&codeRequested, &codeEntered, passwordType = static_cast<uint8_t>(type10Pairing ? 10 : 3)](std::string& password) {
                codeRequested = true;
                codeEntered = ReadOperatorPassword(passwordType, password);
                return codeEntered;
            };
        auto pairing = OpenSidecar::RunNativeCompanionPairing(channel, budgetMs,
            pairSetupBudgetMs, identity, binding, pendingCredentialPath,
            resultCredentialPath, selfInfo, selfInfo, type10Pairing ? 10 : 3, 0, pinProvider, companionResume,
            detailedPairingResult ? 30000u : 0u);
        bool sessionStartResponse = false;
        bool systemInfoResponse = false;
        bool inboundRapportRequest = false;
        bool inboundStreamStart = false;
        bool inboundStreamStartValid = false;
        uint32_t nativeSessionId = 0;
        uint64_t combinedSessionId = 0;
        DWORD sessionStartError = ERROR_SUCCESS;
        DWORD systemInfoError = ERROR_SUCCESS;
        if (pairing.PairSetup.Status == OpenSidecar::NativeCompanionPairSetupReport::Result::Complete &&
            pairing.PairVerify.Status == OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified &&
            pairing.PairVerifySession)
        {
            // This fresh USB-only probe uses the first native session counter
            // value and has no Bluetooth high-priority pipe.
            nativeSessionId = OpenSidecar::NextNativeRapportSessionId(0);
            const auto sessionStart = OpenSidecar::RunNativeRapportSessionStartRequest(
                channel, *pairing.PairVerifySession,
                OpenSidecar::MakeNativeSidecarRapportSessionStart(nativeSessionId, false),
                false, 0x0C, pairSetupBudgetMs);
            sessionStartResponse = sessionStart.Status ==
                OpenSidecar::NativeRapportRequestReport::Result::ResponseReceived;
            sessionStartError = sessionStart.Win32Error;
            combinedSessionId = sessionStart.CombinedSessionId;

            // Do not send the stateful application request unless the
            // authenticated session-start exchange produced a correlated reply.
            if (sessionStartResponse)
            {
                const auto rapport = OpenSidecar::RunNativeRapportRequest(channel,
                    *pairing.PairVerifySession, "_systemInfo", selfInfo, false, 0x0C,
                    pairSetupBudgetMs);
                systemInfoResponse = rapport.Status ==
                    OpenSidecar::NativeRapportRequestReport::Result::ResponseReceived;
                systemInfoError = rapport.Win32Error;

                // Keep the authenticated TCP/NCM session alive briefly after
                // _systemInfo. The iPad may issue a follow-up request on this
                // same Rapport connection; observe it without fabricating a
                // response or treating it as Sidecar admission.
                if (systemInfoResponse)
                {
                    OpenSidecar::CompanionNcmPairVerify::PendingRapportRequest incoming{};
                    const auto wait = OpenSidecar::WaitForNativeRapportInboundRequest(
                        channel, *pairing.PairVerifySession, 15000, incoming);
                    inboundRapportRequest = wait.Status ==
                        OpenSidecar::NativeRapportInboundWaitReport::Result::RequestReceived;
                    inboundStreamStart = inboundRapportRequest &&
                        incoming.Envelope.RequestId == "_streamStart";
                    if (inboundStreamStart)
                    {
                        OpenSidecar::UdpNwPathStreamStartRequest parsedRequest{};
                        inboundStreamStartValid = SUCCEEDED(
                            OpenSidecar::ParseUdpNwPathStreamStartRequest(
                                incoming.Envelope, parsedRequest));
                    }
                }
            }
        }
        const bool enrolled = pairing.PairSetup.Status ==
            OpenSidecar::NativeCompanionPairSetupReport::Result::Complete;
        const bool verified = pairing.PairVerify.Status ==
            OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified;
        const auto* pairSetupSession = pairing.PairSetupSession.get();
        const bool pairSetupError = pairSetupSession && pairSetupSession->HasPeerPairingError();
        const bool pairSetupErrorCodeValid = pairSetupSession && pairSetupSession->HasPeerPairingErrorCode();
        const unsigned pairSetupErrorCode = pairSetupErrorCodeValid ? pairSetupSession->PeerPairingErrorCode() : 0;
        const bool retryDelayPresent = pairSetupSession && pairSetupSession->HasPeerRetryDelay();
        const unsigned long long retryDelayLength = retryDelayPresent
            ? static_cast<unsigned long long>(pairSetupSession->PeerRetryDelayLength()) : 0;
        const bool retryDelaySecondsValid = pairSetupSession && pairSetupSession->HasPeerRetryDelaySeconds();
        const unsigned retryDelaySeconds = retryDelaySecondsValid ? pairSetupSession->PeerRetryDelaySeconds() : 0;
        std::wprintf(L"{\"usb_target_matches\":true,\"resumed_pending_identity\":%s,\"pairsetup\":\"%s\","
            L"\"pairsetup_win32_error\":%lu,\"pairsetup_error_present\":%s,"
            L"\"pairsetup_error_code_valid\":%s,\"pairsetup_error_code\":%u,"
            L"\"retry_delay_present\":%s,\"retry_delay_length\":%llu,"
            L"\"retry_delay_seconds_valid\":%s,\"retry_delay_seconds\":%u,\"credentials_enrolled\":%s,"
            L"\"companion_auth\":\"%s\",\"session_start_response\":%s,"
            L"\"session_start_id\":%lu,\"session_start_combined_id\":\"0x%016llX\",\"session_start_win32_error\":%lu,"
            L"\"systeminfo_response\":%s,\"systeminfo_win32_error\":%lu,"
            L"\"inbound_rapport_request\":%s,\"inbound_streamstart\":%s,"
            L"\"inbound_streamstart_valid\":%s,"
            L"\"sidecar_admitted\":false,\"video_verified\":false}\n",
            companionResume ? L"true" : L"false", PairSetupResultName(pairing.PairSetup.Status),
            static_cast<unsigned long>(pairing.PairSetup.Win32Error), pairSetupError ? L"true" : L"false",
            pairSetupErrorCodeValid ? L"true" : L"false", pairSetupErrorCode,
            retryDelayPresent ? L"true" : L"false", retryDelayLength,
            retryDelaySecondsValid ? L"true" : L"false", retryDelaySeconds, enrolled ? L"true" : L"false",
            verified ? L"verified" : (pairing.PairVerifyStarted ? L"not_verified" : L"not_started"),
            sessionStartResponse ? L"true" : L"false", static_cast<unsigned long>(nativeSessionId),
            static_cast<unsigned long long>(combinedSessionId),
            static_cast<unsigned long>(sessionStartError), systemInfoResponse ? L"true" : L"false",
            static_cast<unsigned long>(systemInfoError), inboundRapportRequest ? L"true" : L"false",
            inboundStreamStart ? L"true" : L"false",
            inboundStreamStartValid ? L"true" : L"false");
        winrt::uninit_apartment();
        // The attended launcher must leave stdin and stdout attached to a
        // real console. Give it a bounded outcome without capturing the PIN
        // or parsing a transcript. Keep the original CLI exit behavior.
        if (detailedPairingResult && !systemInfoResponse)
        {
            if (!pairing.PairSetupStarted) return 20;
            if (retryDelayPresent) return 21;
            if (pairSetupError) return codeRequested ? 22 : 23;
            if (codeRequested && !codeEntered) return 24;
            if (!enrolled && !codeRequested)
            {
                using SetupResult = OpenSidecar::NativeCompanionPairSetupReport::Result;
                const auto& link = pairing.Discovery.CompanionTcpStream;
                if (link && link->ResetReceived()) return 31;
                if (link && link->IsPeerClosed()) return 30;
                if (pairing.PairSetup.Status == SetupResult::IoFailure) return 29;
                if (link && pairing.PairSetup.Status == SetupResult::TimedOut)
                    return link->RequestAcknowledged() ? 33 : 32;
            }
            if (!enrolled) return codeRequested ? 25 : 26;
            if (!verified) return 27;
            return 28;
        }
        return systemInfoResponse ? 0 : 5;
    }

    OpenSidecar::RapportCompanionLinkAdvertisement companionHostAdv{};
    OpenSidecar::CompanionPairVerifyServer companionPassiveServer;
    bool companionHostAdvReady = false;
    bool companionPassiveServerReady = false;
    std::string hostIdsDeviceId;
    OpenSidecar::SidecarDisplayInit autoDisplayInit{};
    std::string autoDisplayInitVersionStorage;
    bool autoDisplayInitLoaded = false;
    OpenSidecar::CompanionPairVerifyClient client;
    OpenSidecar::CompanionPairVerifyClient rdLinkClient;
    std::string binding;
    if (verifyCommand)
    {
        try { winrt::init_apartment(winrt::apartment_type::multi_threaded); }
        catch (const winrt::hresult_error& error)
        {
            std::wprintf(L"{\"companion_auth\":\"not_started\",\"credential_loaded\":false,\"winrt_hresult\":0x%08lX}\n",
                static_cast<unsigned long>(error.code()));
            return 4;
        }
        DWORD targetError = ERROR_SUCCESS;
        const bool targetMatches = OpenSidecar::HostConfig::LoadCredentialTarget(std::wstring(argv[3]),
            channel.DeviceInstanceId(), binding, targetError);
        HRESULT loaded = targetMatches
            ? OpenSidecar::InitializeCompanionPairVerifyClientFromDpapiFile(
                std::wstring(argv[4]), binding, client)
            : HRESULT_FROM_WIN32(targetError);
        // Path A: when the credential is an operator_import clone rather than an
        // enrollment result, the result loader rejects it; fall back to the
        // imported loader. The live Pair-Verify still proves or disproves peer
        // acceptance; this only selects which loader initializes the client.
        bool importedCredentialUsed = false;
        if (!enrolledDisplay && targetMatches && FAILED(loaded))
        {
            const HRESULT importedLoaded =
                OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(
                    std::wstring(argv[4]), binding, client,
                    companionVerifySignatureOnly
                        ? OpenSidecar::CompanionM3ProofProfile::SignatureOnly
                        : OpenSidecar::CompanionM3ProofProfile::IdentifierAndSignature);
            if (SUCCEEDED(importedLoaded)) { loaded = importedLoaded; importedCredentialUsed = true; }
        }
        if (SUCCEEDED(loaded) && companionVerifyOmitAuth)
        {
            loaded = importedCredentialUsed
                ? (callbackFlags1 ? client.SelectCallbackFlags1Profile() : client.SelectAuthFieldMode(OpenSidecar::CompanionAuthFieldMode::Omitted))
                : E_ACCESSDENIED;
            if (FAILED(loaded)) client.Cancel();
        }
        HRESULT rdLinkLoaded = loaded;
        if (targetMatches && rdLinkVerify && SUCCEEDED(loaded))
        {
            rdLinkLoaded = importedCredentialUsed
                ? OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(
                    std::wstring(argv[4]), binding, rdLinkClient)
                : OpenSidecar::InitializeCompanionPairVerifyClientFromDpapiFile(
                    std::wstring(argv[4]), binding, rdLinkClient);
            // Apply the same callback-flags1 signature-only profile to the RDLink
            // client so the second (RDLink) Pair-Verify uses the clone's working
            // profile, matching the Companion client above.
            if (SUCCEEDED(rdLinkLoaded) && companionVerifyOmitAuth)
            {
                rdLinkLoaded = importedCredentialUsed
                    ? (callbackFlags1 ? rdLinkClient.SelectCallbackFlags1Profile()
                        : rdLinkClient.SelectAuthFieldMode(OpenSidecar::CompanionAuthFieldMode::Omitted))
                    : E_ACCESSDENIED;
                if (FAILED(rdLinkLoaded)) rdLinkClient.Cancel();
            }
        }
        if (!targetMatches || FAILED(loaded) || (rdLinkVerify && FAILED(rdLinkLoaded)))
        {
            winrt::uninit_apartment();
            std::wprintf(L"{\"companion_auth\":\"not_started\",\"usb_target_matches\":%s,\"credential_loaded\":false,\"win32_error\":%lu,\"m1_sent\":false}\n",
                targetMatches ? L"true" : L"false",
                static_cast<unsigned long>(targetMatches ? HRESULT_CODE(loaded) : targetError));
            return 4;
        }
        if (rdLinkHostAdvertise)
        {
            OpenSidecar::RapportCompanionLinkTxtProfile hostProfile{};
            OpenSidecar::CompanionLocalIdentity irkIdentity;
            DWORD profileErr = ERROR_SUCCESS;
            const bool profileOk = OpenSidecar::HostConfig::LoadCompanionHostProfile(
                std::wstring(argv[5]), hostProfile, profileErr);
            if (profileOk) hostIdsDeviceId = hostProfile.IdsDeviceId;
            const HRESULT irkHr = profileOk
                ? OpenSidecar::InitializeCompanionImportedIrkFromDpapiFile(
                    std::wstring(argv[6]), binding, irkIdentity)
                : HRESULT_FROM_WIN32(profileErr ? profileErr : ERROR_INVALID_DATA);
            HRESULT advHr = SUCCEEDED(irkHr)
                ? OpenSidecar::BuildRapportCompanionLinkAdvertisement(
                    irkIdentity.DeviceIrk.data(), hostProfile, companionHostAdv)
                : irkHr;
            if (SUCCEEDED(advHr) && !OpenSidecar::ValidateRapportCompanionLinkAdvertisement(companionHostAdv))
                advHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const HRESULT passiveHr = SUCCEEDED(advHr)
                ? OpenSidecar::InitializeCompanionImportedServerFromDpapiFile(
                    std::wstring(argv[4]), binding, companionPassiveServer)
                : advHr;
            companionPassiveServerReady = SUCCEEDED(passiveHr);
            companionHostAdvReady = SUCCEEDED(advHr) && companionPassiveServerReady;
            if (!companionHostAdvReady)
            {
                winrt::uninit_apartment();
                std::printf("{\"companion_host_adv\":\"not_started\",\"profile_loaded\":%s,\"hresult\":\"0x%08lX\"}\n",
                    profileOk ? "true" : "false", static_cast<unsigned long>(passiveHr));
                return 4;
            }
        }
        // Both relay commands use the display profile. Host advertisement is
        // optional and has no bearing on the video negotiation.
        if (rdLinkRelayDisplay)
        {
            DWORD initProfileErr = ERROR_SUCCESS;
            if (LoadSidecarDisplayInitProfile(OpenSidecar::DisplayInitProfilePath(),
                    autoDisplayInit, autoDisplayInitVersionStorage, initProfileErr))
            {
                autoDisplayInit.Version = autoDisplayInitVersionStorage;
                ApplySidecarBarPreference(autoDisplayInit);
                autoDisplayInitLoaded = true;
            }
        }
        winrt::uninit_apartment();
    }

    OpenSidecar::NativeNcmDiscoveryReport report{};
    // Hand the live Companion flow to Pair-Verify immediately. Holding an
    // unauthenticated socket for the RDLink discovery budget delays M1.
    if (rdLinkRouteDiscovery)
        std::printf("{\"usb_rdlink_route_discovery\":true,\"control_interface\":%u,\"data_interface\":%u,\"tcp_open_attempted\":false,\"pairverify_attempted\":false}\n",
            function == 0 ? 2u : 4u, function == 0 ? 3u : 5u);
    const bool completed = OpenSidecar::RunNativeNcmDiscovery(channel, budgetMs, report,
        rdLinkRouteDiscovery, !remoteDisplayConnect && !remotedRsdConnect && !rdLinkRouteDiscovery);
    const ULONGLONG tInitialDiscoveryDoneMs = GetTickCount64();
    if (rdLinkRouteDiscovery)
    {
        std::wprintf(L"{\"usb_dns_record_counts\":true,\"rdlink_ptr\":%zu,\"rdlink_srv\":%zu,"
            L"\"companion_ptr\":%zu,\"companion_srv\":%zu,\"remoted_ptr\":%zu,\"remoted_srv\":%zu}\n",
            report.EarlyRdLinkPtrCount, report.EarlyRdLinkSrvCount,
            report.EarlyCompanionPtrCount, report.EarlyCompanionSrvCount,
            report.EarlyRemotedPtrCount, report.EarlyRemotedSrvCount);
    }
    std::wprintf(L"{\"result\":\"%s\",\"win32_error\":%lu,\"output_ntbs\":%llu,"
        L"\"input_ntbs\":%llu,\"input_frames\":%llu,\"candidate_count\":%llu,"
        L"\"neighbor_resolved\":%s,\"neighbor_target_from_mdns_source\":%s,"
        L"\"rdlink_neighbor_resolved\":%s,\"rdlink_target_from_mdns_source\":%s,\"rdlink_port\":%u,"
        L"\"remote_display_neighbor_resolved\":%s,\"remote_display_target_from_mdns_source\":%s,"
        L"\"companion_port\":%u,\"companion_tcp_connected\":%s,"
        L"\"local_tcp_port\":%u,\"native_session_verified\":false,"
        L"\"sidecar_admitted\":false,\"video_verified\":false}\n",
        ResultName(report.Status), static_cast<unsigned long>(report.Win32Error),
        static_cast<unsigned long long>(report.OutputNtbCount),
        static_cast<unsigned long long>(report.InputNtbCount),
        static_cast<unsigned long long>(report.InputFrameCount),
        static_cast<unsigned long long>(report.Candidates.size()),
        report.NeighborResolved ? L"true" : L"false",
        report.NeighborTargetFromResponseSource ? L"true" : L"false",
        report.RdLinkNeighborResolved ? L"true" : L"false",
        report.RdLinkTargetFromResponseSource ? L"true" : L"false", report.RdLinkPort,
        report.RemoteDisplayNeighborResolved ? L"true" : L"false",
        report.RemoteDisplayTargetFromResponseSource ? L"true" : L"false",
        report.CompanionPort,
        report.CompanionTcpConnected ? L"true" : L"false", report.LocalTcpPort);
    for (const auto& endpoint : report.Candidates)
    {
        std::wprintf(L"candidate service=%S address_count=%llu\n",
            endpoint.Service.c_str(),
            static_cast<unsigned long long>(endpoint.Addresses.size()));
        if (endpoint.Service != "_rdlink._tcp.local." &&
            endpoint.Service != "_remoted._tcp.local.") continue;
        const wchar_t* serviceLabel = endpoint.Service == "_rdlink._tcp.local."
            ? L"rdlink" : L"remote_display";
        size_t validEndpointAddressCount = 0;
        for (size_t index = 0; index < endpoint.Addresses.size() &&
            index < endpoint.AddressLengths.size(); ++index)
        {
            const auto address = FormatDnsSdAddress(endpoint.Addresses[index],
                endpoint.AddressLengths[index]);
            if (!address.empty())
                ++validEndpointAddressCount;
        }
        std::wprintf(L"%s_endpoint_address_count=%llu\n", serviceLabel,
            static_cast<unsigned long long>(validEndpointAddressCount));
        // If the mDNS packet omitted an address record, retain its link-local
        // sender as an explicitly labeled fallback candidate for this NCM link.
        if (endpoint.Addresses.empty() && endpoint.ResponseSourceAddressLength == 16)
        {
            const auto address = FormatDnsSdAddress(endpoint.ResponseSourceAddress, 16);
            if (!address.empty())
                std::wprintf(L"%s_response_source_candidate_present=true\n", serviceLabel);
        }
    }

    if (remoteDisplayConnect)
    {
        OpenSidecar::Ipv6TcpEthernetConfig endpoint{};
        if (!completed || !OpenSidecar::BuildNativeNcmRemoteDisplayTcpEndpoint(
                report, endpoint) || report.OutputNtbCount >= 0xFFFF)
        {
            std::wprintf(L"{\"remote_display_tcp\":\"not_started\",\"route_resolved\":%s,\"win32_error\":%lu,\"sidecar_admitted\":false,\"video_verified\":false}\n",
                report.RemoteDisplayNeighborResolved ? L"true" : L"false",
                static_cast<unsigned long>(report.Win32Error));
            return 5;
        }
        uint8_t random[6]{};
        if (BCryptGenRandom(nullptr, random, sizeof(random),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            std::wprintf(L"{\"remote_display_tcp\":\"not_started\",\"win32_error\":31}\n");
            return 5;
        }
        endpoint.SourcePort = static_cast<uint16_t>(49152u +
            ((((uint16_t(random[0]) << 8) | random[1])) & 0x3FFFu));
        const uint32_t initialSequence = (uint32_t(random[2]) << 24) |
            (uint32_t(random[3]) << 16) | (uint32_t(random[4]) << 8) | random[5];
        SecureZeroMemory(random, sizeof(random));
        auto opened = OpenSidecar::RunNativeNcmTcpActiveOpen(channel, endpoint,
            initialSequence, budgetMs, static_cast<uint16_t>(report.OutputNtbCount));
        const bool connected = opened.Status ==
            OpenSidecar::NativeNcmTcpActiveOpenReport::Result::Connected && opened.Stream;
        std::wprintf(L"{\"remote_display_tcp\":\"%s\",\"route_resolved\":true,\"input_transfers\":%llu,\"output_ntbs\":%llu,\"win32_error\":%lu,\"application_bytes_sent\":false,\"authenticated\":false,\"sidecar_admitted\":false,\"video_verified\":false}\n",
            connected ? L"connected" : L"failed",
            static_cast<unsigned long long>(opened.InputTransferCount),
            static_cast<unsigned long long>(opened.OutputNtbCount),
            static_cast<unsigned long>(opened.Win32Error));
        return connected ? 0 : 5;
    }

    if (remotedRsdConnect)
    {
        if (!completed || (!report.RemoteDisplayNeighborResolved && !report.NeighborResolved) ||
            report.OutputNtbCount >= 0xFFFF)
        {
            std::wprintf(L"{\"remote_xpc_rsd\":\"not_started\",\"route_resolved\":false,\"win32_error\":%lu,\"sidecar_admitted\":false,\"video_verified\":false}\n",
                static_cast<unsigned long>(report.Win32Error));
            return 5;
        }
        uint8_t random[22]{};
        if (BCryptGenRandom(nullptr, random, sizeof(random),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        {
            std::wprintf(L"{\"remote_xpc_rsd\":\"not_started\",\"win32_error\":31}\n");
            return 5;
        }
        const uint16_t srcPort = static_cast<uint16_t>(49152u +
            ((((uint16_t(random[0]) << 8) | random[1])) & 0x3FFFu));
        const uint32_t initialSequence = (uint32_t(random[2]) << 24) |
            (uint32_t(random[3]) << 16) | (uint32_t(random[4]) << 8) | random[5];
        std::array<uint8_t, 16> hostUuid{};
        std::copy_n(random + 6, 16, hostUuid.begin());
        SecureZeroMemory(random, sizeof(random));

        OpenSidecar::RemoteXpc::NativeNcmRemoteXpcRsdResult rsdResult;
        const bool ok = OpenSidecar::RemoteXpc::OpenAndCompleteRemoteXpcHandshake(
            channel, report, srcPort, initialSequence,
            static_cast<uint16_t>(report.OutputNtbCount), hostUuid, budgetMs,
            rsdResult, static_cast<std::nullptr_t*>(nullptr));
        const auto& st = rsdResult.Rsd;
        const std::string serviceNamesJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(st.ServiceNames);
        std::printf("{\"remote_xpc_rsd\":\"%s\",\"port\":%u,\"tcp_connected\":%s,\"syn_reset\":%s,"
            "\"peer_settings\":%s,\"settings_acked\":%s,\"peer_root_ready\":%s,\"peer_reply_ready\":%s,"
            "\"handshake_sent\":%s,\"handshake_received\":%s,\"peer_protocol_version\":%llu,"
            "\"service_count\":%zu,\"service_names\":%s,\"has_lockdown\":%s,\"lockdown_untrusted_port\":%u,\"has_coredevice_tunnel\":%s,\"coredevice_tunnel_port\":%u,\"has_remote_display\":%s,"
            "\"protocol_error\":%s,\"input_transfers\":%zu,\"output_ntbs\":%zu,\"win32_error\":%lu}\n",
            ok ? "handshake_complete" : "failed",
            rsdResult.Port,
            rsdResult.TcpConnected ? "true" : "false",
            rsdResult.SynReset ? "true" : "false",
            st.PeerSettingsReceived ? "true" : "false",
            st.SettingsAckSent ? "true" : "false",
            st.PeerRootChannelReady ? "true" : "false",
            st.PeerReplyChannelReady ? "true" : "false",
            st.HandshakeSent ? "true" : "false",
            st.HandshakeReceived ? "true" : "false",
            static_cast<unsigned long long>(st.PeerProtocolVersion),
            st.ServiceCount,
            serviceNamesJson.c_str(),
            st.HasLockdownUntrusted ? "true" : "false",
            st.LockdownUntrustedPort,
            st.HasCoreDeviceTunnel ? "true" : "false",
            st.CoreDeviceTunnelPort,
            st.HasRemoteDisplayService ? "true" : "false",
            st.ProtocolError ? "true" : "false",
            rsdResult.InputTransfers,
            rsdResult.OutputNtbs,
            static_cast<unsigned long>(rsdResult.Win32Error));
        return ok ? 0 : 5;
    }

    if (verifyCommand && completed &&
        report.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::CompanionTcpConnected &&
        report.CompanionTcpStream)
    {
        OpenSidecar::CompanionNcmPairVerify session(client,
            *report.CompanionTcpStream, !companionVerifyOmitAuth);
        std::vector<uint8_t> initialOutput;
        if (!session.StartOnEstablishedTcp(initialOutput) || initialOutput.empty())
        {
            std::wprintf(L"{\"companion_auth\":\"not_started\",\"credential_loaded\":true,\"m1_sent\":false}\n");
            session.Cancel();
            return 4;
        }
        const auto authentication = OpenSidecar::RunNativeCompanionPairVerify(
            channel, session, initialOutput, budgetMs);
        const ULONGLONG tActiveVerifiedDoneMs = GetTickCount64();
        const bool authenticated = authentication.Status ==
            OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified;
        const bool m1Sent = authentication.OutputNtbCount != 0;
        std::wprintf(L"{\"companion_auth\":\"%s\",\"credential_loaded\":true,\"m3_profile\":\"%s\",\"auth_type_present\":%s,\"m1_sent\":%s,\"win32_error\":%lu,\"input_transfers\":%llu,\"output_ntbs\":%llu,\"m2_failure_stage\":\"%s\",\"link_failure_stage\":\"%s\",\"link_drain_bytes\":%llu,\"link_decoded_frames\":%llu,\"link_decoder_pending\":%llu,\"link_peer_closed\":%s,\"frame_decode_stage\":\"%s\",\"frame_size\":%llu,\"frame_first_byte\":%d,\"frame_dictionary\":%d,\"frame_entries\":%d,\"frame_has_pd\":%s,\"frame_has_xid\":%s,\"frame_has_ec\":%s,\"frame_has_em\":%s,\"frame_pairing_data_size\":%llu,\"expected_peer_id_len\":%llu,\"wire_peer_id_len\":%llu,\"sig_valid_with_wire_id\":%s,\"m2_sig_two_ephemerals\":%d,\"m2_sig_reversed_ephemerals\":%d,\"m4_substage\":\"%s\",\"m4_envelope_error\":%s,\"m4_field_count\":%d,\"m4_state_byte\":%d,\"m4_frame_stage\":%llu,\"m4_pd_size\":%llu,\"auth_type\":%d,\"create_proof\":%s,\"m4_has_inner_error\":%s,\"m4_extra_tag\":%d,\"m4_extra_val_byte\":%d,\"m2_proof_tags\":\"%hs\",\"sidecar_admitted\":false,\"video_verified\":false}\n",
            authenticated ? L"verified" : L"not_verified",
            client.M3Profile() == OpenSidecar::CompanionM3ProofProfile::SignatureOnly
                ? L"signature_only" : L"ordinary",
            client.AuthTypePresent() ? L"true" : L"false",
            m1Sent ? L"true" : L"false",
            static_cast<unsigned long>(authentication.Win32Error),
            static_cast<unsigned long long>(authentication.InputTransferCount),
            static_cast<unsigned long long>(authentication.OutputNtbCount),
            client.LastM2StageLabel(),
            session.LastLinkStageLabel(),
            session.LinkDrainBytes(),
            session.LinkDecodedFrames(),
            session.LinkDecoderPending(),
            session.LinkPeerClosed() ? L"true" : L"false",
            client.LastFrameStageLabel(),
            client.LastFrameSize(),
            client.LastFrameFirstByte(),
            client.LastFrameDictionary(),
            client.LastFrameEntries(),
            client.LastFrameHasPairingData() ? L"true" : L"false",
            client.LastFrameHasXid() ? L"true" : L"false",
            client.LastFrameHasErrorCode() ? L"true" : L"false",
            client.LastFrameHasErrorMessage() ? L"true" : L"false",
            client.LastPairingDataSize(),
            client.LastExpectedPeerIdLen(),
            client.LastWirePeerIdLen(),
            client.LastSignatureValidWithWireId() ? L"true" : L"false",
            client.LastM2TwoEphemeralSignature(),
            client.LastM2ReversedSignature(),
            client.LastM4SubStageLabel(),
            client.LastM4EnvelopeError() ? L"true" : L"false",
            client.LastM4FieldCount(),
            client.LastM4StateByte(),
            client.LastM4FrameStage(),
            client.LastM4PdSize(),
            client.LastAuthType(),
            client.LastCreateProof() ? L"true" : L"false",
            client.LastM4HasInnerError() ? L"true" : L"false",
            client.LastM4ExtraTag(),
            client.LastM4ExtraValByte(),
            client.LastM2ProofTags().c_str());
        {
            // Non-reversible SHA-256 of the live wire/host identifiers, so their
            // field provenance can be matched offline against the capture without
            // emitting any raw identifier.
            auto printSha = [](const wchar_t* label, const std::vector<uint8_t>& id)
            {
                if (id.empty()) return;
                unsigned char h[crypto_hash_sha256_BYTES]{};
                crypto_hash_sha256(h, id.data(), id.size());
                std::wprintf(L"%s=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x len=%zu\n",
                    label, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], id.size());
            };
            printSha(L"wire_peer_id_sha256_12", client.WirePeerIdentifier());
            printSha(L"host_id_sha256_12", client.HostIdentifierCopy());
        }
        if (callbackSessionStart)
        {
            if (!authenticated) { session.Cancel(); return 5; }
            const auto request = OpenSidecar::MakeNativeSidecarRapportSessionStart(
                OpenSidecar::NextNativeRapportSessionId(0), false);
            const auto acknowledgedBefore = report.CompanionTcpStream->AcknowledgedRequestBytes();
            // Pair-Verify installs ClientEncrypt-main / ServerEncrypt-main keys.
            // 0x08 selects the main stream; 0x0C selects high-priority keys.
            const auto exchange = OpenSidecar::RunNativeRapportSessionStartRequest(
                channel, session, request, false, 0x08, 8000);
            const bool responseValid = exchange.Status ==
                OpenSidecar::NativeRapportRequestReport::Result::ResponseReceived;
            const wchar_t* result = responseValid ? L"validated_response" :
                exchange.Status == OpenSidecar::NativeRapportRequestReport::Result::TimedOut
                    ? L"timed_out" : L"failed";
            std::wprintf(L"{\"companion_auth\":\"verified\",\"encrypted_session_start\":\"%s\","
                L"\"win32_error\":%lu,\"input_transfers\":%llu,\"output_ntbs\":%llu,"
                L"\"peer_session_id_present\":%s,\"same_authenticated_connection\":true,"
                L"\"sidecar_admitted\":false,\"video_verified\":false}\n",
                result, static_cast<unsigned long>(exchange.Win32Error),
                static_cast<unsigned long long>(exchange.InputTransferCount),
                static_cast<unsigned long long>(exchange.OutputNtbCount),
                exchange.PeerSessionId ? L"true" : L"false");
            const auto acknowledgedAfter = report.CompanionTcpStream->AcknowledgedRequestBytes();
            std::wprintf(L"{\"session_start_diagnostics\":true,\"frame_tag\":8,\"tcp_acknowledged_byte_delta\":%llu,"
                L"\"rapport_received_bytes\":%llu,\"encrypted_frames\":%llu,\"decrypted_frames\":%llu}\n",
                static_cast<unsigned long long>(acknowledgedAfter >= acknowledgedBefore ? acknowledgedAfter - acknowledgedBefore : 0),
                static_cast<unsigned long long>(session.RapportReceivedBytes()),
                static_cast<unsigned long long>(session.RapportEncryptedFrameCount()),
                static_cast<unsigned long long>(session.RapportDecryptedFrameCount()));
            session.Cancel();
            std::printf("{\"session_start_response_diagnostics\":true,\"decode_stage\":\"%s\","
                "\"error_code_present\":%s,\"error_code\":%llu,\"error_message_present\":%s}\n",
                session.RapportDecodeStage(), session.RapportErrorCodePresent() ? "true" : "false",
                static_cast<unsigned long long>(session.RapportErrorCode()),
                session.RapportErrorMessagePresent() ? "true" : "false");
            std::printf("{\"session_start_error_terms\":[");
            bool firstErrorTerm = true;
            for (size_t i = 0; i < OpenSidecar::RapportErrorTerms.size(); ++i)
            {
                if (!(session.RapportErrorTermMask() & (uint32_t{1} << i))) continue;
                const auto term = OpenSidecar::RapportErrorTerms[i];
                std::printf("%s\"%.*s\"", firstErrorTerm ? "" : ",",
                    static_cast<int>(term.size()), term.data());
                firstErrorTerm = false;
            }
            std::printf("]}\n");
            return responseValid ? 0 : 5;
        }
        if (rdLinkVerify)
        {
            if (authenticated && rdLinkSystemInfoProbe && !rdLinkAutoSystemInfo)
            {
                // Operator-selected current port, on the same USB peer address
                // and MAC already resolved for Companion. RDLink M2 must still
                // verify under the pinned peer key before any app request.
                report.RdLinkPeerAddress = report.ResolvedPeerAddress;
                report.RdLinkPeerMac = report.ResolvedPeerMac;
                report.RdLinkPort = diagnosticRdLinkPort;
                report.RdLinkNeighborResolved = true;
                report.RdLinkTargetFromResponseSource = false;
                std::printf("{\"rdlink_route\":\"operator_port_same_usb_peer\",\"bonjour_endpoint_verified\":false}\n");
            }
            size_t companionAnnouncementsSent = 0, companionMdnsRepliesSent = 0;
            bool companionPassiveTcpAccepted = false;
            bool companionPassiveVerified = false;
            bool companionPassiveRapportStarted = false;
            bool companionPassiveSystemInfoReplied = false;
            bool companionPassiveSessionStartReplied = false;
            size_t companionPassiveRequestCount = 0;
            size_t companionPassiveEventCount = 0;
            uint32_t companionPassiveResponderSessionId = 0;
            std::string companionPassiveFirstRequestKind = "none";
            std::string companionPassiveLastRequestKind = "none";
            std::string companionPassiveLastEventId = "none";
            std::vector<std::string> companionPassiveSysInfoReqKeys;
            std::vector<std::string> companionPassiveUpdateEvtKeys;
            std::optional<OpenSidecar::NcmIpv6CompanionLinkAdvertiser> hostAdvertiser;
            std::optional<OpenSidecar::NcmIpv6TcpPassiveOpen> hostListener;
            std::unique_ptr<OpenSidecar::NativeCompanionPairVerifyServerSession> hostPassiveVerifySession;
            OpenSidecar::RemoteXpc::NativeNcmRemoteXpcRsdResult rsdKeepalive;
            ULONGLONG tRsdCompleteMs = 0;
            ULONGLONG tPassiveTcpMs = 0;
            ULONGLONG tPassivePvMs = 0;
            ULONGLONG tPassiveSysInfoMs = 0;
            const auto postAuthUlaPrefix = OpenSidecar::DeriveNcmHostUlaPrefix64(report.LocalAddress);

            if (authenticated && (!report.RdLinkNeighborResolved || rdLinkHostAdvertise))
            {
                if (session.CurrentState() == decltype(session)::State::Verified &&
                    !session.BeginRapportReceive())
                {
                    session.Cancel();
                    return 5;
                }
                if (rdLinkRelayDisplay)
                {
                    // The Companion server enters SSessionWait after Pair-Verify.
                    // Start the ordinary Companion link while discovery still owns
                    // bulk input. RDLink advertises its service on its own socket.
                    std::vector<uint8_t> startOutput;
                    DWORD startError = ERROR_SUCCESS;
                    const bool queued = session.BeginDiagnosticCallbackSystemInfo(
                        session.ExpectedNextRapportXid(), "OpenSidecar", startOutput, false);
                    const bool written = queued && !startOutput.empty() &&
                        channel.WriteNtb(startOutput.data(), startOutput.size(), startError);
                    std::printf("{\"companion_client_system_info_sent\":%s,\"win32_error\":%lu}\n",
                        written ? "true" : "false", static_cast<unsigned long>(startError));
                    if (!written) { session.Cancel(); return 5; }
                    session.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                }
                OpenSidecar::NcmIpv6MdnsConfig config{};
                config.Network.SourceAddress = report.LocalAddress;
                config.Network.SourceMac = report.LocalMac;
                config.Ncm = channel.OutputLimits();
                config.RdLinkOnlyQuery = !rdLinkUnicastDiscovery;
                config.DirectPeerUnicast = rdLinkUnicastDiscovery;
                if (rdLinkUnicastDiscovery)
                {
                    config.Network.DestinationAddress = report.ResolvedPeerAddress;
                    config.Network.DestinationMac = report.ResolvedPeerMac;
                }
                uint8_t queryRandom[2]{};
                if (BCryptGenRandom(nullptr, queryRandom, sizeof(queryRandom), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                { session.Cancel(); return 5; }
                config.QuerySourcePort = static_cast<uint16_t>(49152u +
                    (((static_cast<uint16_t>(queryRandom[0]) << 8) | queryRandom[1]) & 0x3FFFu));
                config.QueryId = 0x5343;
                config.FirstNtbSequence = static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount);
                OpenSidecar::NcmIpv6MdnsDiscovery discovery(config);
                OpenSidecar::NcmIpv6MdnsConfig multicastConfig{};
                multicastConfig.Network.SourceAddress = report.LocalAddress;
                multicastConfig.Network.SourceMac = report.LocalMac;
                multicastConfig.Ncm = channel.OutputLimits();
                multicastConfig.RdLinkOnlyQuery = false;
                multicastConfig.DirectPeerUnicast = false;
                multicastConfig.QuerySourcePort = 5353;
                multicastConfig.QueryId = 0x5343;
                multicastConfig.FirstNtbSequence = static_cast<uint16_t>(config.FirstNtbSequence + 256u);
                OpenSidecar::NcmIpv6MdnsDiscovery multicastDiscovery(multicastConfig);
                auto receiver = session.CloneInputReceiver();
                DWORD discoveryError = 0;
                size_t queryCount = 0, multicastQueryCount = 0, candidateCount = 0;
                size_t mdnsResponses = 0, rdlinkPtrs = 0, rdlinkSrvs = 0;
                size_t companionPtrs = 0, companionSrvs = 0, remotedPtrs = 0, remotedSrvs = 0;
                size_t alternateRdLinkAddresses = 0;
                size_t multicastResponses = 0, multicastRdLinkRecords = 0;
                size_t multicastCompanionRecords = 0, multicastRemotedRecords = 0;
                size_t multicastTtl0RdLinkRecords = 0, multicastPeerQueries = 0, multicastUnparsed5353 = 0;
                size_t peerQueryServicesPtr = 0, peerQueryCompanionPtr = 0, peerQueryCompanionInst = 0;
                size_t peerQueryOurHost = 0, peerQueryRdLink = 0, peerQueryRemoted = 0, peerQueryOther = 0;
                size_t peerQueryNonzeroId = 0, peerQueryQuBit = 0;
                std::vector<uint16_t> peerQueryTypes;
                std::vector<std::string> peerQueryOtherTags;
                size_t neighborSolicitations = 0, neighborReplies = 0, routerSolicitationsSent = 0;
                if (rdLinkHostAdvertise && companionHostAdvReady)
                {
                    OpenSidecar::Ipv6UdpEthernetConfig hostNet{};
                    hostNet.SourceMac = report.LocalMac;
                    hostNet.SourceAddress = report.LocalAddress;
                    hostNet.DestinationMac = report.ResolvedPeerMac;
                    hostNet.DestinationAddress = report.ResolvedPeerAddress;
                    constexpr uint16_t hostAdvertisedPort = 49160;
                    hostAdvertiser.emplace(hostNet, channel.OutputLimits(),
                        static_cast<uint16_t>(config.FirstNtbSequence + 512u),
                        std::string("OpenSidecar"), std::string("opensidecar-host.local."),
                        hostAdvertisedPort, companionHostAdv);
                    hostListener.emplace(report.LocalMac, report.LocalAddress,
                        hostAdvertisedPort, 0x53431001u,
                        channel.InputLimits(), channel.OutputLimits(),
                        static_cast<uint16_t>(config.FirstNtbSequence + 768u));
                    if (!hostAdvertiser->IsValid())
                    {
                        hostAdvertiser.reset();
                        hostListener.reset();
                    }
                }
                size_t routerAdvertisementsSent = report.RouterAdvertisementsSent;
                size_t routerSolicitationsReceived = report.RouterSolicitationsObserved;
                if (rdLinkUnicastDiscovery)
                {
                    std::vector<uint8_t> raFrame, raNtb;
                    if (OpenSidecar::BuildIpv6RouterAdvertisementEthernetFrame(
                            report.LocalMac, report.LocalAddress, postAuthUlaPrefix, raFrame) &&
                        OpenSidecar::EncodeNcmNtb16({ raFrame }, channel.OutputLimits(),
                            static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount), raNtb) &&
                        channel.WriteNtb(raNtb.data(), raNtb.size(), discoveryError))
                    {
                        ++report.OutputNtbCount;
                        ++routerAdvertisementsSent;
                    }
                    if (!discoveryError && report.NeighborResolved &&
                        OpenSidecar::BuildIpv6RouterAdvertisementEthernetFrame(
                            report.LocalMac, report.LocalAddress, postAuthUlaPrefix, raFrame,
                            &report.ResolvedPeerMac, &report.ResolvedPeerAddress) &&
                        OpenSidecar::EncodeNcmNtb16({ raFrame }, channel.OutputLimits(),
                            static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount), raNtb) &&
                        channel.WriteNtb(raNtb.data(), raNtb.size(), discoveryError))
                    {
                        ++report.OutputNtbCount;
                        ++routerAdvertisementsSent;
                    }
                }
                ULONGLONG tPostAuthRdLinkMs = report.FirstRdLinkRecordTickMs;
                OpenSidecar::RemoteXpc::NativeNcmRemoteXpcRsdResult coreDeviceTunnelRsd;
                bool lockdownRemoteAttempted = false;
                uint16_t lockdownRemotePort = 0;
                bool lockdownRemoteTcpConnected = false;
                bool lockdownRemoteQuerySent = false;
                size_t lockdownRemoteRxBytes = 0;
                int lockdownRemoteFirstByte = -1;
                bool lockdownRemoteIsTlsHandshake = false;
                bool lockdownRemoteIsTlsAlert = false;
                bool lockdownRemotePeerClosed = false;
                size_t lockdownRemoteResetSegs = 0;
                DWORD lockdownRemoteErr = 0;
                bool coreDeviceHandshakeSent = false;
                bool coreDeviceReplyDecoded = false;
                DWORD coreDeviceHandshakeErr = 0;
                uint8_t coreDeviceSendStage = 0;
                const bool probeUntrustedRsdChildren =
                    GetEnvironmentVariableW(L"OPENSIDECAR_PROBE_RSD_CHILDREN", nullptr, 0) > 0;
                if (rdLinkUnicastDiscovery && !discoveryError)
                {
                    uint8_t rsdRandom[22]{};
                    if (BCryptGenRandom(nullptr, rsdRandom, sizeof(rsdRandom),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0)
                    {
                        const uint16_t rsdSourcePort = static_cast<uint16_t>(49152u +
                            ((((uint16_t(rsdRandom[0]) << 8) | rsdRandom[1])) & 0x3FFFu));
                        const uint32_t rsdInitialSeq = (uint32_t(rsdRandom[2]) << 24) |
                            (uint32_t(rsdRandom[3]) << 16) | (uint32_t(rsdRandom[4]) << 8) | rsdRandom[5];
                        std::array<uint8_t, 16> rsdHostUuid{};
                        std::copy_n(rsdRandom + 6, 16, rsdHostUuid.begin());
                        SecureZeroMemory(rsdRandom, sizeof(rsdRandom));
                        (void)OpenSidecar::RemoteXpc::OpenAndCompleteRemoteXpcHandshake(
                            channel, report, rsdSourcePort, rsdInitialSeq,
                            static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount + 1024u),
                            rsdHostUuid, 5000, rsdKeepalive, &session);
                        tRsdCompleteMs = GetTickCount64();
                        report.OutputNtbCount += rsdKeepalive.OutputNtbs;
                        if (probeUntrustedRsdChildren && rsdKeepalive.Rsd.CoreDeviceTunnelPort != 0)
                        {
                            const uint16_t cdSourcePort = static_cast<uint16_t>(
                                rsdSourcePort == 65535u ? 49152u : rsdSourcePort + 2u);
                            const bool cdConnected = OpenSidecar::RemoteXpc::OpenAndCompleteRemoteXpcHandshake(
                                channel, report, cdSourcePort, rsdInitialSeq + 0x10000u,
                                static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount + 1280u),
                                rsdHostUuid, 5000, coreDeviceTunnelRsd, &session,
                                rsdKeepalive.Rsd.CoreDeviceTunnelPort);
                            report.OutputNtbCount += coreDeviceTunnelRsd.OutputNtbs;
                            if (cdConnected && coreDeviceTunnelRsd.Stream && !coreDeviceTunnelRsd.Rsd.ProtocolError)
                            {
                                using OpenSidecar::RemoteXpc::XpcValue;
                                XpcValue cdHandshakeReq = XpcValue::MakeDict({
                                    { "request", XpcValue::MakeDict({
                                        { "_0", XpcValue::MakeDict({
                                            { "handshake", XpcValue::MakeDict({
                                                { "_0", XpcValue::MakeDict({
                                                    { "hostOptions", XpcValue::MakeDict({
                                                        { "attemptPairVerify", XpcValue::MakeBool(true) }
                                                    }) },
                                                    { "wireProtocolVersion", XpcValue::MakeInt64(19) }
                                                }) }
                                            }) }
                                        }) }
                                    }) }
                                });
                                coreDeviceHandshakeSent = true;
                                size_t cdOutDelta = 0;
                                coreDeviceReplyDecoded = OpenSidecar::RemoteXpc::SendXpcRequestAndWaitReply(
                                    channel, coreDeviceTunnelRsd, cdHandshakeReq, 1, 3000,
                                    cdOutDelta, coreDeviceHandshakeErr, &session, 5, true);
                                coreDeviceSendStage = coreDeviceTunnelRsd.Rsd.LastSendStage;
                                report.OutputNtbCount += cdOutDelta;
                            }
                        }
                        if (probeUntrustedRsdChildren && rsdKeepalive.Rsd.LockdownUntrustedPort != 0)
                        {
                            lockdownRemoteAttempted = true;
                            lockdownRemotePort = rsdKeepalive.Rsd.LockdownUntrustedPort;
                            OpenSidecar::Ipv6TcpEthernetConfig ldEndpoint{};
                            if (OpenSidecar::RemoteXpc::BuildRemoteXpcRsdEndpoint(
                                    report, lockdownRemotePort, ldEndpoint))
                            {
                                ldEndpoint.SourcePort = static_cast<uint16_t>(
                                    rsdSourcePort >= 65531u ? 49152u : rsdSourcePort + 4u);
                                auto ldOpened = OpenSidecar::RunNativeNcmTcpActiveOpen(
                                    channel, ldEndpoint, rsdInitialSeq + 0x20000u, 5000,
                                    static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount + 1536u),
                                    session);
                                report.OutputNtbCount += ldOpened.OutputNtbCount;
                                if (ldOpened.Status == OpenSidecar::NativeNcmTcpActiveOpenReport::Result::Connected &&
                                    ldOpened.Stream)
                                {
                                    lockdownRemoteTcpConnected = true;
                                    // Minimal TLS 1.2 ClientHello to test if lockdown.remote.untrusted expects TLS.
                                    std::vector<uint8_t> pkt = {
                                        0x16, 0x03, 0x01, 0x00, 0x3b, // TLS Record: Handshake, TLS 1.0, len=59
                                        0x01, 0x00, 0x00, 0x37,       // ClientHello, len=55
                                        0x03, 0x03,                   // TLS 1.2
                                        // 32-byte random:
                                        0x53, 0x43, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                                        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
                                        0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
                                        0x00,                         // session_id_len = 0
                                        0x00, 0x0c,                   // cipher_suites_len = 12
                                        0xc0, 0x2f,                   // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                                        0xc0, 0x30,                   // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                                        0xc0, 0x2b,                   // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                                        0x00, 0x9c,                   // TLS_RSA_WITH_AES_128_GCM_SHA256
                                        0x00, 0x9d,                   // TLS_RSA_WITH_AES_256_GCM_SHA384
                                        0x00, 0x2f,                   // TLS_RSA_WITH_AES_128_CBC_SHA
                                        0x01, 0x00,                   // compression_methods: null
                                        0x00, 0x04,                   // extensions_len = 4
                                        0x00, 0x23, 0x00, 0x00        // session_ticket (empty)
                                    };
                                    (void)BCryptGenRandom(nullptr, pkt.data() + 11, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
                                    std::vector<uint8_t> ldOutNtb;
                                    if (ldOpened.Stream->Append(pkt.data(), pkt.size(), ldOutNtb) && !ldOutNtb.empty() &&
                                        channel.WriteNtb(ldOutNtb.data(), ldOutNtb.size(), lockdownRemoteErr))
                                    {
                                        ldOpened.Stream->OutputWriteCompleted();
                                        ++report.OutputNtbCount;
                                        lockdownRemoteQuerySent = true;
                                        std::vector<uint8_t> ldRx;
                                        const ULONGLONG ldDeadline = GetTickCount64() + 3000;
                                        while (GetTickCount64() < ldDeadline)
                                        {
                                            OpenSidecar::NcmBulkReadResult ldRead{};
                                            if (!channel.ReadTransfer(100, ldRead, lockdownRemoteErr)) break;
                                            if (ldRead.Status == OpenSidecar::NcmBulkReadResult::Outcome::TimedOut) continue;
                                            std::vector<uint8_t> flowOut;
                                            if (session.ReadCompleted(ldRead.Bytes.data(), ldRead.Bytes.size(), ldRead.ShortPacket, flowOut) &&
                                                !flowOut.empty())
                                            {
                                                if (!channel.WriteNtb(flowOut.data(), flowOut.size(), lockdownRemoteErr)) break;
                                                session.OutputWriteCompleted();
                                                ++report.OutputNtbCount;
                                            }
                                            std::vector<uint8_t> ackNtb;
                                            if (!ldOpened.Stream->ReadCompleted(ldRead.Bytes.data(), ldRead.Bytes.size(), ldRead.ShortPacket, ackNtb)) break;
                                            if (!ackNtb.empty() && channel.WriteNtb(ackNtb.data(), ackNtb.size(), lockdownRemoteErr))
                                            {
                                                ldOpened.Stream->OutputWriteCompleted();
                                                ++report.OutputNtbCount;
                                            }
                                            std::vector<uint8_t> appChunk;
                                            ldOpened.Stream->DrainReceived(appChunk);
                                            if (!appChunk.empty())
                                                ldRx.insert(ldRx.end(), appChunk.begin(), appChunk.end());
                                            lockdownRemoteRxBytes = ldRx.size();
                                            if (!ldRx.empty())
                                            {
                                                lockdownRemoteFirstByte = ldRx[0];
                                                lockdownRemoteIsTlsHandshake = (ldRx[0] == 0x16);
                                                lockdownRemoteIsTlsAlert = (ldRx[0] == 0x15);
                                                if (ldRx.size() >= 5) break;
                                            }
                                            if (ldOpened.Stream->IsPeerClosed()) break;
                                        }
                                        lockdownRemotePeerClosed = ldOpened.Stream->IsPeerClosed();
                                        lockdownRemoteResetSegs = ldOpened.Stream->ResetSegments();
                                    }
                                }
                                else
                                {
                                    lockdownRemoteErr = ldOpened.Win32Error;
                                }
                            }
                        }
                    }
                }
                const ULONGLONG hostLoopStartMs = GetTickCount64();
                const auto deadline = hostLoopStartMs + (rdLinkUnicastDiscovery ? budgetMs : 5000);
                const ULONGLONG hostPreOpenDeadline = hostLoopStartMs +
                    ((std::min)(budgetMs, DWORD{ 8000 }));
                auto shouldContinueDiscoveryOrHostLoop = [&]() noexcept -> bool
                {
                    const ULONGLONG nowMs = GetTickCount64();
                    if (nowMs >= deadline || discoveryError) return false;
                    if (!report.RdLinkNeighborResolved) return true;
                    if (!rdLinkHostAdvertise) return false;
                    if (rdLinkDiscoveryOnly)
                        return !(companionPassiveSystemInfoReplied && nowMs - tPassiveSysInfoMs >= 500);
                    if (nowMs >= hostPreOpenDeadline) return false;
                    if (companionPassiveSystemInfoReplied && nowMs - tPassiveSysInfoMs >= 500)
                        return false;
                    if (!companionPassiveTcpAccepted && companionAnnouncementsSent >= 4 &&
                        nowMs >= hostLoopStartMs + 3500)
                        return false;
                    return true;
                };
                ULONGLONG nextQuery = 0;
                while (shouldContinueDiscoveryOrHostLoop())
                {
                    std::vector<uint8_t> output;
                    if (GetTickCount64() >= nextQuery)
                    {
                        if (!discovery.BuildQueryNtb(output)) { discoveryError = ERROR_INVALID_DATA; break; }
                        if (!channel.WriteNtb(output.data(), output.size(), discoveryError)) break;
                        ++queryCount;
                        ++report.OutputNtbCount;
                        if (rdLinkUnicastDiscovery)
                        {
                            if (!multicastDiscovery.BuildQueryNtb(output)) { discoveryError = ERROR_INVALID_DATA; break; }
                            if (!channel.WriteNtb(output.data(), output.size(), discoveryError)) break;
                            ++multicastQueryCount;
                            ++report.OutputNtbCount;
                        }
                        if (hostAdvertiser)
                        {
                            if (!hostAdvertiser->BuildAnnouncementNtb(output)) { discoveryError = ERROR_INVALID_DATA; break; }
                            if (!channel.WriteNtb(output.data(), output.size(), discoveryError)) break;
                            ++companionAnnouncementsSent;
                            ++report.OutputNtbCount;
                        }
                        nextQuery = GetTickCount64() + 1000;
                    }
                    OpenSidecar::NcmBulkReadResult read{};
                    if (!channel.ReadTransfer(100, read, discoveryError)) break;
                    if (read.Status == OpenSidecar::NcmBulkReadResult::Outcome::TimedOut) continue;
                    // Service TCP and authenticated unsolicited Companion traffic.
                    if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, output))
                    { discoveryError = ERROR_INVALID_DATA; break; }
                    if (!output.empty())
                    {
                        if (!channel.WriteNtb(output.data(), output.size(), discoveryError)) break;
                        session.OutputWriteCompleted();
                        ++report.OutputNtbCount;
                    }
                    if (!session.AdvanceAfterWrite(output) || !output.empty())
                    { discoveryError = ERROR_INVALID_DATA; break; }
                    if (rsdKeepalive.Stream && !OpenSidecar::RemoteXpc::PumpRemoteXpcKeepalive(
                            channel, rsdKeepalive, read.Bytes.data(), read.Bytes.size(),
                            read.ShortPacket, report.OutputNtbCount, discoveryError))
                        break;
                    if (coreDeviceTunnelRsd.Stream && !OpenSidecar::RemoteXpc::PumpRemoteXpcKeepalive(
                            channel, coreDeviceTunnelRsd, read.Bytes.data(), read.Bytes.size(),
                            read.ShortPacket, report.OutputNtbCount, discoveryError))
                        break;
                    if (hostListener && !hostPassiveVerifySession)
                    {
                        std::vector<uint8_t> passiveOut;
                        if (hostListener->ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                                read.ShortPacket, passiveOut) && !passiveOut.empty())
                        {
                            if (!channel.WriteNtb(passiveOut.data(), passiveOut.size(), discoveryError)) break;
                            hostListener->OutputWriteCompleted();
                            ++report.OutputNtbCount;
                        }
                        if (hostListener->CurrentState() == OpenSidecar::Ipv6TcpPassiveOpen::State::Established)
                        {
                            auto passiveConn = std::make_unique<OpenSidecar::NativeCompanionPairVerifyServerSession>(
                                companionPassiveServer, true, channel.InputLimits(), channel.OutputLimits());
                            std::vector<uint8_t> initOut;
                            if (hostListener->TakeAcceptedStream(passiveConn->TcpStream) &&
                                passiveConn->PairVerify.StartAsServerOnEstablishedTcp(initOut) && initOut.empty())
                            {
                                hostPassiveVerifySession = std::move(passiveConn);
                                companionPassiveTcpAccepted = true;
                                if (tPassiveTcpMs == 0) tPassiveTcpMs = GetTickCount64();
                            }
                        }
                    }
                    if (hostPassiveVerifySession)
                    {
                        std::vector<uint8_t> verifyOut;
                        if (hostPassiveVerifySession->PairVerify.ReadCompleted(
                                read.Bytes.data(), read.Bytes.size(), read.ShortPacket, verifyOut) &&
                            !verifyOut.empty())
                        {
                            if (!channel.WriteNtb(verifyOut.data(), verifyOut.size(), discoveryError)) break;
                            hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                            ++report.OutputNtbCount;
                        }
                        std::vector<uint8_t> advOut;
                        while (hostPassiveVerifySession->PairVerify.AdvanceAfterWrite(advOut) && !advOut.empty())
                        {
                            if (!channel.WriteNtb(advOut.data(), advOut.size(), discoveryError)) break;
                            hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                            ++report.OutputNtbCount;
                            advOut.clear();
                        }
                        if (discoveryError) break;
                        if (hostPassiveVerifySession->PairVerify.CurrentState() ==
                            OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified)
                        {
                            companionPassiveVerified = true;
                            if (tPassivePvMs == 0) tPassivePvMs = GetTickCount64();
                            if (!companionPassiveRapportStarted)
                            {
                                companionPassiveRapportStarted =
                                    hostPassiveVerifySession->PairVerify.BeginRapportReceive();
                                if (companionPassiveRapportStarted)
                                {
                                    std::vector<uint8_t> rapportAdvOut;
                                    while (hostPassiveVerifySession->PairVerify.AdvanceAfterWrite(rapportAdvOut) &&
                                        !rapportAdvOut.empty())
                                    {
                                        if (!channel.WriteNtb(rapportAdvOut.data(), rapportAdvOut.size(), discoveryError)) break;
                                        hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                                        ++report.OutputNtbCount;
                                        rapportAdvOut.clear();
                                    }
                                    if (discoveryError) break;
                                }
                            }
                        }
                        if (companionPassiveRapportStarted)
                        {
                            OpenSidecar::CompanionNcmDuplexPairVerify::PendingRapportRequest passiveReq;
                            while (hostPassiveVerifySession->PairVerify.TakePendingRapportRequest(passiveReq))
                            {
                                ++companionPassiveRequestCount;
                                const std::string reqKind =
                                    passiveReq.Envelope.RequestId == "_sessionStart" ? "session_start" :
                                    passiveReq.Envelope.RequestId == "_systemInfo" ? "system_info" :
                                    passiveReq.Envelope.RequestId == "_streamStart" ? "stream_start" :
                                    "other";
                                if (companionPassiveFirstRequestKind == "none")
                                    companionPassiveFirstRequestKind = reqKind;
                                companionPassiveLastRequestKind = reqKind;
                                if (passiveReq.Envelope.RequestId == "_systemInfo" &&
                                    hostPassiveVerifySession->PairVerify.CanSendRapportResponse())
                                {
                                    if (companionPassiveSysInfoReqKeys.empty() &&
                                        passiveReq.Envelope.Body.Kind == OpenSidecar::RapportOpackValue::Type::Dictionary)
                                    {
                                        for (const auto& entry : passiveReq.Envelope.Body.Dictionary)
                                        {
                                            const bool safeKey = !entry.first.empty() && entry.first.size() <= 40 &&
                                                std::all_of(entry.first.begin(), entry.first.end(), [](unsigned char c) {
                                                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                                           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
                                                });
                                            if (safeKey)
                                            {
                                                companionPassiveSysInfoReqKeys.push_back(entry.first);
                                            }
                                        }
                                    }
                                    std::vector<std::pair<std::string, OpenSidecar::RapportOpackValue>> sysInfoFields;
                                    sysInfoFields.emplace_back("name", OpenSidecar::RapportOpackValue::String("OpenSidecar"));
                                    sysInfoFields.emplace_back("model", OpenSidecar::RapportOpackValue::String(OpenSidecar::ReferenceHostModel()));
                                    sysInfoFields.emplace_back("osVer", OpenSidecar::RapportOpackValue::String("14.8.9"));
                                    sysInfoFields.emplace_back("_clSrv", OpenSidecar::RapportOpackValue::String("_companion-link._tcp"));
                                    sysInfoFields.emplace_back("mac", OpenSidecar::RapportOpackValue::Data(
                                        std::vector<uint8_t>(report.LocalMac.begin(), report.LocalMac.end())));
                                    sysInfoFields.emplace_back("wifiMAC", OpenSidecar::RapportOpackValue::Data(
                                        std::vector<uint8_t>(report.LocalMac.begin(), report.LocalMac.end())));
                                    OpenSidecar::RapportOpackValue passiveSelfInfo =
                                        OpenSidecar::RapportOpackValue::Map(std::move(sysInfoFields));
                                    std::vector<uint8_t> respOut;
                                    if (hostPassiveVerifySession->PairVerify.SendRapportResponse(
                                            passiveReq, passiveSelfInfo, respOut) &&
                                        !respOut.empty())
                                    {
                                        if (!channel.WriteNtb(respOut.data(), respOut.size(), discoveryError)) break;
                                        hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                                        ++report.OutputNtbCount;
                                        companionPassiveSystemInfoReplied = true;
                                        if (tPassiveSysInfoMs == 0) tPassiveSysInfoMs = GetTickCount64();
                                    }
                                }
                                else if (passiveReq.Envelope.RequestId == "_sessionStart" &&
                                    hostPassiveVerifySession->PairVerify.CanSendRapportResponse())
                                {
                                    companionPassiveResponderSessionId =
                                        OpenSidecar::NextNativeRapportSessionId(companionPassiveResponderSessionId);
                                    OpenSidecar::RapportOpackValue sidBody;
                                    if (SUCCEEDED(OpenSidecar::BuildNativeRapportSessionStartResponseBody(
                                            companionPassiveResponderSessionId, sidBody)))
                                    {
                                        std::vector<uint8_t> respOut;
                                        if (hostPassiveVerifySession->PairVerify.SendRapportResponse(
                                                passiveReq, sidBody, respOut) &&
                                            !respOut.empty())
                                        {
                                            if (!channel.WriteNtb(respOut.data(), respOut.size(), discoveryError)) break;
                                            hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                                            ++report.OutputNtbCount;
                                            companionPassiveSessionStartReplied = true;
                                        }
                                    }
                                }
                            }
                            if (discoveryError) break;
                            OpenSidecar::CompanionNcmDuplexPairVerify::PendingRapportEvent passiveEvt;
                            while (hostPassiveVerifySession->PairVerify.TakePendingRapportEvent(passiveEvt))
                            {
                                ++companionPassiveEventCount;
                                std::string safeId;
                                for (char ch : passiveEvt.Envelope.EventId)
                                {
                                    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                        (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-')
                                    {
                                        safeId.push_back(ch);
                                        if (safeId.size() >= 64) break;
                                    }
                                }
                                companionPassiveLastEventId = safeId.empty() ? "unknown" : safeId;
                                if (companionPassiveUpdateEvtKeys.empty() &&
                                    passiveEvt.Envelope.Body.Kind == OpenSidecar::RapportOpackValue::Type::Dictionary)
                                {
                                    for (const auto& entry : passiveEvt.Envelope.Body.Dictionary)
                                    {
                                        const bool safeKey = !entry.first.empty() && entry.first.size() <= 40 &&
                                            std::all_of(entry.first.begin(), entry.first.end(), [](unsigned char c) {
                                                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                                       (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
                                            });
                                        if (safeKey)
                                        {
                                            companionPassiveUpdateEvtKeys.push_back(entry.first);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    std::vector<OpenSidecar::NcmNtb16DecodedBlock> blocks;
                    if (!receiver.Feed(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, blocks))
                    { discoveryError = ERROR_INVALID_DATA; break; }
                    for (const auto& block : blocks) for (const auto& frame : block.Frames)
                    {
                        if (hostAdvertiser)
                        {
                            bool replyBuilt = false;
                            std::vector<uint8_t> hostReplyNtb;
                            if (hostAdvertiser->TryBuildResponseNtb(frame.data(), frame.size(), replyBuilt, hostReplyNtb) &&
                                replyBuilt)
                            {
                                if (!channel.WriteNtb(hostReplyNtb.data(), hostReplyNtb.size(), discoveryError)) break;
                                ++companionMdnsRepliesSent;
                                ++report.OutputNtbCount;
                            }
                        }
                        OpenSidecar::Ipv6Icmpv6EthernetPacket nd{};
                        const bool validIcmp = OpenSidecar::ParseIpv6Icmpv6EthernetFrame(frame.data(), frame.size(), nd);
                        if (validIcmp && rdLinkUnicastDiscovery && !nd.Payload.empty() && nd.Payload[0] == 133)
                        {
                            ++routerSolicitationsReceived;
                            std::vector<uint8_t> raFrame, raNtb;
                            const bool unicastPeer = OpenSidecar::IsIpv6LinkLocalAddress(nd.SourceAddress) &&
                                OpenSidecar::IsUnicastEthernetAddress(nd.SourceMac);
                            if (OpenSidecar::BuildIpv6RouterAdvertisementEthernetFrame(
                                    report.LocalMac, report.LocalAddress, postAuthUlaPrefix, raFrame,
                                    unicastPeer ? &nd.SourceMac : nullptr,
                                    unicastPeer ? &nd.SourceAddress : nullptr) &&
                                OpenSidecar::EncodeNcmNtb16({ raFrame }, channel.OutputLimits(),
                                    static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount), raNtb) &&
                                channel.WriteNtb(raNtb.data(), raNtb.size(), discoveryError))
                            {
                                ++report.OutputNtbCount;
                                ++routerAdvertisementsSent;
                            }
                            else if (discoveryError) break;
                        }
                        if (validIcmp &&
                            nd.Payload.size() >= 24 && nd.Payload[0] == 135 &&
                            nd.SourceAddress == report.ResolvedPeerAddress && nd.SourceMac == report.ResolvedPeerMac &&
                            std::equal(report.LocalAddress.begin(), report.LocalAddress.end(), nd.Payload.begin() + 8) &&
                            (nd.DestinationAddress == report.LocalAddress ||
                             nd.DestinationAddress == OpenSidecar::Ipv6SolicitedNodeAddress(report.LocalAddress)))
                        {
                            ++neighborSolicitations;
                            std::vector<uint8_t> advertisement(32, 0), replyFrame, replyNtb;
                            advertisement[0] = 136;
                            advertisement[4] = rdLinkUnicastDiscovery ? 0xE0 : 0x60; // Router + Solicited + Override on ncm_host.
                            std::copy(report.LocalAddress.begin(), report.LocalAddress.end(), advertisement.begin() + 8);
                            advertisement[24] = 2; advertisement[25] = 1;
                            std::copy(report.LocalMac.begin(), report.LocalMac.end(), advertisement.begin() + 26);
                            if (!OpenSidecar::BuildIpv6Icmpv6EthernetFrame(report.LocalMac, nd.SourceMac,
                                    report.LocalAddress, nd.SourceAddress, 255, advertisement.data(), advertisement.size(), replyFrame) ||
                                !OpenSidecar::EncodeNcmNtb16({ replyFrame }, channel.OutputLimits(),
                                    static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount), replyNtb))
                            { discoveryError = ERROR_INVALID_DATA; break; }
                            if (!channel.WriteNtb(replyNtb.data(), replyNtb.size(), discoveryError)) break;
                            ++report.OutputNtbCount;
                            ++neighborReplies;
                        }
                        OpenSidecar::Ipv6UdpEthernetPacket packet{};
                        constexpr std::array<uint8_t, 16> mdnsMulticast{
                            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb };
                        if (rdLinkUnicastDiscovery &&
                            OpenSidecar::ParseIpv6UdpEthernetFrame(frame.data(), frame.size(), packet) &&
                            packet.SourcePort == 5353 && packet.DestinationPort == 5353 &&
                            packet.HopLimit == 255 && packet.DestinationAddress == mdnsMulticast &&
                            packet.SourceMac == report.ResolvedPeerMac)
                        {
                            bool response = false;
                            std::vector<OpenSidecar::DnsSdRecord> records;
                            if (!OpenSidecar::ParseDnsSdMessage(packet.Payload.data(),
                                    packet.Payload.size(), response, records))
                            {
                                ++multicastUnparsed5353;
                            }
                            else if (!response)
                            {
                                ++multicastPeerQueries;
                                const uint8_t* qBytes = packet.Payload.data();
                                const size_t qSize = packet.Payload.size();
                                if (qSize >= 12)
                                {
                                    if (OpenSidecar::Detail::DnsRead16(qBytes) != 0) ++peerQueryNonzeroId;
                                    const uint16_t qCount = OpenSidecar::Detail::DnsRead16(qBytes + 4);
                                    size_t qOff = 12;
                                    for (uint16_t qi = 0; qi < qCount && qi < 32; ++qi)
                                    {
                                        std::string qName;
                                        size_t qConsumed = 0;
                                        if (!OpenSidecar::Detail::ParseDnsName(qBytes, qSize, qOff, qName, qConsumed) ||
                                            qConsumed > qSize - qOff || qSize - qOff - qConsumed < 4) break;
                                        qOff += qConsumed;
                                        const uint16_t qType = OpenSidecar::Detail::DnsRead16(qBytes + qOff);
                                        const uint16_t qClass = OpenSidecar::Detail::DnsRead16(qBytes + qOff + 2);
                                        qOff += 4;
                                        if (qClass & 0x8000) ++peerQueryQuBit;
                                        if (std::find(peerQueryTypes.begin(), peerQueryTypes.end(), qType) == peerQueryTypes.end() &&
                                            peerQueryTypes.size() < 16)
                                            peerQueryTypes.push_back(qType);
                                        if (OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(qName, "_services._dns-sd._udp.local."))
                                            ++peerQueryServicesPtr;
                                        else if (OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(qName, "_companion-link._tcp.local."))
                                            ++peerQueryCompanionPtr;
                                        else if (OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(qName, "OpenSidecar._companion-link._tcp.local."))
                                            ++peerQueryCompanionInst;
                                        else if (OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(qName, "opensidecar-host.local."))
                                            ++peerQueryOurHost;
                                        else if (qName.size() >= 19 && OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(
                                                qName.substr(qName.size() - 19), "_rdlink._tcp.local."))
                                            ++peerQueryRdLink;
                                        else if (qName.size() >= 20 && OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(
                                                qName.substr(qName.size() - 20), "_remoted._tcp.local."))
                                            ++peerQueryRemoted;
                                        else
                                        {
                                            ++peerQueryOther;
                                            std::string tag = "other";
                                            if (!qName.empty() && qName[0] == '_')
                                            {
                                                tag.clear();
                                                for (char ch : qName)
                                                {
                                                    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                                        (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-')
                                                        tag.push_back(ch);
                                                    if (tag.size() >= 48) break;
                                                }
                                            }
                                            else if (qName.size() >= 9 && OpenSidecar::NcmCompanionLinkDnsDetail::DnsNameEqualsIgnoreCase(
                                                qName.substr(qName.size() - 9), ".ip6.arpa"))
                                            {
                                                tag = "ip6.arpa";
                                            }
                                            if (peerQueryOtherTags.size() < 8)
                                                peerQueryOtherTags.push_back(std::move(tag));
                                        }
                                    }
                                }
                            }
                            else
                            {
                                ++multicastResponses;
                                constexpr std::string_view service = "_rdlink._tcp.local.";
                                const auto matchesService = [](const OpenSidecar::DnsSdRecord& record, std::string_view suffix)
                                {
                                    if (record.Type == 12 && record.Owner == suffix) return true;
                                    return record.Type == 33 && record.Owner.size() > suffix.size() &&
                                        record.Owner.compare(record.Owner.size() - suffix.size(), suffix.size(), suffix) == 0 &&
                                        record.Owner[record.Owner.size() - suffix.size() - 1] == '.';
                                };
                                for (const auto& record : records)
                                {
                                    if (matchesService(record, service))
                                    {
                                        if (record.Ttl)
                                        {
                                            ++multicastRdLinkRecords;
                                            if (tPostAuthRdLinkMs == 0) tPostAuthRdLinkMs = GetTickCount64();
                                        }
                                        else ++multicastTtl0RdLinkRecords;
                                    }
                                    if (record.Ttl && matchesService(record, "_companion-link._tcp.local."))
                                        ++multicastCompanionRecords;
                                    if (record.Ttl && matchesService(record, "_remoted._tcp.local."))
                                        ++multicastRemotedRecords;
                                }
                            }
                        }
                        if (OpenSidecar::ParseIpv6UdpEthernetFrame(frame.data(), frame.size(), packet) &&
                            packet.SourcePort == 5353 && packet.DestinationPort == config.QuerySourcePort && packet.HopLimit == 255 &&
                            packet.DestinationAddress == report.LocalAddress && packet.Payload.size() >= 12 &&
                            packet.Payload[0] == 0x53 && packet.Payload[1] == 0x43 &&
                            (!rdLinkUnicastDiscovery || (packet.SourceAddress == report.ResolvedPeerAddress &&
                                packet.SourceMac == report.ResolvedPeerMac)))
                        {
                            bool response = false;
                            std::vector<OpenSidecar::DnsSdRecord> records;
                            if (OpenSidecar::ParseDnsSdMessage(packet.Payload.data(), packet.Payload.size(), response, records) && response)
                            {
                                ++mdnsResponses;
                                constexpr std::string_view service = "_rdlink._tcp.local.";
                                for (const auto& record : records)
                                {
                                    if (!record.Ttl) continue;
                                    const auto srvFor = [&](std::string_view suffix)
                                    {
                                        return record.Type == 33 && record.Owner.size() > suffix.size() &&
                                            record.Owner.compare(record.Owner.size()-suffix.size(),suffix.size(),suffix)==0 &&
                                            record.Owner[record.Owner.size()-suffix.size()-1]=='.';
                                    };
                                    if (record.Type == 12 && record.Owner == "_companion-link._tcp.local.") ++companionPtrs;
                                    if (record.Type == 12 && record.Owner == "_remoted._tcp.local.") ++remotedPtrs;
                                    if (srvFor("_companion-link._tcp.local.")) ++companionSrvs;
                                    if (srvFor("_remoted._tcp.local.")) ++remotedSrvs;
                                    if (record.Type == 12 && record.Owner == service) ++rdlinkPtrs;
                                    if (record.Type == 33 && record.Owner.size() > service.size() &&
                                        record.Owner.compare(record.Owner.size() - service.size(), service.size(), service) == 0 &&
                                        record.Owner[record.Owner.size() - service.size() - 1] == '.') ++rdlinkSrvs;
                                }
                            }
                        }
                        std::vector<OpenSidecar::DnsSdEndpoint> endpoints;
                        const bool hasUnicastEndpoints = discovery.FeedFrame(frame.data(), frame.size(), endpoints);
                        std::vector<OpenSidecar::DnsSdEndpoint> multicastEndpoints;
                        const bool hasMulticastEndpoints = rdLinkUnicastDiscovery &&
                            multicastDiscovery.FeedFrame(frame.data(), frame.size(), multicastEndpoints);
                        if (!hasUnicastEndpoints && !hasMulticastEndpoints) continue;
                        endpoints.insert(endpoints.end(),
                            std::make_move_iterator(multicastEndpoints.begin()),
                            std::make_move_iterator(multicastEndpoints.end()));
                        for (const auto& endpoint : endpoints)
                        {
                            if (endpoint.Service != "_rdlink._tcp.local.") continue;
                            ++candidateCount;
                            std::array<uint8_t, 16> target{};
                            bool fromSource = false;
                            if (!endpoint.Port || !OpenSidecar::SelectNcmIpv6LinkLocalTarget(endpoint, target, fromSource)) continue;
                            if (target != report.ResolvedPeerAddress) { ++alternateRdLinkAddresses; continue; }
                            report.RdLinkPeerAddress = target;
                            report.RdLinkPeerMac = report.ResolvedPeerMac;
                            report.RdLinkPort = endpoint.Port;
                            report.RdLinkTargetFromResponseSource = fromSource;
                            report.RdLinkNeighborResolved = true;
                        }
                    }
                }
                std::wprintf(L"{\"post_auth_rdlink_discovery\":true,\"query_profile\":\"%s\",\"queries\":%llu,\"candidates\":%llu,\"same_peer_route_found\":%s,\"win32_error\":%lu}\n",
                    rdLinkUnicastDiscovery ? L"direct_peer_unicast_and_5353_multicast_services_ptr" : L"legacy_ipv6_ptr_temporary_source_port",
                    static_cast<unsigned long long>(queryCount), static_cast<unsigned long long>(candidateCount),
                    report.RdLinkNeighborResolved ? L"true" : L"false", static_cast<unsigned long>(discoveryError));
                std::wprintf(L"{\"post_auth_mdns_records\":true,\"responses\":%llu,\"rdlink_ptr\":%llu,\"rdlink_srv\":%llu}\n",
                    static_cast<unsigned long long>(mdnsResponses), static_cast<unsigned long long>(rdlinkPtrs),
                    static_cast<unsigned long long>(rdlinkSrvs));
                std::wprintf(L"{\"post_auth_ndp\":true,\"peer_solicitations_for_local\":%llu,\"advertisements_sent\":%llu,\"router_solicitations_sent\":%llu}\n",
                    static_cast<unsigned long long>(neighborSolicitations), static_cast<unsigned long long>(neighborReplies),
                    static_cast<unsigned long long>(routerSolicitationsSent));
                const OpenSidecar::CompanionNcmPairVerify::PendingRapportRequest* pendingRequest = nullptr;
                const bool hasRequest = session.PeekPendingRapportRequest(pendingRequest);
                if (rdLinkRelayDisplay)
                    std::printf("{\"companion_client_system_info_reply\":%s,\"peer_error_present\":%s}\n",
                        session.CurrentState() == decltype(session)::State::RapportResponseReceived ? "true" : "false",
                        session.RapportErrorCodePresent() ? "true" : "false");
                const char* requestKind = !hasRequest ? "none" :
                    pendingRequest->Envelope.RequestId == "_systemInfo" ? "system_info" :
                    pendingRequest->Envelope.RequestId == "_sessionStart" ? "session_start" :
                    pendingRequest->Envelope.RequestId == "_streamStart" ? "stream_start" : "other";
                std::printf("{\"post_auth_companion_receive\":true,\"decrypted_frames\":%llu,\"pending_requests\":%llu,\"pending_events\":%llu,\"first_request_kind\":\"%s\",\"application_response_sent\":false}\n",
                    static_cast<unsigned long long>(session.RapportDecryptedFrameCount()),
                    static_cast<unsigned long long>(session.PendingRapportRequestCount()),
                    static_cast<unsigned long long>(session.PendingRapportEventCount()), requestKind);
                if (rdLinkUnicastDiscovery)
                    std::printf("{\"direct_peer_service_records\":true,\"companion_ptr\":%llu,\"companion_srv\":%llu,\"remoted_ptr\":%llu,\"remoted_srv\":%llu,\"rdlink_other_address_candidates\":%llu}\n",
                        static_cast<unsigned long long>(companionPtrs), static_cast<unsigned long long>(companionSrvs),
                        static_cast<unsigned long long>(remotedPtrs), static_cast<unsigned long long>(remotedSrvs),
                        static_cast<unsigned long long>(alternateRdLinkAddresses));
                if (rdLinkUnicastDiscovery)
                    std::printf("{\"usb_peer_multicast_mdns\":true,\"queries_sent\":%zu,\"responses\":%zu,\"rdlink_records\":%zu,\"companion_records\":%zu,\"remoted_records\":%zu,\"ttl0_rdlink_records\":%zu,\"peer_queries\":%zu,\"unparsed\":%zu}\n",
                        multicastQueryCount, multicastResponses, multicastRdLinkRecords,
                        multicastCompanionRecords, multicastRemotedRecords, multicastTtl0RdLinkRecords,
                        multicastPeerQueries, multicastUnparsed5353);
                if (rdLinkUnicastDiscovery && multicastPeerQueries > 0)
                {
                    std::printf("{\"usb_peer_mdns_queries\":true,\"total\":%zu,\"services_ptr\":%zu,\"companion_ptr\":%zu,\"companion_instance\":%zu,\"our_host\":%zu,\"rdlink\":%zu,\"remoted\":%zu,\"other\":%zu,\"nonzero_id\":%zu,\"qu_bit\":%zu,\"qtypes\":[",
                        multicastPeerQueries, peerQueryServicesPtr, peerQueryCompanionPtr, peerQueryCompanionInst,
                        peerQueryOurHost, peerQueryRdLink, peerQueryRemoted, peerQueryOther,
                        peerQueryNonzeroId, peerQueryQuBit);
                    for (size_t i = 0; i < peerQueryTypes.size(); ++i)
                        std::printf("%s%u", i == 0 ? "" : ",", static_cast<unsigned>(peerQueryTypes[i]));
                    std::printf("],\"other_tags\":[");
                    for (size_t i = 0; i < peerQueryOtherTags.size(); ++i)
                        std::printf("%s\"%s\"", i == 0 ? "" : ",", peerQueryOtherTags[i].c_str());
                    std::printf("]}\n");
                }
                if (rdLinkHostAdvertise)
                {
                    std::string rpMacAscii, rpFlAscii;
                    bool hasRpHa = false, hasRpHi = false;
                    for (const auto& kv : companionHostAdv.TxtItems)
                    {
                        if (kv.first == L"rpMac")
                            for (wchar_t c : kv.second) rpMacAscii.push_back(static_cast<char>(c));
                        if (kv.first == L"rpFl")
                            for (wchar_t c : kv.second) rpFlAscii.push_back(static_cast<char>(c));
                        if (kv.first == L"rpHA") hasRpHa = true;
                        if (kv.first == L"rpHI") hasRpHi = true;
                    }
                    std::printf("{\"post_auth_companion_host_adv\":true,\"announcements_sent\":%zu,\"mdns_replies_sent\":%zu,\"passive_tcp_accepted\":%s,\"passive_pairverify_verified\":%s,\"passive_pv_state\":\"%s\",\"passive_drain_bytes\":%llu,\"passive_decoded_frames\":%llu,\"passive_peer_closed\":%s,\"passive_decrypted_frames\":%llu,\"passive_pending_requests\":%zu,\"passive_pending_events\":%zu,\"passive_request_count\":%zu,\"passive_event_count\":%zu,\"passive_first_request_kind\":\"%s\",\"passive_last_request_kind\":\"%s\",\"passive_last_event_id\":\"%s\",\"passive_system_info_replied\":%s,\"passive_session_start_replied\":%s,\"passive_frame_size\":%zu,\"passive_first_byte\":%d,\"passive_expected_auth_type\":%u,\"passive_server_hr\":\"0x%08x\",\"passive_m1_stage\":%u,\"passive_m1_info\":\"0x%08x\",\"rpMac\":\"%s\",\"rpFl\":\"%s\",\"has_rpha\":%s,\"has_rphi\":%s,\"txt_keys\":%zu}\n",
                        companionAnnouncementsSent, companionMdnsRepliesSent,
                        companionPassiveTcpAccepted ? "true" : "false",
                        (companionPassiveVerified || (hostPassiveVerifySession && hostPassiveVerifySession->PairVerify.CurrentState() == OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified)) ? "true" : "false",
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.StateLabel() : "none",
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.LinkDrainBytes() : 0ull,
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.LinkDecodedFrames() : 0ull,
                        (hostPassiveVerifySession && hostPassiveVerifySession->PairVerify.LinkPeerClosed()) ? "true" : "false",
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.RapportDecryptedFrameCount() : 0ull,
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.PendingRapportRequestCount() : 0u,
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.PendingRapportEventCount() : 0u,
                        companionPassiveRequestCount,
                        companionPassiveEventCount,
                        companionPassiveFirstRequestKind.c_str(),
                        companionPassiveLastRequestKind.c_str(),
                        companionPassiveLastEventId.c_str(),
                        companionPassiveSystemInfoReplied ? "true" : "false",
                        companionPassiveSessionStartReplied ? "true" : "false",
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.m_LastServerFrameSize : 0u,
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.m_LastServerFirstByte : -1,
                        hostPassiveVerifySession ? static_cast<unsigned>(hostPassiveVerifySession->PairVerify.m_LastServerExpectedAuthType) : 0u,
                        hostPassiveVerifySession ? static_cast<unsigned>(hostPassiveVerifySession->PairVerify.m_LastServerHr) : 0u,
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.m_LastServerM1Stage : 0u,
                        hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.m_LastServerM1Info : 0u,
                        rpMacAscii.c_str(), rpFlAscii.c_str(),
                        hasRpHa ? "true" : "false",
                        hasRpHi ? "true" : "false",
                        companionHostAdv.TxtItems.size());
                    if (!companionPassiveSysInfoReqKeys.empty() || !companionPassiveUpdateEvtKeys.empty())
                    {
                        const std::string reqKeysJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(companionPassiveSysInfoReqKeys);
                        const std::string evtKeysJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(companionPassiveUpdateEvtKeys);
                        std::printf("{\"passive_companion_payload_keys\":true,\"sysinfo_req_keys\":%s,\"last_event_keys\":%s}\n",
                            reqKeysJson.c_str(), evtKeysJson.c_str());
                    }
                }
                if (rsdKeepalive.Attempted)
                {
                    const auto& rsd = rsdKeepalive.Rsd;
                    const std::string serviceNamesJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(rsd.ServiceNames);
                    std::printf("{\"post_auth_remoted_rsd\":true,\"port\":%u,\"tcp_connected\":%s,\"syn_reset\":%s,"
                        "\"handshake_sent\":%s,\"handshake_received\":%s,\"peer_protocol_version\":%llu,"
                        "\"service_count\":%zu,\"service_names\":%s,\"has_lockdown\":%s,\"lockdown_untrusted_port\":%u,\"has_coredevice_tunnel\":%s,\"coredevice_tunnel_port\":%u,"
                        "\"heartbeats_sent\":%zu,\"heartbeats_received\":%zu,\"heartbeats_replied\":%zu,"
                        "\"keepalive_open\":%s,\"win32_error\":%lu}\n",
                        rsdKeepalive.Port,
                        rsdKeepalive.TcpConnected ? "true" : "false",
                        rsdKeepalive.SynReset ? "true" : "false",
                        rsd.HandshakeSent ? "true" : "false",
                        rsd.HandshakeReceived ? "true" : "false",
                        static_cast<unsigned long long>(rsd.PeerProtocolVersion),
                        rsd.ServiceCount,
                        serviceNamesJson.c_str(),
                        rsd.HasLockdownUntrusted ? "true" : "false",
                        rsd.LockdownUntrustedPort,
                        rsd.HasCoreDeviceTunnel ? "true" : "false",
                        rsd.CoreDeviceTunnelPort,
                        rsd.HeartbeatsSent,
                        rsd.HeartbeatsReceived,
                        rsd.HeartbeatsReplied,
                        (rsdKeepalive.Stream && !rsdKeepalive.Stream->IsPeerClosed() && !rsd.PeerGoAway) ? "true" : "false",
                        static_cast<unsigned long>(rsdKeepalive.Win32Error));
                }
                if (coreDeviceTunnelRsd.Attempted)
                {
                    const auto& cdr = coreDeviceTunnelRsd.Rsd;
                    const std::string firstKeysJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(cdr.FirstXpcKeys);
                    const std::string lastKeysJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(cdr.LastXpcKeys);
                    const std::string lastNestedJson = OpenSidecar::RemoteXpc::FormatSafeServiceNamesJson(cdr.LastXpcNestedKeys);
                    std::printf("{\"post_auth_coredevice_tunnel\":true,\"port\":%u,\"tcp_connected\":%s,\"syn_reset\":%s,"
                        "\"peer_settings\":%s,\"settings_acked\":%s,\"peer_root_ready\":%s,\"peer_reply_ready\":%s,"
                        "\"handshake_sent\":%s,\"handshake_received\":%s,\"xpc_messages_decoded\":%zu,\"first_xpc_type\":\"%s\",\"first_xpc_keys\":%s,"
                        "\"cd_handshake_sent\":%s,\"cd_reply_decoded\":%s,\"cd_handshake_err\":%lu,\"cd_send_stage\":%u,\"peer_rst1\":%s,\"peer_rst3\":%s,\"peer_end1\":%s,\"peer_end3\":%s,\"rst_stream_id\":%u,\"rst_stream_err\":%u,\"peer_goaway\":%s,\"last_xpc_keys\":%s,\"last_xpc_nested_keys\":%s,"
                        "\"protocol_error\":%s,\"keepalive_open\":%s,\"win32_error\":%lu}\n",
                        coreDeviceTunnelRsd.Port,
                        coreDeviceTunnelRsd.TcpConnected ? "true" : "false",
                        coreDeviceTunnelRsd.SynReset ? "true" : "false",
                        cdr.PeerSettingsReceived ? "true" : "false",
                        cdr.SettingsAckSent ? "true" : "false",
                        cdr.PeerRootChannelReady ? "true" : "false",
                        cdr.PeerReplyChannelReady ? "true" : "false",
                        cdr.HandshakeSent ? "true" : "false",
                        cdr.HandshakeReceived ? "true" : "false",
                        cdr.XpcMessagesDecoded,
                        cdr.FirstXpcMessageType.empty() ? "none" : cdr.FirstXpcMessageType.c_str(),
                        firstKeysJson.c_str(),
                        coreDeviceHandshakeSent ? "true" : "false",
                        coreDeviceReplyDecoded ? "true" : "false",
                        static_cast<unsigned long>(coreDeviceHandshakeErr),
                        static_cast<unsigned>(coreDeviceSendStage),
                        cdr.PeerRstStream1 ? "true" : "false",
                        cdr.PeerRstStream3 ? "true" : "false",
                        cdr.PeerEndStream1 ? "true" : "false",
                        cdr.PeerEndStream3 ? "true" : "false",
                        cdr.RstStreamId,
                        cdr.RstStreamError,
                        cdr.PeerGoAway ? "true" : "false",
                        lastKeysJson.c_str(),
                        lastNestedJson.c_str(),
                        cdr.ProtocolError ? "true" : "false",
                        (coreDeviceTunnelRsd.Stream && !coreDeviceTunnelRsd.Stream->IsPeerClosed() && !cdr.PeerGoAway) ? "true" : "false",
                        static_cast<unsigned long>(coreDeviceTunnelRsd.Win32Error));
                }
                if (lockdownRemoteAttempted)
                {
                    std::printf("{\"post_auth_lockdown_untrusted\":true,\"port\":%u,\"tcp_connected\":%s,"
                        "\"tls_hello_sent\":%s,\"rx_bytes\":%zu,\"first_byte\":%d,\"is_tls_handshake\":%s,\"is_tls_alert\":%s,\"peer_closed\":%s,\"reset_segs\":%zu,\"win32_error\":%lu}\n",
                        lockdownRemotePort,
                        lockdownRemoteTcpConnected ? "true" : "false",
                        lockdownRemoteQuerySent ? "true" : "false",
                        lockdownRemoteRxBytes,
                        lockdownRemoteFirstByte,
                        lockdownRemoteIsTlsHandshake ? "true" : "false",
                        lockdownRemoteIsTlsAlert ? "true" : "false",
                        lockdownRemotePeerClosed ? "true" : "false",
                        lockdownRemoteResetSegs,
                        static_cast<unsigned long>(lockdownRemoteErr));
                }
                if (discoveryError) { session.Cancel(); return 5; }
                if (rdLinkUnicastDiscovery)
                {
                    const ULONGLONG t0 = report.FirstReadableFrameTickMs;
                    const ULONGLONG tEndMs = GetTickCount64();
                    auto relMs = [t0](ULONGLONG t) -> long long
                    {
                        if (t0 == 0 || t == 0 || t < t0) return -1;
                        return static_cast<long long>(t - t0);
                    };
                    if (tPostAuthRdLinkMs == 0 && rdlinkPtrs > 0) tPostAuthRdLinkMs = tEndMs;
                    std::printf("{\"attach_timeline_ms\":true,\"first_frame_seen\":%s,"
                        "\"t_initial_companion_tcp_ms\":%lld,\"t_active_verified_ms\":%lld,"
                        "\"t_rsd_complete_ms\":%lld,\"t_passive_tcp_ms\":%lld,"
                        "\"t_passive_pv_ms\":%lld,\"t_passive_sysinfo_ms\":%lld,"
                        "\"t_first_rdlink_ms\":%lld,\"t_end_ms\":%lld,"
                        "\"early_rdlink_ptr\":%zu,\"early_rdlink_srv\":%zu,"
                        "\"early_companion_ptr\":%zu,\"early_companion_srv\":%zu,"
                        "\"early_remoted_ptr\":%zu,\"early_remoted_srv\":%zu,"
                        "\"post_auth_rdlink_ptr\":%zu,\"post_auth_rdlink_srv\":%zu,"
                        "\"post_auth_companion_ptr\":%zu,\"post_auth_companion_srv\":%zu,"
                        "\"post_auth_remoted_ptr\":%zu,\"post_auth_remoted_srv\":%zu}\n",
                        t0 ? "true" : "false",
                        relMs(tInitialDiscoveryDoneMs),
                        authenticated ? relMs(tActiveVerifiedDoneMs) : -1LL,
                        relMs(tRsdCompleteMs),
                        relMs(tPassiveTcpMs),
                        relMs(tPassivePvMs),
                        relMs(tPassiveSysInfoMs),
                        relMs(tPostAuthRdLinkMs),
                        relMs(tEndMs),
                        report.EarlyRdLinkPtrCount, report.EarlyRdLinkSrvCount,
                        report.EarlyCompanionPtrCount, report.EarlyCompanionSrvCount,
                        report.EarlyRemotedPtrCount, report.EarlyRemotedSrvCount,
                        rdlinkPtrs, rdlinkSrvs,
                        companionPtrs, companionSrvs,
                        remotedPtrs, remotedSrvs);
                }
            }
            if (authenticated && rdLinkUnicastDiscovery && report.RdLinkNeighborResolved)
                std::printf("{\"fresh_usb_rdlink_endpoint\":true,\"port\":%u,\"same_peer_address\":true,\"identity_verification_pending\":true}\n", report.RdLinkPort);
            if (rdLinkDiscoveryOnly && !report.RdLinkNeighborResolved)
            {
                std::printf("{\"usb_rdlink_discovery_only\":true,\"endpoint_found\":false,\"application_request_sent\":false,\"video_verified\":false}\n");
                session.Cancel();
                return 5;
            }
            if (!authenticated || !report.RdLinkNeighborResolved || report.RdLinkPort == 0)
            {
                std::wprintf(L"{\"rdlink_tcp\":\"not_started\",\"rdlink_neighbor_resolved\":%s,\"rdlink_port\":%u,\"reason\":\"companion_auth_or_route_unavailable\",\"sidecar_admitted\":false,\"video_verified\":false}\n",
                    report.RdLinkNeighborResolved ? L"true" : L"false", report.RdLinkPort);
                session.Cancel();
                return 5;
            }

            OpenSidecar::Ipv6TcpEthernetConfig rdLinkEndpoint{};
            rdLinkEndpoint.SourceMac = report.LocalMac;
            rdLinkEndpoint.DestinationMac = report.RdLinkPeerMac;
            rdLinkEndpoint.SourceAddress = report.LocalAddress;
            rdLinkEndpoint.DestinationAddress = report.RdLinkPeerAddress;
            rdLinkEndpoint.DestinationPort = report.RdLinkPort;
            uint8_t random[6]{};
            if (BCryptGenRandom(nullptr, random, sizeof(random),
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            {
                std::wprintf(L"{\"rdlink_tcp\":\"not_started\",\"win32_error\":31}\n");
                session.Cancel();
                return 5;
            }
            rdLinkEndpoint.SourcePort = static_cast<uint16_t>(49152u +
                (((static_cast<uint16_t>(random[0]) << 8) | random[1]) % 16384u));
            const uint32_t rdLinkInitialSequence =
                (static_cast<uint32_t>(random[2]) << 24) |
                (static_cast<uint32_t>(random[3]) << 16) |
                (static_cast<uint32_t>(random[4]) << 8) | random[5];
            auto bgReceiver = session.CloneInputReceiver();
            std::optional<OpenSidecar::NcmIpv6TcpPassiveOpen> rdLinkHidRelayListener;
            std::unique_ptr<OpenSidecar::NativeHidRelayStreamStartAcceptance> rdLinkHidRelayAcceptance;
            std::optional<OpenSidecar::NcmIpv6TcpDuplexStream> rdLinkHidRelayTcp;
            OpenSidecar::HidRelayEncryptedTcpStream rdLinkHidRelayEncrypted;
            bool rdLinkHidRelayTcpAccepted = false;
            size_t rdLinkHidRelayMessagesReceived = 0;
            size_t rdLinkHidRelayReadFailures = 0;
            // Diagnostic: buffer the first encrypted HIDRelay TCP bytes and
            // auto-detect the directional key role / stream-name label. Only
            // an AEAD tag that authenticates is accepted, so a successful
            // trial proves the variant rather than guessing it.
            bool rdLinkHidRelayCryptoResolved = false;
            bool rdLinkHidRelayCryptoIsClient = false;
            std::string rdLinkHidRelayCryptoLabel;
            bool rdLinkHidRelayProbeLogged = false;
            size_t rdLinkHidRelayResolveAttempts = 0;
            std::vector<uint8_t> rdLinkHidRelayProbeBytes;
            ULONGLONG lastHidKeepaliveMs = GetTickCount64();
            uint32_t hidRelayEventXid = 1;
            OpenSidecar::NativeSidecarHidRelayInputBridge rdLinkInputBridge;
            OpenSidecar::LiveInputSettings inputSettings;
            // Odd generations suspend input. Only the USB reader touches the sinks.
            std::atomic<unsigned> displayGeneration{ 0 };
            unsigned inputGeneration = 0;
            ULONGLONG nextInputInjectionAttemptMs = 0;
            ULONGLONG nextInputLogMs = 0;
            std::unique_ptr<OpenSidecar::NativeUdpNwPathStreamStartAcceptance> rdLinkUdpAcceptance;
            uint16_t rdLinkUdpLocalPort = 0;
            std::atomic<bool> rdLinkMediaReadyStop{ false };
            std::atomic<bool> mediaWindowActive{ false };
            ULONGLONG nextMediaControlLogMs = 0;
            std::string rdLinkOtherRequestIds;
            ULONGLONG nextBgAnnounceMs = GetTickCount64();
            std::atomic<unsigned long long> neighborReplies{ 0 };
            auto answerNeighborSolicitation = [&](const std::vector<uint8_t>& frame, DWORD& ioErr)
            {
                OpenSidecar::Ipv6Icmpv6EthernetPacket nd{};
                if (OpenSidecar::ParseIpv6Icmpv6EthernetFrame(frame.data(), frame.size(), nd) &&
                    nd.Payload.size() >= 24 && nd.Payload[0] == 135 &&
                    nd.SourceAddress == report.ResolvedPeerAddress && nd.SourceMac == report.ResolvedPeerMac &&
                    std::equal(report.LocalAddress.begin(), report.LocalAddress.end(), nd.Payload.begin() + 8) &&
                    (nd.DestinationAddress == report.LocalAddress ||
                     nd.DestinationAddress == OpenSidecar::Ipv6SolicitedNodeAddress(report.LocalAddress)))
                {
                    std::vector<uint8_t> advertisement(32, 0), replyFrame, replyNtb;
                    advertisement[0] = 136;
                    advertisement[4] = rdLinkUnicastDiscovery ? 0xE0 : 0x60;
                    std::copy(report.LocalAddress.begin(), report.LocalAddress.end(), advertisement.begin() + 8);
                    advertisement[24] = 2; advertisement[25] = 1;
                    std::copy(report.LocalMac.begin(), report.LocalMac.end(), advertisement.begin() + 26);
                    if (OpenSidecar::BuildIpv6Icmpv6EthernetFrame(report.LocalMac, nd.SourceMac,
                            report.LocalAddress, nd.SourceAddress, 255, advertisement.data(), advertisement.size(), replyFrame) &&
                        OpenSidecar::EncodeNcmNtb16({ replyFrame }, channel.OutputLimits(),
                            static_cast<uint16_t>(report.OutputNtbCount + authentication.OutputNtbCount), replyNtb))
                    {
                        if (!channel.WriteNtb(replyNtb.data(), replyNtb.size(), ioErr)) return false;
                        ++report.OutputNtbCount;
                        neighborReplies.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                return true;
            };
            auto resolveHidRelayCrypto = [&](std::vector<OpenSidecar::HidRelayTcpMessage>& outMessages) -> bool
            {
                outMessages.clear();
                if (rdLinkHidRelayCryptoResolved || !rdLinkHidRelayAcceptance ||
                    FAILED(rdLinkHidRelayAcceptance->Status) ||
                    rdLinkHidRelayProbeBytes.empty() ||
                    rdLinkHidRelayResolveAttempts >= 3)
                    return false;
                ++rdLinkHidRelayResolveAttempts;

                if (!rdLinkHidRelayProbeLogged)
                {
                    rdLinkHidRelayProbeLogged = true;
                    const bool hasHeader = rdLinkHidRelayProbeBytes.size() >= 4;
                    const unsigned tag = hasHeader ? rdLinkHidRelayProbeBytes[0] : 0;
                    const unsigned frameLength = hasHeader
                        ? ((static_cast<unsigned>(rdLinkHidRelayProbeBytes[1]) << 16) |
                            (static_cast<unsigned>(rdLinkHidRelayProbeBytes[2]) << 8) |
                            static_cast<unsigned>(rdLinkHidRelayProbeBytes[3]))
                        : 0;
                    const std::string& id = rdLinkHidRelayAcceptance->Request.StreamId;
                    const auto colon = id.rfind(':');
                    std::printf("{\"hidrelay_probe\":true,\"stream_id_len\":%zu,"
                        "\"stream_id_has_colon\":%s,\"stream_id_suffix_len\":%zu,"
                        "\"tcp_bytes\":%zu,\"tag\":\"0x%02X\",\"frame_len\":%u}\n",
                        id.size(), colon != std::string::npos ? "true" : "false",
                        colon != std::string::npos ? id.size() - colon - 1 : 0,
                        rdLinkHidRelayProbeBytes.size(), tag, frameLength);
                }

                std::vector<std::string> labels;
                const std::string& fullId = rdLinkHidRelayAcceptance->Request.StreamId;
                // iPadOS Rapport `RPConnection _pskPrepare:` passes constant
                // CFStrings "main" / "hipri" as the CUPairingStream name; the
                // `_streamID` (`XXXX:HIDRelay`) is only the routing identifier.
                labels.push_back("main");
                labels.push_back("hipri");
                labels.push_back(fullId);
                const auto colon = fullId.rfind(':');
                if (colon != std::string::npos && colon + 1 < fullId.size())
                {
                    // "XXXX:HIDRelay" -> suffix "HIDRelay" and prefix "XXXX".
                    labels.push_back(fullId.substr(colon + 1));
                    labels.push_back(fullId.substr(0, colon));
                    std::string withoutColon;
                    withoutColon.reserve(fullId.size() - 1);
                    withoutColon.append(fullId, 0, colon);
                    withoutColon.append(fullId, colon + 1, std::string::npos);
                    labels.push_back(std::move(withoutColon));
                }
                std::sort(labels.begin(), labels.end());
                labels.erase(std::unique(labels.begin(), labels.end()), labels.end());

                for (const bool isClient : { false, true })
                {
                    for (const auto& label : labels)
                    {
                        if (label.empty()) continue;
                        OpenSidecar::HidRelayEncryptedTcpStream trial;
                        if (FAILED(trial.Initialize(
                                rdLinkHidRelayAcceptance->Psk, label, isClient)))
                            continue;
                        std::vector<OpenSidecar::HidRelayTcpMessage> trialMessages;
                        if (!trial.FeedTcpBytes(rdLinkHidRelayProbeBytes.data(),
                                rdLinkHidRelayProbeBytes.size(), trialMessages))
                            continue;

                        rdLinkHidRelayEncrypted.Clear();
                        if (FAILED(rdLinkHidRelayEncrypted.Initialize(
                                rdLinkHidRelayAcceptance->Psk, label, isClient)))
                            continue;
                        std::vector<OpenSidecar::HidRelayTcpMessage> activeMessages;
                        if (!rdLinkHidRelayEncrypted.FeedTcpBytes(
                                rdLinkHidRelayProbeBytes.data(),
                                rdLinkHidRelayProbeBytes.size(), activeMessages))
                        {
                            rdLinkHidRelayEncrypted.Clear();
                            continue;
                        }
                        rdLinkHidRelayCryptoResolved = true;
                        rdLinkHidRelayCryptoIsClient = isClient;
                        rdLinkHidRelayCryptoLabel = label;
                        outMessages = std::move(activeMessages);
                        const auto matchColon = fullId.rfind(':');
                        const char* labelKind =
                            label == "main" ? "main" :
                            label == "hipri" ? "hipri" :
                            label == fullId ? "full" :
                            (matchColon != std::string::npos &&
                                label == fullId.substr(matchColon + 1)) ? "suffix" :
                            (matchColon != std::string::npos &&
                                label == fullId.substr(0, matchColon)) ? "prefix" : "nocolon";
                        std::printf("{\"hidrelay_crypto_resolved\":true,\"is_client\":%s,"
                            "\"label_kind\":\"%s\",\"label_len\":%zu,\"messages\":%zu}\n",
                            isClient ? "true" : "false", labelKind,
                            label.size(), outMessages.size());
                        return true;
                    }
                }
                std::printf("{\"hidrelay_crypto_unresolved\":true,\"tcp_bytes\":%zu,"
                    "\"attempts\":%zu}\n",
                    rdLinkHidRelayProbeBytes.size(), rdLinkHidRelayResolveAttempts);
                return false;
            };
            auto serviceHostBackground = [&](const OpenSidecar::NcmBulkReadResult* readPtr, DWORD& ioErr) -> bool
            {
                if (!rdLinkHostAdvertise && !rdLinkHidRelayListener && !rdLinkHidRelayTcp) return true;
                const ULONGLONG nowBg = GetTickCount64();
                const unsigned generation = displayGeneration.load(std::memory_order_acquire);
                if (inputSettings.Changed(nowBg) || inputGeneration != generation)
                {
                    rdLinkInputBridge.End();
                    inputGeneration = generation;
                    nextInputInjectionAttemptMs = 0;
                }
                rdLinkInputBridge.TickTrackpad(nowBg);
                // The iPad's CUTCPConnection invalidates an idle HIDRelay
                // stream (kParamErr "No connection") when the host sends
                // nothing. The RDLink control link already keeps itself alive
                // with _systemInfo; this stream needs its own application-level
                // event. Send an empty {0:Data(OPACK({}))} event every 5 s.
                if (rdLinkHidRelayTcp && rdLinkHidRelayEncrypted.IsUsable() &&
                    nowBg - lastHidKeepaliveMs >= 5000)
                {
                    lastHidKeepaliveMs = nowBg;
                    OpenSidecar::RapportOpackValue inner{};
                    OpenSidecar::RapportOpackValue body{};
                    OpenSidecar::RapportOpackValueClearGuard clearInner(inner);
                    OpenSidecar::RapportOpackValueClearGuard clearBody(body);
                    std::vector<uint8_t> innerBytes, payload;
                    if (SUCCEEDED(OpenSidecar::EncodeRapportOpack(
                            OpenSidecar::RapportOpackValue::IntegerMap({}), innerBytes)))
                    {
                        body = OpenSidecar::RapportOpackValue::IntegerMap({
                            { 0, OpenSidecar::RapportOpackValue::Data(
                                std::move(innerBytes)) },
                        });
                        if (SUCCEEDED(OpenSidecar::EncodeRapportEventEnvelope(
                                hidRelayEventXid++, "HIDRelay", body, payload)))
                        {
                            std::vector<uint8_t> keepaliveNtb;
                            if (SUCCEEDED(OpenSidecar::QueueNativeHidRelayTcpMessage(
                                    *rdLinkHidRelayTcp, rdLinkHidRelayEncrypted, 0x08,
                                    payload.data(), payload.size(), keepaliveNtb)) &&
                                !keepaliveNtb.empty())
                            {
                                if (!channel.WriteNtb(
                                        keepaliveNtb.data(), keepaliveNtb.size(), ioErr))
                                    return false;
                                rdLinkHidRelayTcp->OutputWriteCompleted();
                                ++report.OutputNtbCount;
                            }
                        }
                    }
                }
                if (rdLinkHostAdvertise && hostAdvertiser && nowBg >= nextBgAnnounceMs)
                {
                    std::vector<uint8_t> annOut;
                    if (hostAdvertiser->BuildAnnouncementNtb(annOut) && !annOut.empty())
                    {
                        if (!channel.WriteNtb(annOut.data(), annOut.size(), ioErr)) return false;
                        ++companionAnnouncementsSent;
                        ++report.OutputNtbCount;
                    }
                    nextBgAnnounceMs = nowBg + 2000;
                }
                if (!readPtr || readPtr->Status == OpenSidecar::NcmBulkReadResult::Outcome::TimedOut)
                    return true;
                const auto& read = *readPtr;
                if (rdLinkHidRelayListener && !rdLinkHidRelayTcp)
                {
                    std::vector<uint8_t> hidOut;
                    if (rdLinkHidRelayListener->ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                            read.ShortPacket, hidOut) && !hidOut.empty())
                    {
                        if (!channel.WriteNtb(hidOut.data(), hidOut.size(), ioErr)) return false;
                        rdLinkHidRelayListener->OutputWriteCompleted();
                        ++report.OutputNtbCount;
                    }
                    if (rdLinkHidRelayListener->CurrentState() == OpenSidecar::Ipv6TcpPassiveOpen::State::Established &&
                        rdLinkHidRelayAcceptance && SUCCEEDED(rdLinkHidRelayAcceptance->Status))
                    {
                        // The CUPairingStream name is the constant CFString
                        // "main" baked into iPadOS Rapport `RPConnection
                        // _pskPrepare:`; `_streamID` is only the routing id.
                        // Using it here made every AEAD frame fail to
                        // authenticate (resolved live on 2026-12-12).
                        const HRESULT actHr = OpenSidecar::ActivateNativeHidRelayTcpStream(
                            *rdLinkHidRelayListener, *rdLinkHidRelayAcceptance,
                            "main", rdLinkHidRelayTcp, rdLinkHidRelayEncrypted);
                        if (SUCCEEDED(actHr))
                            rdLinkHidRelayTcpAccepted = true;
                    }
                }
                else if (rdLinkHidRelayTcp)
                {
                    std::vector<uint8_t> hidAckOut;
                    std::vector<OpenSidecar::HidRelayTcpMessage> hidMessages;
                    bool hidOk = rdLinkHidRelayTcp->ReadCompleted(
                        read.Bytes.data(), read.Bytes.size(), read.ShortPacket, hidAckOut);
                    std::vector<uint8_t> hidTcpBytes;
                    if (hidOk) rdLinkHidRelayTcp->DrainReceived(hidTcpBytes);
                    if (!hidAckOut.empty())
                    {
                        if (!channel.WriteNtb(hidAckOut.data(), hidAckOut.size(), ioErr)) return false;
                        rdLinkHidRelayTcp->OutputWriteCompleted();
                        ++report.OutputNtbCount;
                    }
                    if (hidOk && !hidTcpBytes.empty())
                    {
                        if (rdLinkHidRelayEncrypted.IsUsable())
                        {
                            hidOk = rdLinkHidRelayEncrypted.FeedTcpBytes(
                                hidTcpBytes.data(), hidTcpBytes.size(), hidMessages);
                        }
                        else
                        {
                            hidOk = false;
                        }
                        if (!hidOk && !rdLinkHidRelayCryptoResolved)
                        {
                            if (rdLinkHidRelayProbeBytes.size() < 256 * 1024)
                            {
                                rdLinkHidRelayProbeBytes.insert(
                                    rdLinkHidRelayProbeBytes.end(),
                                    hidTcpBytes.begin(), hidTcpBytes.end());
                            }
                            if (resolveHidRelayCrypto(hidMessages))
                                hidOk = true;
                        }
                    }
                    if (hidOk)
                    {
                        rdLinkHidRelayMessagesReceived += hidMessages.size();
                        for (auto& message : hidMessages)
                        {
                            if (inputSettings.Profile.Enabled() && !(inputGeneration & 1u) &&
                                !rdLinkInputBridge.InjectionEnabled() &&
                                nowBg >= nextInputInjectionAttemptMs)
                            {
                                nextInputInjectionAttemptMs = nowBg + 500;
                                const auto display = OpenSidecar::LiveDisplayLayout::Read();
                                const HRESULT enableHr = display.Valid()
                                    ? rdLinkInputBridge.EnablePointerInjection(display.Target, inputSettings.Profile)
                                    : HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
                                std::printf("{\"input_pointer_injection\":%s,\"hresult\":\"0x%08lX\"}\n",
                                    SUCCEEDED(enableHr) ? "true" : "false",
                                    static_cast<unsigned long>(enableHr));
                            }
                            (void)rdLinkInputBridge.Consume(
                                message.Payload.data(), message.Payload.size());
                        }
                        const ULONGLONG nowInput = GetTickCount64();
                        if (nowInput >= nextInputLogMs)
                        {
                            nextInputLogMs = nowInput + 1000;
                            const auto inputStats = rdLinkInputBridge.GetSnapshot();
                            std::printf("{\"hidrelay_input\":true,\"msgs\":%llu,"
                                "\"desc\":%llu,\"reports\":%llu,\"events\":%llu,"
                                "\"kbd\":%llu,\"ptr\":%llu,\"unhandled\":%llu,"
                                "\"report_maps\":%llu,\"undecodable\":%llu,"
                                "\"case4\":%llu,\"case5\":%llu,\"case6\":%llu,"
                                "\"case7\":%llu,\"pen4\":%llu,\"tp4\":%llu,"
                                "\"range5\":%llu,\"contact5\":%llu,\"aligned5\":%llu,\"outside5\":%llu,"
                                "\"held5\":%llu,\"defer5\":%llu,\"drag_cross5\":%llu,"
                                "\"vendor_rel\":%llu,\"wheel\":%llu,\"pen_device\":%s,"
                                "\"pen_ok\":%llu,\"pen_retry\":%llu,\"pen_recovered\":%llu,"
                                "\"pen_fallback\":%llu,\"pen_hr\":\"0x%08X\","
                                "\"press_peak\":%d,\"press_samples\":%llu,\"win_press\":%d,"
                                "\"press\":%d,\"tiltx\":%d,\"tilty\":%d,"
                                "\"flags5\":%d,\"ptr_moves\":%llu,\"down\":%llu,"
                                "\"up\":%llu,\"inj_fail\":%llu,\"key_mask\":\"0x%llX\","
                                "\"inj\":%s,\"touch\":%s,\"x\":%d,\"y\":%d}\n",
                                inputStats.Messages,
                                inputStats.RawDescriptors, inputStats.RawReports,
                                inputStats.TranslatedEvents, inputStats.KeyboardEvents,
                                inputStats.PointerEvents, inputStats.UnhandledReports,
                                inputStats.ReportMaps, inputStats.Undecodable,
                                inputStats.Case4, inputStats.Case5, inputStats.Case6,
                                inputStats.Case7, inputStats.Case4Pen,
                                inputStats.Case4Trackpad, inputStats.Range5, inputStats.Contact5,
                                inputStats.Aligned5, inputStats.Outside5,
                                inputStats.Held5, inputStats.Deferred5, inputStats.DragCrossings5,
                                inputStats.RelativeVendor, inputStats.WheelEvents,
                                inputStats.PenDevice ? "true" : "false", inputStats.PenInjected,
                                inputStats.PenRetries, inputStats.PenRecovered,
                                inputStats.PenFallback, static_cast<unsigned>(inputStats.PenError),
                                inputStats.PressurePeak, inputStats.PenPressureSamples,
                                inputStats.WindowsPressure, inputStats.LastPressure,
                                inputStats.LastTiltX, inputStats.LastTiltY,
                                inputStats.LastFlags, inputStats.PointerMoves,
                                inputStats.PointerDowns, inputStats.PointerUps,
                                inputStats.InjectFailures,
                                inputStats.ReportMapKeyMask,
                                inputStats.InjectionEnabled ? "true" : "false",
                                inputStats.LastTouching ? "true" : "false",
                                inputStats.LastX, inputStats.LastY);
                            static unsigned long long lastDigitizer5 = 0;
                            static unsigned long long lastGesture6 = 0;
                            if (inputStats.Digitizer5 != lastDigitizer5 ||
                                inputStats.Gesture6 != lastGesture6)
                            {
                                lastDigitizer5 = inputStats.Digitizer5;
                                lastGesture6 = inputStats.Gesture6;
                                std::printf("{\"hidrelay_multitouch_stats\":true,"
                                    "\"digitizer5\":%llu,\"second_slot5\":%llu,"
                                    "\"second_touch5\":%llu,\"touch_frames\":%llu,"
                                    "\"touch_contacts\":%llu,\"gesture6\":%llu,"
                                    "\"rotation6\":%llu,\"zoom_ticks\":%llu,"
                                    "\"scroll_ticks\":%llu,\"rot6\":%d,\"scale6\":%d,"
                                    "\"lane0_6\":%d,\"lane1_6\":%d,"
                                    "\"tp_gesture_frames\":%llu,\"tp_gesture_events\":%llu}\n",
                                    inputStats.Digitizer5, inputStats.SecondSlot5,
                                    inputStats.SecondTouch5, inputStats.TouchFrames,
                                    inputStats.TouchContacts, inputStats.Gesture6,
                                    inputStats.Rotation6, inputStats.ZoomTicks,
                                    inputStats.ScrollTicks, inputStats.LastRotation6,
                                    inputStats.LastScale6, inputStats.LastLane0_6,
                                    inputStats.LastLane1_6,
                                    inputStats.TrackpadGestureFrames,
                                    inputStats.TrackpadGestureEvents);
                            }
                        }
                    }
                    else
                        ++rdLinkHidRelayReadFailures;
                }
                if (!rdLinkHostAdvertise) return true;
                if (mediaWindowActive.load(std::memory_order_relaxed))
                {
                    // This reader owns the outgoing Companion flow during media.
                    std::vector<uint8_t> companionOut;
                    if (session.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                            read.ShortPacket, companionOut))
                    {
                        if (!companionOut.empty())
                        {
                            if (!channel.WriteNtb(companionOut.data(), companionOut.size(), ioErr))
                                return false;
                            session.OutputWriteCompleted();
                            ++report.OutputNtbCount;
                        }
                        while (session.AdvanceAfterWrite(companionOut) && !companionOut.empty())
                        {
                            if (!channel.WriteNtb(companionOut.data(), companionOut.size(), ioErr))
                                return false;
                            session.OutputWriteCompleted();
                            ++report.OutputNtbCount;
                            companionOut.clear();
                        }
                    }
                    if (nowBg >= nextMediaControlLogMs)
                    {
                        nextMediaControlLogMs = nowBg + 30000;
                        const OpenSidecar::CompanionNcmPairVerify::PendingRapportRequest* pending = nullptr;
                        const bool hasPending = session.PeekPendingRapportRequest(pending);
                        const char* kind = !hasPending ? "none" :
                            pending->Envelope.RequestId == "_systemInfo" ? "system_info" :
                            pending->Envelope.RequestId == "_sessionStart" ? "session_start" : "other";
                        std::printf("{\"media_companion_state\":\"%s\",\"pending_requests\":%zu,"
                            "\"first_request\":\"%s\",\"passive_state\":\"%s\",\"hid_accepted\":%s,"
                            "\"hid_messages\":%zu,\"hid_read_failures\":%zu}\n",
                            session.StateLabel(), session.PendingRapportRequestCount(), kind,
                            hostPassiveVerifySession ? hostPassiveVerifySession->PairVerify.StateLabel() : "none",
                            rdLinkHidRelayTcpAccepted ? "true" : "false",
                            rdLinkHidRelayMessagesReceived, rdLinkHidRelayReadFailures);
                    }
                }
                if (rsdKeepalive.Stream && !OpenSidecar::RemoteXpc::PumpRemoteXpcKeepalive(
                        channel, rsdKeepalive, read.Bytes.data(), read.Bytes.size(),
                        read.ShortPacket, report.OutputNtbCount, ioErr))
                    return false;
                if (hostListener && !hostPassiveVerifySession)
                {
                    std::vector<uint8_t> passiveOut;
                    if (hostListener->ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                            read.ShortPacket, passiveOut) && !passiveOut.empty())
                    {
                        if (!channel.WriteNtb(passiveOut.data(), passiveOut.size(), ioErr)) return false;
                        hostListener->OutputWriteCompleted();
                        ++report.OutputNtbCount;
                    }
                    if (hostListener->CurrentState() == OpenSidecar::Ipv6TcpPassiveOpen::State::Established)
                    {
                        auto passiveConn = std::make_unique<OpenSidecar::NativeCompanionPairVerifyServerSession>(
                            companionPassiveServer, true, channel.InputLimits(), channel.OutputLimits());
                        std::vector<uint8_t> initOut;
                        if (hostListener->TakeAcceptedStream(passiveConn->TcpStream) &&
                            passiveConn->PairVerify.StartAsServerOnEstablishedTcp(initOut) && initOut.empty())
                        {
                            hostPassiveVerifySession = std::move(passiveConn);
                            companionPassiveTcpAccepted = true;
                            if (tPassiveTcpMs == 0) tPassiveTcpMs = GetTickCount64();
                        }
                    }
                }
                if (hostPassiveVerifySession)
                {
                    std::vector<uint8_t> verifyOut;
                    if (hostPassiveVerifySession->PairVerify.ReadCompleted(
                            read.Bytes.data(), read.Bytes.size(), read.ShortPacket, verifyOut) &&
                        !verifyOut.empty())
                    {
                        if (!channel.WriteNtb(verifyOut.data(), verifyOut.size(), ioErr)) return false;
                        hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                        ++report.OutputNtbCount;
                    }
                    std::vector<uint8_t> advOut;
                    while (hostPassiveVerifySession->PairVerify.AdvanceAfterWrite(advOut) && !advOut.empty())
                    {
                        if (!channel.WriteNtb(advOut.data(), advOut.size(), ioErr)) return false;
                        hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                        ++report.OutputNtbCount;
                        advOut.clear();
                    }
                    if (hostPassiveVerifySession->PairVerify.CurrentState() ==
                        OpenSidecar::CompanionNcmDuplexPairVerify::State::Verified)
                    {
                        companionPassiveVerified = true;
                        if (tPassivePvMs == 0) tPassivePvMs = GetTickCount64();
                        if (!companionPassiveRapportStarted)
                        {
                            companionPassiveRapportStarted =
                                hostPassiveVerifySession->PairVerify.BeginRapportReceive();
                            if (companionPassiveRapportStarted)
                            {
                                std::vector<uint8_t> rapportAdvOut;
                                while (hostPassiveVerifySession->PairVerify.AdvanceAfterWrite(rapportAdvOut) &&
                                    !rapportAdvOut.empty())
                                {
                                    if (!channel.WriteNtb(rapportAdvOut.data(), rapportAdvOut.size(), ioErr)) return false;
                                    hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                                    ++report.OutputNtbCount;
                                    rapportAdvOut.clear();
                                }
                            }
                        }
                    }
                    if (companionPassiveRapportStarted)
                    {
                        OpenSidecar::CompanionNcmDuplexPairVerify::PendingRapportRequest passiveReq;
                        while (hostPassiveVerifySession->PairVerify.TakePendingRapportRequest(passiveReq))
                        {
                            ++companionPassiveRequestCount;
                            const std::string reqKind =
                                passiveReq.Envelope.RequestId == "_sessionStart" ? "session_start" :
                                passiveReq.Envelope.RequestId == "_systemInfo" ? "system_info" :
                                passiveReq.Envelope.RequestId == "_streamStart" ? "stream_start" : "other";
                            if (companionPassiveFirstRequestKind == "none")
                                companionPassiveFirstRequestKind = reqKind;
                            companionPassiveLastRequestKind = reqKind;
                            if (passiveReq.Envelope.RequestId == "_systemInfo" &&
                                hostPassiveVerifySession->PairVerify.CanSendRapportResponse())
                            {
                                std::vector<std::pair<std::string, OpenSidecar::RapportOpackValue>> sysInfoFields;
                                sysInfoFields.emplace_back("name", OpenSidecar::RapportOpackValue::String("OpenSidecar"));
                                sysInfoFields.emplace_back("model", OpenSidecar::RapportOpackValue::String(OpenSidecar::ReferenceHostModel()));
                                sysInfoFields.emplace_back("osVer", OpenSidecar::RapportOpackValue::String("14.8.9"));
                                sysInfoFields.emplace_back("_clSrv", OpenSidecar::RapportOpackValue::String("_companion-link._tcp"));
                                sysInfoFields.emplace_back("mac", OpenSidecar::RapportOpackValue::Data(
                                    std::vector<uint8_t>(report.LocalMac.begin(), report.LocalMac.end())));
                                sysInfoFields.emplace_back("wifiMAC", OpenSidecar::RapportOpackValue::Data(
                                    std::vector<uint8_t>(report.LocalMac.begin(), report.LocalMac.end())));
                                OpenSidecar::RapportOpackValue passiveSelfInfo =
                                    OpenSidecar::RapportOpackValue::Map(std::move(sysInfoFields));
                                std::vector<uint8_t> respOut;
                                if (hostPassiveVerifySession->PairVerify.SendRapportResponse(
                                        passiveReq, passiveSelfInfo, respOut) && !respOut.empty())
                                {
                                    if (!channel.WriteNtb(respOut.data(), respOut.size(), ioErr)) return false;
                                    hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                                    ++report.OutputNtbCount;
                                    companionPassiveSystemInfoReplied = true;
                                    if (tPassiveSysInfoMs == 0) tPassiveSysInfoMs = GetTickCount64();
                                }
                            }
                            else if (passiveReq.Envelope.RequestId == "_sessionStart" &&
                                hostPassiveVerifySession->PairVerify.CanSendRapportResponse())
                            {
                                companionPassiveResponderSessionId =
                                    OpenSidecar::NextNativeRapportSessionId(companionPassiveResponderSessionId);
                                OpenSidecar::RapportOpackValue sidBody;
                                if (SUCCEEDED(OpenSidecar::BuildNativeRapportSessionStartResponseBody(
                                        companionPassiveResponderSessionId, sidBody)))
                                {
                                    std::vector<uint8_t> respOut;
                                    if (hostPassiveVerifySession->PairVerify.SendRapportResponse(
                                            passiveReq, sidBody, respOut) && !respOut.empty())
                                    {
                                        if (!channel.WriteNtb(respOut.data(), respOut.size(), ioErr)) return false;
                                        hostPassiveVerifySession->PairVerify.OutputWriteCompleted();
                                        ++report.OutputNtbCount;
                                        companionPassiveSessionStartReplied = true;
                                    }
                                }
                            }
                        }
                        OpenSidecar::CompanionNcmDuplexPairVerify::PendingRapportEvent passiveEvt;
                        while (hostPassiveVerifySession->PairVerify.TakePendingRapportEvent(passiveEvt))
                        {
                            ++companionPassiveEventCount;
                        }
                    }
                }
                std::vector<OpenSidecar::NcmNtb16DecodedBlock> bgBlocks;
                if (bgReceiver.Feed(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, bgBlocks))
                {
                    for (const auto& block : bgBlocks) for (const auto& frame : block.Frames)
                    {
                        if (hostAdvertiser)
                        {
                            bool replyBuilt = false;
                            std::vector<uint8_t> hostReplyNtb;
                            if (hostAdvertiser->TryBuildResponseNtb(frame.data(), frame.size(), replyBuilt, hostReplyNtb) &&
                                replyBuilt)
                            {
                                if (!channel.WriteNtb(hostReplyNtb.data(), hostReplyNtb.size(), ioErr)) return false;
                                ++companionMdnsRepliesSent;
                                ++report.OutputNtbCount;
                            }
                        }
                        if (!answerNeighborSolicitation(frame, ioErr)) return false;
                    }
                }
                return true;
            };
            class BackgroundServicedNcmChannel final : public OpenSidecar::NcmBulkChannel
            {
            public:
                BackgroundServicedNcmChannel(OpenSidecar::NcmBulkChannel& inner,
                    decltype(serviceHostBackground)& hook) noexcept
                    : m_Inner(inner), m_Hook(hook) {}
                bool IsOpen() const noexcept override { return m_Inner.IsOpen(); }
                const OpenSidecar::NcmNtb16Limits& InputLimits() const noexcept override { return m_Inner.InputLimits(); }
                const OpenSidecar::NcmNtb16Limits& OutputLimits() const noexcept override { return m_Inner.OutputLimits(); }
                uint16_t NextOutputSequence() const noexcept override { return m_Inner.NextOutputSequence(); }
                bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& err) override
                { return m_Inner.WriteNtb(bytes, size, err); }
                bool ReadTransfer(DWORD timeoutMs, OpenSidecar::NcmBulkReadResult& res, DWORD& err) override
                {
                    const DWORD sliceMs = (std::min)(timeoutMs, DWORD{ 200 });
                    if (!m_Inner.ReadTransfer(sliceMs, res, err)) return false;
                    return m_Hook(&res, err);
                }
            private:
                OpenSidecar::NcmBulkChannel& m_Inner;
                decltype(serviceHostBackground)& m_Hook;
            } servicedChannel(channel, serviceHostBackground);

            auto rdLinkOpen = OpenSidecar::RunNativeNcmTcpActiveOpen(servicedChannel,
                rdLinkEndpoint, rdLinkInitialSequence, budgetMs,
                static_cast<uint16_t>(report.OutputNtbCount), session);
            if (rdLinkOpen.Status !=
                    OpenSidecar::NativeNcmTcpActiveOpenReport::Result::Connected ||
                !rdLinkOpen.Stream)
            {
                std::printf("{\"rdlink_tcp_packets\":true,\"matching_segments\":%llu,\"syn_ack_segments\":%llu,\"reset_segments\":%llu,\"syn_reset_received\":%s,\"unrelated_frames\":%llu}\n",
                    static_cast<unsigned long long>(rdLinkOpen.MatchingTcpSegments),
                    static_cast<unsigned long long>(rdLinkOpen.SynAckSegments),
                    static_cast<unsigned long long>(rdLinkOpen.ResetSegments),
                    rdLinkOpen.SynResetReceived ? "true" : "false",
                    static_cast<unsigned long long>(rdLinkOpen.UnrelatedFrames));
                std::printf("{\"rdlink_tcp_stage\":\"%s\",\"output_ntbs\":%llu,\"raw_input_transfers\":%llu,\"source_mac_valid\":%s,\"peer_mac_valid\":%s,\"source_address_valid\":%s,\"peer_address_valid\":%s}\n",
                    rdLinkOpen.Stage, static_cast<unsigned long long>(rdLinkOpen.OutputNtbCount),
                    static_cast<unsigned long long>(rdLinkOpen.RawInputTransferCount),
                    OpenSidecar::IsUnicastEthernetAddress(rdLinkEndpoint.SourceMac) ? "true" : "false",
                    OpenSidecar::IsUnicastEthernetAddress(rdLinkEndpoint.DestinationMac) ? "true" : "false",
                    OpenSidecar::IsIpv6LinkLocalAddress(rdLinkEndpoint.SourceAddress) ? "true" : "false",
                    OpenSidecar::IsIpv6LinkLocalAddress(rdLinkEndpoint.DestinationAddress) ? "true" : "false");
                std::wprintf(L"{\"rdlink_tcp\":\"failed\",\"win32_error\":%lu,\"input_transfers\":%llu,\"shared_flow_transfers\":%llu}\n",
                    static_cast<unsigned long>(rdLinkOpen.Win32Error),
                    static_cast<unsigned long long>(rdLinkOpen.InputTransferCount),
                    static_cast<unsigned long long>(rdLinkOpen.SharedFlowInputTransferCount));
                session.Cancel();
                return 5;
            }

            OpenSidecar::CompanionNcmDuplexPairVerify rdLinkSession(rdLinkClient,
                *rdLinkOpen.Stream, !companionVerifyOmitAuth);
            std::vector<uint8_t> rdLinkInitialOutput;
            if (!rdLinkSession.StartOnEstablishedTcp(rdLinkInitialOutput) ||
                rdLinkInitialOutput.empty())
            {
                std::wprintf(L"{\"rdlink_tcp\":\"connected\",\"rdlink_pairverify\":\"not_started\",\"m1_sent\":false}\n");
                rdLinkSession.Cancel();
                session.Cancel();
                return 5;
            }
            const auto rdLinkAuthentication =
                OpenSidecar::RunNativeCompanionPairVerifyAlongside(servicedChannel,
                    session, rdLinkSession, rdLinkInitialOutput, budgetMs);
            const bool rdLinkAuthenticated = rdLinkAuthentication.Status ==
                OpenSidecar::NativeCompanionPairVerifyReport::Result::CompanionVerified;
            std::wprintf(L"{\"rdlink_tcp\":\"connected\",\"rdlink_pairverify\":\"%s\",\"m1_sent\":%s,\"win32_error\":%lu,\"input_transfers\":%llu,\"output_ntbs\":%llu,\"companion_flow_preserved\":true,\"sidecar_admitted\":false,\"video_verified\":false}\n",
                rdLinkAuthenticated ? L"verified" : L"not_verified",
                rdLinkAuthentication.OutputNtbCount ? L"true" : L"false",
                static_cast<unsigned long>(rdLinkAuthentication.Win32Error),
                static_cast<unsigned long long>(rdLinkAuthentication.InputTransferCount),
                static_cast<unsigned long long>(rdLinkAuthentication.OutputNtbCount));
            if (rdLinkSystemInfoProbe)
            {
                if (!rdLinkAuthenticated) { rdLinkSession.Cancel(); session.Cancel(); return 5; }
                if (session.CurrentState() == decltype(session)::State::Verified &&
                    !session.BeginRapportReceive()) { rdLinkSession.Cancel(); session.Cancel(); return 5; }
                if (session.CurrentState() != decltype(session)::State::RapportSessionOpen &&
                    session.CurrentState() != decltype(session)::State::RapportResponseReceived)
                { rdLinkSession.Cancel(); session.Cancel(); return 5; }
                char computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
                DWORD nameLength = sizeof(computerName);
                if (!GetComputerNameA(computerName, &nameLength))
                { rdLinkSession.Cancel(); session.Cancel(); return 5; }
                OpenSidecar::NativeCallbackSystemInfoSocketReport relayReport{};
                uint16_t rdLinkInboundStreamCount = 0;
                const std::string localUdpAddress = FormatDnsSdAddress(report.LocalAddress, 16);
                auto rdLinkRequestHandler = [&](auto& reqSession,
                    const auto& pending, std::vector<uint8_t>& responseNtb) -> HRESULT
                {
                    if constexpr (!std::is_same_v<std::decay_t<decltype(reqSession)>,
                        std::decay_t<decltype(rdLinkSession)>>)
                        return S_FALSE;
                    else
                    {
                        if (&reqSession != &rdLinkSession)
                            return S_FALSE;
                        if (pending.Envelope.RequestId != "_streamStart")
                        {
                            if (!pending.Envelope.RequestId.empty() && rdLinkOtherRequestIds.size() < 128)
                            {
                                if (!rdLinkOtherRequestIds.empty()) rdLinkOtherRequestIds.push_back(',');
                                rdLinkOtherRequestIds.append(pending.Envelope.RequestId);
                            }
                            return S_FALSE;
                        }
                        // Diagnostic: the iPad may open a second stream when it
                        // applies the display start (post connecting page).
                        std::printf("{\"rdlink_stream_start\":true,\"index\":%u}\n",
                            static_cast<unsigned>(rdLinkInboundStreamCount));
                        const uint16_t localPort = static_cast<uint16_t>(53500u + rdLinkInboundStreamCount);
                        auto hidAcceptance = std::make_unique<OpenSidecar::NativeHidRelayStreamStartAcceptance>();
                        HRESULT hr = OpenSidecar::PrepareNativeHidRelayStreamStartAcceptance(
                            reqSession, pending, localPort, responseNtb, *hidAcceptance);
                        if (SUCCEEDED(hr))
                        {
                            if (!rdLinkHidRelayListener)
                            {
                                rdLinkHidRelayListener.emplace(
                                    report.LocalMac, report.LocalAddress, localPort,
                                    rdLinkInitialSequence ^ 0x13572468u,
                                    channel.InputLimits(), channel.OutputLimits(),
                                    static_cast<uint16_t>(report.OutputNtbCount));
                                rdLinkHidRelayAcceptance = std::move(hidAcceptance);
                            }
                        }
                        else
                        {
                            auto udpAcceptance = std::make_unique<OpenSidecar::NativeUdpNwPathStreamStartAcceptance>();
                            hr = OpenSidecar::PrepareNativeUdpNwPathStreamStartAcceptance(
                                reqSession, pending, localUdpAddress, localPort,
                                report.LocalMac, responseNtb, *udpAcceptance);
                            if (SUCCEEDED(hr) && !rdLinkUdpAcceptance)
                            {
                                rdLinkUdpAcceptance = std::move(udpAcceptance);
                                rdLinkUdpLocalPort = localPort;
                                rdLinkMediaReadyStop.store(true);
                            }
                        }
                        if (FAILED(hr)) return S_FALSE;
                        ++rdLinkInboundStreamCount;
                        return S_OK;
                    }
                };
                // Native mode announces the captured monitor size in points
                // at scale 2 and streams the monitor pixels at 1:1.
                uint64_t nativeStreamWidth = 0, nativeStreamHeight = 0;
                uint64_t nativeStartWidth = 0, nativeStartHeight = 0;
                if (rdLinkRelayDisplay)
                {
                    wchar_t geometryKind[32]{};
                    const bool haveGeometry =
                        GetEnvironmentVariableW(L"OPENSIDECAR_AVC_GEOMETRY",
                            geometryKind, static_cast<DWORD>(std::size(geometryKind))) > 0;
                    const bool nativeGeometry =
                        haveGeometry && _wcsicmp(geometryKind, L"native") == 0;
                    // Explicit stream size ("1920x1440") keeps the 4:3 window
                    // but decodes fewer pixels and buffers on the iPad. The
                    // display start announces half-size points at scale 2.
                    UINT customWidth = 0, customHeight = 0;
#if defined(_M_ARM64)
                    if (!haveGeometry) { customWidth = 1440; customHeight = 1080; }
#endif
                    if (haveGeometry && !nativeGeometry)
                    {
                        unsigned long parsedWidth = 0, parsedHeight = 0;
                        if (swscanf_s(geometryKind, L"%lux%lu", &parsedWidth, &parsedHeight) == 2 &&
                            parsedWidth >= 640 && parsedHeight >= 480 &&
                            parsedWidth <= 4096 && parsedHeight <= 4096 &&
                            (parsedWidth % 2) == 0 && (parsedHeight % 2) == 0)
                        {
                            customWidth = static_cast<UINT>(parsedWidth);
                            customHeight = static_cast<UINT>(parsedHeight);
                        }
                    }
                    if (nativeGeometry || (customWidth && customHeight))
                    {
                        if (customWidth && customHeight)
                        {
                            nativeStreamWidth = customWidth;
                            nativeStreamHeight = customHeight;
                        }
                        else
                        {
                            int monitorX = 0, monitorY = 0;
                            UINT monitorWidth = 0, monitorHeight = 0;
                            // The return value indicates a secondary monitor.
                            // On a Surface mirroring its own panel, the call
                            // still supplies the primary monitor's pixel size.
                            bool useMonitorSize = OpenSidecar::ResolveSelectedMonitorRect(
                                monitorX, monitorY, monitorWidth, monitorHeight);
#if defined(_M_ARM64)
                            if (!useMonitorSize)
                                useMonitorSize = monitorWidth <= 4096 && monitorHeight <= 4096;
#endif
                            if (useMonitorSize &&
                                monitorWidth >= 640 && monitorHeight >= 480 &&
                                (monitorWidth % 2) == 0 && (monitorHeight % 2) == 0)
                            {
                                nativeStreamWidth = monitorWidth;
                                nativeStreamHeight = monitorHeight;
                            }
                        }
                        if (nativeStreamWidth && nativeStreamHeight)
                        {
                            nativeStartWidth = nativeStreamWidth / 2;
                            nativeStartHeight = nativeStreamHeight / 2;
                            std::printf("{\"native_geometry\":true,\"monitor_w\":%llu,"
                                "\"monitor_h\":%llu,\"points_w\":%llu,\"points_h\":%llu,\"scale\":2}\n",
                                static_cast<unsigned long long>(nativeStreamWidth),
                                static_cast<unsigned long long>(nativeStreamHeight),
                                static_cast<unsigned long long>(nativeStartWidth),
                                static_cast<unsigned long long>(nativeStartHeight));
                        }
                    }
                }
                // A reconnect with the same Sidecar session UUID lets the
                // iPad resume the existing display instead of treating the
                // new RDLink connection as a new display request.
                OpenSidecar::SidecarSessionId requestedSessionUuid{};
                bool hasRequestedSessionUuid = false;
                {
                    wchar_t sessionUuidText[64]{};
                    if (GetEnvironmentVariableW(L"OPENSIDECAR_SESSION_UUID",
                            sessionUuidText,
                            static_cast<DWORD>(std::size(sessionUuidText))) == 32)
                    {
                        const auto hex = [](wchar_t value) -> int
                        {
                            if (value >= L'0' && value <= L'9') return value - L'0';
                            if (value >= L'a' && value <= L'f') return value - L'a' + 10;
                            if (value >= L'A' && value <= L'F') return value - L'A' + 10;
                            return -1;
                        };
                        bool valid = true;
                        for (size_t index = 0; index < requestedSessionUuid.size(); ++index)
                        {
                            const int high = hex(sessionUuidText[index * 2]);
                            const int low = hex(sessionUuidText[index * 2 + 1]);
                            if (high < 0 || low < 0) { valid = false; break; }
                            requestedSessionUuid[index] =
                                static_cast<uint8_t>((high << 4) | low);
                        }
                        hasRequestedSessionUuid = valid;
                    }
                    if (hasRequestedSessionUuid)
                        std::printf("{\"session_uuid_override\":true}\n");
                }
                const auto probe = OpenSidecar::RunNativeCallbackSystemInfoProbe<true>(
                    servicedChannel, rdLinkSession, session,
                    std::string_view(computerName, nameLength), budgetMs,
                    rdLinkRelayDisplay ? &relayReport : nullptr,
                    (rdLinkRelayDisplay && autoDisplayInitLoaded) ? &autoDisplayInit : nullptr,
                    hostIdsDeviceId,
                    rdLinkRequestHandler,
                    &rdLinkMediaReadyStop,
                    nativeStartWidth, nativeStartHeight,
                    nativeStartWidth ? 2 : 0,
                    hasRequestedSessionUuid ? &requestedSessionUuid : nullptr);
                // Diagnostic: persist the raw correlated iPad AVC answer so the
                // negotiated media parameters (incl. SRTP media-key source) can
                // be decoded offline. Operator-local only; not emitted to stdout.
                if (relayReport.AvcAnswerCorrelated && !relayReport.AvcAnswerBlob.empty())
                {
                    FILE* dump = nullptr;
                    if (fopen_s(&dump,
                            "artifacts\\usb-debug\\ipad-avc-answer.bin", "wb") == 0 && dump)
                    {
                        std::fwrite(relayReport.AvcAnswerBlob.data(), 1,
                            relayReport.AvcAnswerBlob.size(), dump);
                        std::fclose(dump);
                    }
                    std::printf("{\"avc_answer_dump\":true,\"bytes\":%zu}\n",
                        relayReport.AvcAnswerBlob.size());
                }
                bool usbVideoSent = false;
                if (rdLinkRelayDisplay && relayReport.AvcAnswerCorrelated &&
                    relayReport.HasMediaSessionId && rdLinkUdpAcceptance &&
                    SUCCEEDED(rdLinkUdpAcceptance->Status) && rdLinkUdpLocalPort != 0)
                {
                    OpenSidecar::NativeSidecarAvcNcmSession avcSession;
                    auto packetizer = OpenSidecar::SidecarVideoPacketizerConfig();
                    // The iPad's suite-7 ("non-RCCM2") receiver verifies an SRTP
                    // HMAC-SHA1 auth tag; our AES-CM transform was AUTH_NONE, so
                    // every packet failed `SRTPVerifyAuthenticationTag`. Append an
                    // 80-bit (10-byte) tag and leave room for it under the 1200B
                    // RTP budget so the wire packet stays within the negotiated
                    // max. The auth-key KDF label is the one unconfirmed param
                    // (standard SRTP = 0x01; suite-5 cipher/salt labels are 3/2).
                    constexpr size_t kSrtpAuthTagLength = 10;
                    packetizer.SrtpAuthTagLength = kSrtpAuthTagLength;
                    packetizer.SrtpAuthKeyLabel = 0x01;
                    // A good-path run proved the iPad accepts the HMAC tag at the
                    // standard SRTP auth label 0x01 but the label-3 cipher key
                    // decrypted to garbage (iPad logged RTPProcessH264Packet /
                    // STAP aggregation-length errors). Standard SRTP keys the
                    // cipher at label 0, so use it here.
                    packetizer.SrtpCipherKeyLabel = 0x00;
                    // stdout is unbuffered. Keep per-packet diagnostics off the
                    // live send path unless explicitly requested for a trace.
                    wchar_t groupTrace[2]{};
                    packetizer.EmitGroupDiagnostics =
                        GetEnvironmentVariableW(L"OPENSIDECAR_AVC_GROUP_TRACE",
                            groupTrace, static_cast<DWORD>(std::size(groupTrace))) == 1 &&
                        groupTrace[0] == L'1';
                    // The answer is 1288x1024 points at scale 2, so the pixel
                    // stream the iPad expects is 2576x2048. The H.264 SPS, the
                    // imgdesc VisualSampleEntry and the start message all have
                    // to agree on that geometry.
                    const uint32_t displayScale = nativeStartWidth ? 2u
                        : (relayReport.AnswerScale
                            ? static_cast<uint32_t>(relayReport.AnswerScale) : 1u);
                    const uint16_t streamWidth = static_cast<uint16_t>(
                        nativeStreamWidth ? nativeStreamWidth
                            : (relayReport.StartWidth ? relayReport.StartWidth : 1288u) * displayScale);
                    const uint16_t streamHeight = static_cast<uint16_t>(
                        nativeStreamHeight ? nativeStreamHeight
                            : (relayReport.StartHeight ? relayReport.StartHeight : 1024u) * displayScale);
                    packetizer.AppleVideoWidth = streamWidth;
                    packetizer.AppleVideoHeight = streamHeight;
                    rdLinkInputBridge.SetStreamGeometry(streamWidth, streamHeight);
                    // The display start message (sent by the relay probe) and
                    // the encoded stream both derive from the same geometry.
                    std::printf("{\"rdlink_display_start\":true,\"points_w\":%llu,"
                        "\"points_h\":%llu,\"scale\":%u,\"stream_w\":%u,\"stream_h\":%u,"
                        "\"native\":%s}\n",
                        static_cast<unsigned long long>(
                            nativeStartWidth ? nativeStartWidth
                                : (relayReport.StartWidth ? relayReport.StartWidth : 1288u)),
                        static_cast<unsigned long long>(
                            nativeStartHeight ? nativeStartHeight
                                : (relayReport.StartHeight ? relayReport.StartHeight : 1024u)),
                        displayScale, streamWidth, streamHeight,
                        nativeStreamWidth ? "true" : "false");
                    constexpr size_t kRtpClearPrefix = 20;
                    std::printf("{\"srtp_auth\":true,\"tag_len\":%zu,\"auth_label\":%u,\"cipher_label\":%u,"
                        "\"rtp_ext\":true,\"ext_profile\":\"0x%04x\",\"clear_prefix\":%zu,\"raw_frag\":%s,\"media_hdr\":%s}\n",
                        kSrtpAuthTagLength, static_cast<unsigned>(packetizer.SrtpAuthKeyLabel),
                        static_cast<unsigned>(packetizer.SrtpCipherKeyLabel),
                        static_cast<unsigned>(packetizer.AppleRtpExtensionProfile), kRtpClearPrefix,
                        packetizer.RawAccessUnitFragmentation ? "true" : "false",
                        packetizer.EmitAppleMediaHeader ? "true" : "false");
                    // SRTP salt source: the iPad derives its media key as
                    // streamKey(32) ++ sessionId[0..14]. Offline bisect of a
                    // good-path run proved the iPad's salt (ReceiveMediaKey[32:46])
                    // matches the leased display-session UUID (`CreateMediaSessionId`
                    // == relayReport.MediaSessionId), NOT the `_streamStart` StreamId.
                    // So the lease UUID is the correct salt; the earlier StreamId
                    // experiment is retired. StreamId length is still reported for
                    // the record.
                    OpenSidecar::CallerSuppliedSidecarSessionId mediaSalt = relayReport.MediaSessionId;
                    const char* mediaSaltSource = "lease_uuid";
                    const std::string& streamIdBytes = rdLinkUdpAcceptance->Request.StreamId;
                    std::printf("{\"media_salt_source\":\"%s\",\"stream_id_len\":%zu}\n",
                        mediaSaltSource, streamIdBytes.size());
                    // Bisect diagnostic: persist our local 32-byte stream key so it
                    // can be compared offline against the iPad's SRTP receive media
                    // key prefix captured in the same run. If the 32-byte stream-key
                    // halves match, only the 14-byte salt derivation is wrong; if
                    // they differ, the iPad is deriving the stream key from other
                    // material (ECDH/PSK/pairing) and our `_streamKey` is ignored.
                    // Operator-local file only; raw key bytes are NEVER emitted to
                    // stdout. The stdout marker carries only a boolean + byte count.
                    {
                        bool streamKeyDumped = false;
                        FILE* keyDump = nullptr;
                        if (fopen_s(&keyDump,
                                "artifacts\\usb-debug\\local-streamkey.bin", "wb") == 0 && keyDump)
                        {
                            std::fwrite(rdLinkUdpAcceptance->LocalStreamKey.data(), 1,
                                rdLinkUdpAcceptance->LocalStreamKey.size(), keyDump);
                            std::fclose(keyDump);
                            streamKeyDumped = true;
                        }
                        std::printf("{\"local_streamkey_dump\":%s,\"bytes\":%zu}\n",
                            streamKeyDumped ? "true" : "false",
                            rdLinkUdpAcceptance->LocalStreamKey.size());
                    }
                    // Salt-bisect diagnostic: persist the raw bytes of our two prime
                    // 14-byte-salt candidates so they can be matched offline against
                    // the iPad's ReceiveMediaKey[32:46] captured in the same run.
                    // Operator-local files only; raw bytes are NEVER printed.
                    auto dumpBytes = [](const char* path, const uint8_t* data, size_t n) -> bool {
                        FILE* f = nullptr;
                        if (fopen_s(&f, path, "wb") == 0 && f) {
                            if (n) std::fwrite(data, 1, n, f);
                            std::fclose(f);
                            return true;
                        }
                        return false;
                    };
                    {
                        const std::string& sid = rdLinkUdpAcceptance->Request.StreamId;
                        const bool streamIdDumped = dumpBytes(
                            "artifacts\\usb-debug\\salt-streamid.bin",
                            reinterpret_cast<const uint8_t*>(sid.data()), sid.size());
                        const OpenSidecar::SidecarSessionId& leaseBytes =
                            relayReport.MediaSessionId.Bytes();
                        const bool leaseDumped = dumpBytes(
                            "artifacts\\usb-debug\\salt-leaseuuid.bin",
                            leaseBytes.data(), leaseBytes.size());
                        std::printf(
                            "{\"salt_candidate_dump\":true,\"streamid\":%s,\"streamid_len\":%zu,"
                            "\"leaseuuid\":%s,\"leaseuuid_len\":%zu}\n",
                            streamIdDumped ? "true" : "false", sid.size(),
                            leaseDumped ? "true" : "false", leaseBytes.size());
                    }
                    const HRESULT avcInitHr = avcSession.InitializeAsResponderWithCallerSuppliedSessionId(
                        rdLinkUdpAcceptance->Request, rdLinkUdpAcceptance->LocalStreamKey,
                        mediaSalt, packetizer, kRtpClearPrefix, rdLinkUdpLocalPort,
                        report.LocalMac, report.LocalAddress,
                        report.ResolvedPeerAddress, report.ResolvedPeerMac,
                        channel.OutputLimits(), static_cast<uint16_t>(report.OutputNtbCount),
                        OpenSidecar::NativeProbeNcmChannel::WriteMedia, &channel);
                    HRESULT encInitHr = E_NOT_SET;
                    HRESULT encFrameHr = S_OK;
                    OpenSidecar::LiveAvcEncoder liveEncoder;
                    // Diagnostic replay path: when OPENSIDECAR_AVC_REPLAY names an
                    // Annex-B file (AUD-delimited access units), stream that file
                    // through the same RTP/SRTP/NCM path instead of the live
                    // encoder. This separates transport problems from encoder
                    // problems: a reference-encoder stream (x264/NVENC/QSV) that
                    // renders proves the pipeline, while a failure here points at
                    // the packetizer or the session.
                    wchar_t replayPath[520]{};
                    const bool replayMode =
                        GetEnvironmentVariableW(
                            L"OPENSIDECAR_AVC_REPLAY", replayPath,
                            static_cast<DWORD>(std::size(replayPath))) > 0 &&
                        replayPath[0] != L'\0';
                    wchar_t encoderKind[64]{};
                    const DWORD encoderLength = GetEnvironmentVariableW(
                        L"OPENSIDECAR_AVC_ENCODER", encoderKind,
                        static_cast<DWORD>(std::size(encoderKind)));
                    if (encoderLength >= std::size(encoderKind)) return E_INVALIDARG;
#if defined(_M_ARM64)
                    if (!encoderLength) wcscpy_s(encoderKind, L"auto");
#endif
                    const bool checkEncoder = _wcsicmp(encoderKind, L"auto") == 0 ||
                        _wcsicmp(encoderKind, L"hardware") == 0;
                    const bool useNvenc = _wcsicmp(encoderKind, L"nvenc") == 0 ||
                        _wcsicmp(encoderKind, L"ffmpeg-nvenc") == 0;
                    const bool useMf = _wcsicmp(encoderKind, L"ffmpeg-mf") == 0;
                    const bool liveFfmpegMode = checkEncoder || useNvenc || useMf ||
                        _wcsicmp(encoderKind, L"ffmpeg") == 0;
                    // Diagnostic: "testsrc" feeds an animated synthetic pattern
                    // instead of the desktop, to tell a frozen capture apart from
                    // a receiver that stops presenting frames.
                    wchar_t sourceKind[64]{};
                    const bool syntheticSource =
                        GetEnvironmentVariableW(
                            L"OPENSIDECAR_AVC_SOURCE", sourceKind,
                            static_cast<DWORD>(std::size(sourceKind))) > 0 &&
                        _wcsicmp(sourceKind, L"testsrc") == 0;
                    size_t replayFrames = 0;
                    size_t replayAccessUnits = 0;
                    // RTCP sender report cadence. Each media loop reports once
                    // per second so the iPad can anchor the RTP timestamp to
                    // wall clock instead of holding the first frame. Both the
                    // access units and the reports use the stream's negotiated
                    // 24 kHz video clock.
                    const auto rtpTimestampForHns = [&packetizer](LONGLONG timeHns) -> uint32_t
                    {
                        return OpenSidecar::AvcRtpTimestampForHns(
                            timeHns, packetizer.RtpClockRateHz);
                    };
                    // RTCP sender-report cadence. A 1 s cadence made the iPad
                    // drop about one frame per report: the receiver resynced
                    // its playout on every SR. Five seconds is the RFC 3550
                    // ballpark and leaves the stream stable; the first report
                    // still goes out immediately after the first frame.
                    unsigned rtcpIntervalSeconds = 5;
                    wchar_t rtcpIntervalKind[16]{};
                    if (GetEnvironmentVariableW(L"OPENSIDECAR_RTCP_INTERVAL_SEC", rtcpIntervalKind,
                            static_cast<DWORD>(std::size(rtcpIntervalKind))) > 0)
                    {
                        const unsigned long requested = wcstoul(rtcpIntervalKind, nullptr, 10);
                        if (requested >= 1 && requested <= 120)
                            rtcpIntervalSeconds = static_cast<unsigned>(requested);
                    }
                    const auto sendRtcpIfDue = [&avcSession, &rtpTimestampForHns, rtcpIntervalSeconds](
                        std::chrono::steady_clock::time_point& lastReport, LONGLONG timeHns)
                    {
                        const auto now = std::chrono::steady_clock::now();
                        if (now - lastReport < std::chrono::seconds(rtcpIntervalSeconds)) return;
                        lastReport = now;
                        const auto* mediaStats = avcSession.Stats();
                        const HRESULT rtcpHr = avcSession.SendRtcpSenderReport(
                            rtpTimestampForHns(timeHns),
                            static_cast<uint32_t>(mediaStats ? mediaStats->PacketsAcceptedBySink : 0),
                            static_cast<uint32_t>(mediaStats ? mediaStats->PayloadOctetsAcceptedBySink : 0));
                        if (FAILED(rtcpHr))
                            std::printf("{\"rtcp_sender_report_hr\":\"0x%08lX\"}\n",
                                static_cast<unsigned long>(rtcpHr));
                    };
                    // The iPad tears the whole RemoteDisplay session down when
                    // its RDLink TCP peer stops being serviced: the trace logs
                    // `[89] Invalidating: kNetworkErr (TCP cnx error) -> ETIMEDOUT`
                    // ~7 s after the last inbound data segment was acknowledged,
                    // then SidecarRelay invalidates AVCVideoStream and the last
                    // frame stays on screen. Service the authenticated control
                    // sessions for the whole media window; the media sender is
                    // the main thread, so only the pump reads the channel.
                    const auto setupNeighborReplies = neighborReplies.load(std::memory_order_relaxed);
                    // Mark the display as established for the runner even
                    // when the in-place resume experiment is disabled. The
                    // runner uses this to cap automatic reconnects at one
                    // attempt instead of repeatedly restarting the iPad app.
                    {
                        wchar_t resumeEventName[96]{};
                        if (GetEnvironmentVariableW(L"OPENSIDECAR_RESUME_EVENT",
                                resumeEventName,
                                static_cast<DWORD>(std::size(resumeEventName))) > 0)
                        {
                            const std::wstring activeName =
                                std::wstring(resumeEventName) + L"-active";
                            if (HANDLE active = OpenEventW(EVENT_MODIFY_STATE, FALSE,
                                    activeName.c_str()))
                            {
                                SetEvent(active);
                                CloseHandle(active);
                            }
                        }
                    }
                    // In-place TCP resume cannot survive a USB NCM
                    // re-enumeration: the iPad invalidates the old socket.
                    // The reconnect path instead starts a fresh RDLink
                    // connection with the SAME Sidecar session UUID, which
                    // is how macOS resumes the display. Keep the old
                    // experiment available only when explicitly enabled.
                    bool inProcessResume = false;
                    {
                        wchar_t resumeSetting[16]{};
                        if (GetEnvironmentVariableW(L"OPENSIDECAR_INPROCESS_RESUME",
                                resumeSetting,
                                static_cast<DWORD>(std::size(resumeSetting))) > 0 &&
                            _wcsicmp(resumeSetting, L"1") == 0)
                        {
                            inProcessResume = true;
                        }
                    }
                    if (SUCCEEDED(avcInitHr) && inProcessResume) channel.EnableMediaResume();
                    using ResumeState = OpenSidecar::UsbSessionResume::State;
                    uint32_t resumeXid = 0;
                    bool resumeAdvertised = false;
                    mediaWindowActive.store(true, std::memory_order_release);
                    FilteredControlChannel controlChannel(channel, answerNeighborSolicitation,
                        serviceHostBackground);
                    MediaWindowCompanionStub mediaCompanion;
                    UINT mediaWindowSeconds = 30;
                    {
                        wchar_t secondsText[16]{};
                        if (GetEnvironmentVariableW(L"OPENSIDECAR_AVC_SECONDS", secondsText,
                                static_cast<DWORD>(std::size(secondsText))) > 0)
                        {
                            const unsigned long requested =
                                wcstoul(secondsText, nullptr, 10);
                            if (requested >= 5 && requested <= 86400)
                                mediaWindowSeconds = static_cast<UINT>(requested);
                        }
                    }
                    std::atomic<bool> mediaWindowFinished{ false };
                    std::atomic<int> controlPumpStatus{ -1 };
                    OpenSidecar::NativeNcmEstablishedSessionPumpReport controlPump{};
                    // A real Mac keeps sending `com.apple.sidecar` data while the
                    // display runs. The iPad's RDLink socket aborts with
                    // `SocketReadDataEx ... ETIMEDOUT` when no host application
                    // data arrives for ~10 s, even while our ACKs are current.
                    // Re-issue the already-answered `_systemInfo` request every
                    // 4 s on the pump thread so the session never goes read-idle.
                    // Do NOT repeat the display-start transfer: the iPad treats a
                    // second start for the same request as a new/invalid display
                    // start and tears the RDLink session down.
                    ULONGLONG lastRdLinkKeepaliveMs = GetTickCount64();
                    const ULONGLONG mediaWindowStartedMs = GetTickCount64();
                    bool virtualDisplaySent = false;
                    uint32_t vdispTransferId = 0x50000000u |
                        (static_cast<uint32_t>(GetTickCount64()) & 0x3FFFFFFFu);
                    const auto rdLinkKeepalive = [&](auto& keepaliveSession,
                        std::vector<uint8_t>& keepaliveOutput) -> HRESULT
                    {
                        keepaliveOutput.clear();
                        // Only the pump thread touches the live Rapport queues.
                        // A relay close may arrive while USB and TCP still work.
                        if (keepaliveSession.LinkPeerClosed())
                            return HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
                        const auto activeChannel = keepaliveSession.ActiveSidecarRelayChannel();
                        while (activeChannel && keepaliveSession.PendingRapportEventCount())
                        {
                            OpenSidecar::SidecarRelayRapportPacket packet{};
                            const HRESULT take = keepaliveSession.TakePendingSidecarRelayPacket(
                                packet, activeChannel);
                            uint8_t type = 0;
                            const bool closed = take == S_OK &&
                                SUCCEEDED(OpenSidecar::ReadSidecarRelayPacketType(packet.Header, type)) &&
                                type == 4;
                            OpenSidecar::ClearNativeSidecarRelayPacket(packet);
                            if (take != S_OK) break;
                            if (closed)
                            {
                                relayReport.RelayPeerClosed = true;
                                return HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
                            }
                        }
                        const ULONGLONG now = GetTickCount64();
                        // Keep the existing TCP sequences, Rapport counters,
                        // display lease, encoder and SRTP state. No second open
                        // or display start is sent on a surviving connection.
                        auto& resume = channel.Resume();
                        if (resume.Current() == ResumeState::Waiting) return S_FALSE;
                        if (resume.Current() == ResumeState::Failed || resume.Expired())
                            return HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
                        if (resume.Current() == ResumeState::Checking)
                        {
                            if (!resumeAdvertised)
                            {
                                std::vector<uint8_t> frame, ntb;
                                DWORD writeError = 0;
                                if (!OpenSidecar::BuildIpv6RouterAdvertisementEthernetFrame(
                                        report.LocalMac, report.LocalAddress,
                                        OpenSidecar::DeriveNcmHostUlaPrefix64(report.LocalAddress), frame) ||
                                    !OpenSidecar::EncodeNcmNtb16({ frame }, channel.OutputLimits(), 0, ntb) ||
                                    !channel.WriteNtb(ntb.data(), ntb.size(), writeError)) return E_FAIL;
                                resumeAdvertised = true;
                            }
                            if (!resumeXid)
                            {
                                const auto xid = keepaliveSession.ExpectedNextRapportXid();
                                if (!keepaliveSession.BeginRdlinkSystemInfo(xid,
                                        std::string_view(computerName, nameLength), hostIdsDeviceId,
                                        keepaliveOutput)) return S_FALSE;
                                resumeXid = xid;
                                return S_OK;
                            }
                            using LinkState = decltype(keepaliveSession.CurrentState());
                            if (keepaliveSession.CurrentState() != LinkState::RapportResponseReceived ||
                                keepaliveSession.RapportRequestXid() != resumeXid) return S_FALSE;
                            resume.Confirm();
                            resumeXid = 0;
                            resumeAdvertised = false;
                            lastRdLinkKeepaliveMs = now;
                            return S_FALSE;
                        }
                        // The Mac emits a `vdisp` SidecarCore transfer (item
                        // payload = empty OPACK dictionary) right after
                        // "Virtual Display Configuration Complete". That is the
                        // display-ready signal; the iPad keeps its connecting
                        // sheet up without it.
                        if (!virtualDisplaySent && relayReport.DisplayRequestId != 0 &&
                            now - mediaWindowStartedMs >= 200)
                        {
                            virtualDisplaySent = true;
                            OpenSidecar::RapportOpackValue vdispBody, vdispMessage;
                            std::vector<uint8_t> vdispPayload;
                            if (SUCCEEDED(OpenSidecar::EncodeRapportOpack(
                                    OpenSidecar::RapportOpackValue::Map({}), vdispPayload)))
                            {
                                const std::vector<OpenSidecar::SidecarCoreTransferItemMetadata> items{
                                    { 0, static_cast<uint32_t>(vdispPayload.size()),
                                        OpenSidecar::RapportOpackValue::String("vdisp") }
                                };
                                if (SUCCEEDED(OpenSidecar::BuildSidecarCoreTransferMessage(
                                        false, relayReport.DisplayRequestId,
                                        vdispTransferId, items, 0, vdispPayload,
                                        vdispMessage)) &&
                                    keepaliveSession.SendSidecarCoreTransferMessage(
                                        vdispMessage, 0x08, keepaliveOutput))
                                    return S_OK;
                            }
                            return S_FALSE;
                        }
                        if (now - lastRdLinkKeepaliveMs < 4000) return S_FALSE;
                        lastRdLinkKeepaliveMs = now;
                        // No response is required for the iPad's read timer, so
                        // never stop sending because answers lag: capping the
                        // unanswered count let RDLink go idle and the iPad
                        // dropped the session with ETIMEDOUT.
                        return keepaliveSession.BeginRdlinkSystemInfo(
                            keepaliveSession.ExpectedNextRapportXid(),
                            std::string_view(computerName, nameLength),
                            hostIdsDeviceId, keepaliveOutput) ? S_OK : S_FALSE;
                    };
                    std::thread controlPumpThread([&]()
                    {
                        // Keep servicing RDLink for the whole session. The pump
                        // has a 300 s budget cap, so cycle it until the media
                        // window closes (a UI-started session can run for hours).
                        for (;;)
                        {
                            controlPump = OpenSidecar::RunNativeNcmEstablishedSessionPumpWithKeepalive(
                                controlChannel, rdLinkSession, mediaCompanion,
                                mediaWindowFinished, 240000u,
                                rdLinkRequestHandler, rdLinkKeepalive);
                            if (!mediaWindowFinished.load(std::memory_order_acquire) &&
                                controlPump.Status ==
                                    OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::TimedOut)
                                continue;
                            controlPumpStatus.store(static_cast<int>(controlPump.Status),
                                std::memory_order_relaxed);
                            if (channel.Resume().Current() == ResumeState::Checking)
                                channel.Resume().Fail();
                            std::printf("{\"rdlink_media_pump_exit\":true,\"status\":%u,\"win32\":%lu}\n",
                                static_cast<unsigned>(controlPump.Status),
                                static_cast<unsigned long>(controlPump.Win32Error));
                            break;
                        }
                    });
                    // A terminal control-pump exit invalidates this session even
                    // if local UDP writes still succeed. The launcher owns retry.
                    wchar_t stopPath[MAX_PATH]{};
                    const DWORD stopLength = GetEnvironmentVariableW(
                        L"OPENSIDECAR_STOP_FILE", stopPath, MAX_PATH);
                    ULONGLONG nextStopCheck = 0;
                    ULONGLONG lastTcpMs = mediaWindowStartedMs;
                    unsigned long long lastTcpFrames = 0;
                    const auto endMedia = [&]()
                    {
                        if (controlPumpStatus.load(std::memory_order_relaxed) != -1) return true;
                        const ULONGLONG now = GetTickCount64();
                        if (now < nextStopCheck) return false;
                        nextStopCheck = now + 250;
                        if (stopLength && stopLength < MAX_PATH &&
                            GetFileAttributesW(stopPath) != INVALID_FILE_ATTRIBUTES) return true;
                        if (channel.Resume().Current() != ResumeState::Streaming)
                        {
                            lastTcpMs = now;
                            return channel.Resume().Current() == ResumeState::Failed;
                        }
                        // The four-second keepalive should elicit at least TCP
                        // ACKs. Allow five missed intervals before renegotiating.
                        const auto frames = controlChannel.Snapshot().TcpFrames;
                        if (frames != lastTcpFrames)
                        {
                            lastTcpFrames = frames;
                            lastTcpMs = now;
                        }
                        if (now - lastTcpMs < 20000) return false;
                        std::printf("{\"rdlink_media_silent\":true}\n");
                        return true;
                    };
                    if (SUCCEEDED(avcInitHr) && replayMode)
                    {
                        FILE* replayFile = nullptr;
                        if (_wfopen_s(&replayFile, replayPath, L"rb") == 0 && replayFile)
                        {
                            std::vector<uint8_t> raw;
                            uint8_t chunk[64 * 1024];
                            size_t got = 0;
                            while ((got = std::fread(chunk, 1, sizeof(chunk), replayFile)) > 0)
                            {
                                raw.insert(raw.end(), chunk, chunk + got);
                            }
                            std::fclose(replayFile);
                            // Split at AUD (NAL type 9) boundaries; x264 -aud emits one.
                            std::vector<size_t> starts;
                            for (size_t i = 0; i + 4 < raw.size(); ++i)
                            {
                                if (raw[i] == 0 && raw[i + 1] == 0 && raw[i + 2] == 1 &&
                                    (raw[i + 3] & 0x1F) == 9)
                                {
                                    starts.push_back(i);
                                }
                            }
                            std::vector<std::pair<size_t, size_t>> replayAus;
                            for (size_t i = 0; i < starts.size(); ++i)
                            {
                                const size_t begin = starts[i];
                                const size_t end = (i + 1 < starts.size())
                                    ? starts[i + 1] : raw.size();
                                if (end > begin) { replayAus.emplace_back(begin, end - begin); }
                            }
                            replayAccessUnits = replayAus.size();
                            std::printf("{\"avc_replay\":true,\"bytes\":%zu,\"access_units\":%zu}\n",
                                raw.size(), replayAus.size());
                            if (!replayAus.empty())
                            {
                                const auto replayStart = std::chrono::steady_clock::now();
                                auto lastReplayReport =
                                    replayStart - std::chrono::seconds(1);
                                for (UINT frameIdx = 0; frameIdx < 360; ++frameIdx)
                                {
                                    if (endMedia()) break;
                                    const auto& au = replayAus[frameIdx % replayAus.size()];
                                    encFrameHr = avcSession.SendAccessUnit(
                                        raw.data() + au.first, au.second,
                                        1000000LL + static_cast<LONGLONG>(frameIdx) * 333333LL);
                                    if (FAILED(encFrameHr)) { break; }
                                    ++replayFrames;
                                    const LONGLONG reportHns = 1000000LL +
                                        std::chrono::duration_cast<std::chrono::nanoseconds>(
                                            std::chrono::steady_clock::now() - replayStart).count() / 100;
                                    sendRtcpIfDue(lastReplayReport, reportHns);
                                    Sleep(33);
                                }
                                usbVideoSent = avcSession.PacketsWritten() > 0;
                            }
                        }
                    }
                    else if (SUCCEEDED(avcInitHr) && liveFfmpegMode)
                    {
                        const UINT desktopWidth = static_cast<UINT>(GetSystemMetrics(SM_CXSCREEN));
                        const UINT desktopHeight = static_cast<UINT>(GetSystemMetrics(SM_CYSCREEN));
                        const UINT outWidth = streamWidth;
                        const UINT outHeight = streamHeight;
#if defined(_M_ARM64)
                        UINT liveBitrate = 12'000'000;
#else
                        UINT liveBitrate = 20'000'000;
#endif
                        wchar_t bitrateEnv[32]{};
                        if (GetEnvironmentVariableW(L"OPENSIDECAR_AVC_BITRATE", bitrateEnv,
                                static_cast<DWORD>(std::size(bitrateEnv))) > 0)
                        {
                            const unsigned long requested = wcstoul(bitrateEnv, nullptr, 10);
                            if (requested >= 2'000'000 && requested <= 40'000'000)
                                liveBitrate = static_cast<UINT>(requested);
                        }
                        UINT liveFps = 30;
                        wchar_t fpsKind[16]{};
                        if (GetEnvironmentVariableW(L"OPENSIDECAR_AVC_FPS", fpsKind,
                                static_cast<DWORD>(std::size(fpsKind))) > 0)
                        {
                            const unsigned long requested = wcstoul(fpsKind, nullptr, 10);
                            if (requested >= 5 && requested <= 60)
                                liveFps = static_cast<UINT>(requested);
                        }
                        UINT liveGop = liveFps >= 60 ? 30 : 15;
                        wchar_t gopKind[16]{};
                        if (GetEnvironmentVariableW(L"OPENSIDECAR_AVC_GOP", gopKind,
                                static_cast<DWORD>(std::size(gopKind))) > 0)
                        {
                            const unsigned long requested = wcstoul(gopKind, nullptr, 10);
                            if (requested >= 1 && requested <= 120)
                                liveGop = static_cast<UINT>(requested);
                        }
                        std::unique_ptr<OpenSidecar::FfmpegAvcEncoder> liveFfmpegEncoder;
                        OpenSidecar::CaptureTransition transition{ OpenSidecar::LiveDisplayLayout::Read() };
                        auto codec = useNvenc ? OpenSidecar::VideoCodec::Nvenc :
                            (useMf ? OpenSidecar::VideoCodec::MediaFoundation : OpenSidecar::VideoCodec::X264);
                        bool needsCheck = checkEncoder;
                        auto beginCapture = [&](bool tryGpu) -> HRESULT
                        {
                            const RECT& rect = transition.Layout.Target;
                            const auto open = [&](const wchar_t* path)
                            {
                                liveFfmpegEncoder = std::make_unique<OpenSidecar::FfmpegAvcEncoder>();
                                // For negotiated sizes, verify the actual output geometry
                                // once, before sending any desktop frames to the receiver.
                                if (needsCheck && !OpenSidecar::SelectVideoEncoder(path, encoderKind,
                                        {outWidth, outHeight, liveFps, liveBitrate, liveGop}, codec))
                                    return E_FAIL;
                                needsCheck = false;
                                return liveFfmpegEncoder->Begin(
                                    static_cast<UINT>((std::max)(1L, rect.right - rect.left)),
                                    static_cast<UINT>((std::max)(1L, rect.bottom - rect.top)),
                                    outWidth, outHeight, liveFps, liveBitrate, liveGop, path, codec,
                                    syntheticSource, tryGpu && transition.Layout.Selected);
                            };
                            wchar_t configuredPath[2048]{};
                            const DWORD pathLength = GetEnvironmentVariableW(L"OPENSIDECAR_FFMPEG_PATH",
                                configuredPath, static_cast<DWORD>(std::size(configuredPath)));
                            if (pathLength >= std::size(configuredPath)) return E_INVALIDARG;
                            if (pathLength) return open(configuredPath);
                            const HRESULT hr = open(L"ffmpeg.exe");
                            if (SUCCEEDED(hr)) return hr;
                            wchar_t localAppData[MAX_PATH]{};
                            const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
                            if (!length || length >= MAX_PATH) return hr;
                            const auto fallback = std::wstring(localAppData) + L"\\Microsoft\\WinGet\\Links\\ffmpeg.exe";
                            return GetFileAttributesW(fallback.c_str()) == INVALID_FILE_ATTRIBUTES
                                ? hr : open(fallback.c_str());
                        };
                        encInitHr = beginCapture(true);
                        if (SUCCEEDED(encInitHr))
                        {
                            std::printf("{\"ffmpeg_avc\":true,\"src_w\":%u,\"src_h\":%u,\"out_w\":%u,\"out_h\":%u,\"fps\":%u,\"gop\":%u,\"t_ms\":%llu,\"synthetic\":%s,\"encoder\":\"%s\",\"cap_x\":%d,\"cap_y\":%d,\"cap_w\":%u,\"cap_h\":%u}\n",
                                desktopWidth, desktopHeight, outWidth, outHeight,
                                liveFps, liveGop,
                                static_cast<unsigned long long>(GetTickCount64() - processStartMs),
                                syntheticSource ? "true" : "false",
                                OpenSidecar::VideoCodecName(codec),
                                liveFfmpegEncoder->CaptureX(), liveFfmpegEncoder->CaptureY(),
                                liveFfmpegEncoder->CaptureWidth(), liveFfmpegEncoder->CaptureHeight());
                            std::vector<OpenSidecar::FfmpegAvcEncoder::AccessUnit> aus;
                            bool gpuCapture = liveFfmpegEncoder->GpuCapture();
                            std::printf("{\"capture_backend\":\"%s\"}\n",
                                gpuCapture ? "ddagrab_nvenc" : (syntheticSource ? "synthetic" : "gdi"));
                            // RTP timestamps must follow the capture clock, not
                            // the drain clock. ffmpeg's output is drained after
                            // capture+encode, and two frames captured apart can
                            // be drained in the same iteration. Tag each submit
                            // with its capture time and hand that stamp to the
                            // access units (FIFO, oldest first). 100 ns units.
                            const auto liveStart = std::chrono::steady_clock::now();
                            // Capture/encode and USB send run on separate
                            // threads. The old serial loop cost capture (28 ms)
                            // + send (20 ms) per frame, capping the stream at
                            // ~21 fps. Overlapping them makes the frame period
                            // the slower of the two stages.
                            std::mutex pendingMutex;
                            std::deque<LONGLONG> pendingCaptureHns;
                            std::atomic<bool> captureStop{ false };
                            std::atomic<bool> captureFailed{ false };
                            std::atomic<unsigned long long> captureUs{ 0 };
                            std::atomic<unsigned long long> captureFrames{ 0 };
                            std::atomic<unsigned long long> captureTotal{ 0 };
                            HRESULT captureHr = S_OK;
                            const auto liveDeadline =
                                liveStart + std::chrono::seconds(mediaWindowSeconds);
                            const auto captureWorker = [&]()
                            {
                                if (gpuCapture) return;
                                SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
                                std::printf("{\"capture_per_monitor_dpi\":%s}\n",
                                    GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext()) ==
                                        DPI_AWARENESS_PER_MONITOR_AWARE ? "true" : "false");
                                const auto frameBudget =
                                    std::chrono::microseconds(1000000 / liveFps);
                                while (!captureStop.load(std::memory_order_relaxed) &&
                                    std::chrono::steady_clock::now() < liveDeadline)
                                {
                                    const auto frameStarted = std::chrono::steady_clock::now();
                                    const LONGLONG captureHns = 10000LL +
                                        std::chrono::duration_cast<std::chrono::nanoseconds>(
                                            frameStarted - liveStart).count() / 100;
                                    // Reserve the timestamp before FFmpeg can produce output.
                                    // Skip capture under load instead of discarding timestamps
                                    // for encoded frames that still have to be sent.
                                    if (!syntheticSource)
                                    {
                                        std::unique_lock<std::mutex> lock(pendingMutex);
                                        if (pendingCaptureHns.size() >= 8)
                                        {
                                            lock.unlock();
                                            Sleep(1);
                                            continue;
                                        }
                                        pendingCaptureHns.push_back(captureHns);
                                    }
                                    const HRESULT hr = liveFfmpegEncoder->CaptureAndSubmit();
                                    const auto captureDone = std::chrono::steady_clock::now();
                                    if (FAILED(hr))
                                    {
                                        if (captureStop.load(std::memory_order_acquire)) break;
                                        captureHr = hr;
                                        captureFailed.store(true, std::memory_order_release);
                                        break;
                                    }
                                    captureUs.fetch_add(static_cast<unsigned long long>(
                                        std::chrono::duration_cast<std::chrono::microseconds>(
                                            captureDone - frameStarted).count()),
                                        std::memory_order_relaxed);
                                    captureFrames.fetch_add(1, std::memory_order_relaxed);
                                    captureTotal.fetch_add(1, std::memory_order_relaxed);
                                    const auto elapsed = captureDone - frameStarted;
                                    if (elapsed < frameBudget)
                                        OpenSidecar::WaitForMediaInterval(
                                            std::chrono::duration_cast<std::chrono::microseconds>(
                                                frameBudget - elapsed));
                                }
                            };
                            std::thread captureThread(captureWorker);
                            const auto stopCapture = [&]()
                            {
                                captureStop.store(true, std::memory_order_release);
                                if (captureThread.joinable())
                                {
                                    // Cancel a blocked GDI pipe write if the encoder stopped reading.
                                    CancelSynchronousIo(captureThread.native_handle());
                                    captureThread.join();
                                }
                            };
                            auto lastLiveReport =
                                liveStart - std::chrono::seconds(rtcpIntervalSeconds);
                            auto lastLiveTick = liveStart - std::chrono::seconds(1);
                            auto nextLayoutCheck = liveStart;
                            auto lastEncoded = liveStart;
                            LONGLONG gpuBaseHns = 0, lastPictureHns = 0;
                            unsigned long long gpuBaseCount = 0;
                            unsigned retries = 0;
                            bool forceGdi = false;
                            ULONGLONG tickSendUs = 0;
                            UINT tickFrameCount = 0;
                            UINT tickSkipped = 0;
                            UINT tickRetained = 0;
                            LONGLONG previousSendUs = 0;
                            std::vector<double> tickFrameGapsMs;
                            std::vector<double> tickFrameAgesMs;
                            bool firstAuReported = false;
                            LONGLONG previousSendHns = -1;
                            const auto percentile95 = [](std::vector<double>& values) -> double
                            {
                                if (values.empty()) return 0.0;
                                std::sort(values.begin(), values.end());
                                size_t index = (values.size() * 95 + 99) / 100;
                                if (index > 0) --index;
                                if (index >= values.size()) index = values.size() - 1;
                                return values[index];
                            };
                            for (;;)
                            {
                                const auto loopNow = std::chrono::steady_clock::now();
                                if (loopNow >= liveDeadline || endMedia()) break;
                                const bool failed = captureFailed.load(std::memory_order_acquire) ||
                                    !liveFfmpegEncoder->Running() || loopNow - lastEncoded > std::chrono::seconds(3);
                                if (syntheticSource && failed) { encFrameHr = E_FAIL; break; }
                                if (!syntheticSource && (loopNow >= nextLayoutCheck || (failed && !transition.Pending)))
                                {
                                    nextLayoutCheck = loopNow + std::chrono::milliseconds(150);
                                    const auto layout = OpenSidecar::LiveDisplayLayout::Read();
                                    using Action = OpenSidecar::CaptureTransition::Action;
                                    const auto action = transition.Observe(layout, GetTickCount64(), failed);
                                    if (action == Action::Pause)
                                    {
                                        displayGeneration.fetch_add(1, std::memory_order_release);
                                        stopCapture();
                                        liveFfmpegEncoder->End();
                                        pendingCaptureHns.clear();
                                        aus.clear();
                                        forceGdi = failed && gpuCapture;
                                        std::printf("{\"capture_paused\":true,\"failed\":%s}\n",
                                            failed ? "true" : "false");
                                    }
                                    if (action == Action::Restart)
                                    {
                                        if (++retries > 3) { encFrameHr = E_FAIL; break; }
                                        const HRESULT reopen = beginCapture(!forceGdi);
                                        if (FAILED(reopen))
                                        {
                                            transition.Pending = true;
                                            transition.LastChange = GetTickCount64();
                                            forceGdi = true;
                                            continue;
                                        }
                                        gpuCapture = liveFfmpegEncoder->GpuCapture();
                                        gpuBaseCount = captureTotal.load();
                                        lastEncoded = std::chrono::steady_clock::now();
                                        gpuBaseHns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                            lastEncoded - liveStart).count() / 100;
                                        captureHr = S_OK;
                                        captureFailed.store(false);
                                        captureStop.store(false);
                                        firstAuReported = false;
                                        captureThread = std::thread(captureWorker);
                                        displayGeneration.fetch_add(1, std::memory_order_release);
                                        std::printf("{\"capture_restarted\":true,\"gpu\":%s,\"selected\":%s}\n",
                                            gpuCapture ? "true" : "false", layout.Selected ? "true" : "false");
                                    }
                                }
                                if (transition.Pending)
                                {
                                    Sleep(10);
                                    continue;
                                }
                                aus.clear();
                                liveFfmpegEncoder->Drain(aus, std::chrono::milliseconds(10));
                                if (!aus.empty())
                                {
                                    retries = 0;
                                    lastEncoded = std::chrono::steady_clock::now();
                                    if (gpuCapture) captureTotal.store(gpuBaseCount + aus.back().Sequence + 1);
                                }
                                // Only bypass queued pictures when the newest one
                                // can refresh the decoder independently. Keep startup headers.
                                size_t skip = 0;
                                if (firstAuReported && !syntheticSource && liveGop == 1 && aus.size() > 1)
                                {
                                    const auto& data = aus.back().Data;
                                    for (size_t i = 3; i < data.size(); ++i)
                                    {
                                        if (data[i-3] == 0 && data[i-2] == 0 && data[i-1] == 1 &&
                                            (data[i] & 31) == 5)
                                        {
                                            skip = aus.size() - 1;
                                            break;
                                        }
                                    }
                                }
                                for (const auto& au : aus)
                                {
                                    LONGLONG timeHns = 0;
                                    const auto sentAt = std::chrono::steady_clock::now();
                                    if (gpuCapture)
                                    {
                                        // GPU capture runs on FFmpeg's CFR timeline. Keep
                                        // timestamp gaps for skipped frames and USB bursts.
                                        timeHns = gpuBaseHns + 10000LL + au.Sequence * 10000000LL / liveFps;
                                    }
                                    else
                                    {
                                        std::lock_guard<std::mutex> lock(pendingMutex);
                                        if (!pendingCaptureHns.empty())
                                        {
                                            timeHns = pendingCaptureHns.front();
                                            pendingCaptureHns.pop_front();
                                        }
                                        else
                                        {
                                            timeHns = 10000LL +
                                                std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                    sentAt - liveStart).count() / 100;
                                        }
                                    }
                                    const LONGLONG sentHns = 10000LL +
                                        std::chrono::duration_cast<std::chrono::nanoseconds>(
                                            sentAt - liveStart).count() / 100;
                                    // Keep a fresh pair only when recent send cost fits both
                                    // pictures in a frame period. Never catch up a deep queue.
                                    if (skip > 0)
                                    {
                                        --skip;
                                        // GPU timestamps begin at sequence zero, independent of
                                        // FFmpeg startup and CFR drift. Use the actual enqueue
                                        // time for backlog decisions, keeping RTP time unchanged.
                                        const bool fresh = gpuCapture
                                            ? sentAt - au.ReadyAt <= std::chrono::microseconds(1000000 / liveFps)
                                            : sentHns >= timeHns && sentHns - timeHns <= 30000000LL / liveFps;
                                        const bool canSendPair = aus.size() == 2 && fresh &&
                                            previousSendUs > 0 && previousSendUs <= 500000LL / liveFps;
                                        if (!canSendPair)
                                        {
                                            ++tickSkipped;
                                            continue;
                                        }
                                        ++tickRetained;
                                    }
                                    if (previousSendHns >= 0)
                                        tickFrameGapsMs.push_back(static_cast<double>(
                                            sentHns - previousSendHns) / 10000.0);
                                    previousSendHns = sentHns;
                                    // For GPU capture only the post-encode queue age is observable.
                                    tickFrameAgesMs.push_back(gpuCapture
                                        ? std::chrono::duration<double, std::milli>(sentAt - au.ReadyAt).count()
                                        : static_cast<double>(sentHns - timeHns) / 10000.0);
                                    // A new FFmpeg process starts at sequence zero. The same
                                    // RTP session and decoder continue through the transition.
                                    timeHns = OpenSidecar::NextCaptureTime(timeHns, lastPictureHns);
                                    lastPictureHns = timeHns;
                                    const HRESULT sendHr = avcSession.SendAccessUnit(
                                        au.Data.data(), au.Data.size(), timeHns);
                                    if (FAILED(sendHr)) { encFrameHr = sendHr; break; }
                                    ++replayFrames;
                                    ++tickFrameCount;
                                    if (!firstAuReported)
                                    {
                                        firstAuReported = true;
                                        std::printf("{\"first_avc_au\":true,\"t_ms\":%llu}\n",
                                            static_cast<unsigned long long>(
                                                GetTickCount64() - processStartMs));
                                    }
                                    previousSendUs = std::chrono::duration_cast<std::chrono::microseconds>(
                                        std::chrono::steady_clock::now() - sentAt).count();
                                    tickSendUs += static_cast<ULONGLONG>(previousSendUs);
                                }
                                if (FAILED(encFrameHr)) break;
                                // Report at wall-clock time on the same
                                // 100 ns timeline the access units use.
                                const auto now = std::chrono::steady_clock::now();
                                const LONGLONG reportHns = 10000LL +
                                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        now - liveStart).count() / 100;
                                sendRtcpIfDue(lastLiveReport, reportHns);
                                if (now - lastLiveTick >= std::chrono::seconds(1))
                                {
                                    lastLiveTick = now;
                                    const auto* mediaStats = avcSession.Stats();
                                    const auto inbound = controlChannel.Snapshot();
                                    const auto organicCapUs = captureUs.exchange(0, std::memory_order_relaxed);
                                    const auto pipeUs = liveFfmpegEncoder->TakePipeWriteUs();
                                    const auto batches = avcSession.TakeBatchTiming();
                                    const auto organicCapFrames = captureFrames.exchange(0, std::memory_order_relaxed);
                                    const double gapP95Ms = percentile95(tickFrameGapsMs);
                                    // percentile95 sorts the samples in place.
                                    const double gapMaxMs = tickFrameGapsMs.empty() ? 0.0 : tickFrameGapsMs.back();
                                    const auto longGaps = static_cast<unsigned>(
                                        std::count_if(tickFrameGapsMs.begin(), tickFrameGapsMs.end(),
                                            [liveFps](double gap) { return gap >= 2000.0 / liveFps; }));
                                    const double ageP95Ms = percentile95(tickFrameAgesMs);
                                    const double ageMaxMs = tickFrameAgesMs.empty()
                                        ? 0.0
                                        : *std::max_element(
                                            tickFrameAgesMs.begin(), tickFrameAgesMs.end());
                                    std::printf("{\"avc_tick\":true,\"elapsed_ms\":%llu,"
                                        "\"frames\":%llu,\"aus\":%zu,\"rtp\":%llu,\"rtcp\":%llu,"
                                        "\"srtcp_index\":%lu,\"octets\":%llu,"
                                        "\"in_transfers\":%llu,\"in_tcp\":%llu,\"in_udp\":%llu,"
                                        "\"in_other\":%llu,\"in_tcp_bytes\":%llu,"
                                        "\"skipped\":%u,\"retained\":%u,\"pipe_ms\":%.1f,\"cap_ms\":%.1f,\"send_ms\":%.1f,"
                                        "\"gap_p95_ms\":%.1f,\"gap_max_ms\":%.1f,\"long_gaps\":%u,"
                                        "\"age_p95_ms\":%.1f,\"age_max_ms\":%.1f,"
                                        "\"writes\":%u,\"write_total_ms\":%.2f,\"write_max_ms\":%.2f,"
                                        "\"waits\":%u,\"wait_total_ms\":%.2f,\"wait_max_ms\":%.2f,"
                                        "\"nd_replies\":%llu,\"pump\":%d}\n",
                                        static_cast<unsigned long long>(
                                            std::chrono::duration_cast<std::chrono::milliseconds>(
                                                now - liveStart).count()),
                                        captureTotal.load(std::memory_order_relaxed), replayFrames,
                                        static_cast<unsigned long long>(avcSession.PacketsWritten()),
                                        static_cast<unsigned long long>(avcSession.RtcpPacketsWritten()),
                                        static_cast<unsigned long>(avcSession.NextSrtcpIndex()),
                                        static_cast<unsigned long long>(mediaStats
                                            ? mediaStats->PayloadOctetsAcceptedBySink : 0),
                                        inbound.Transfers, inbound.TcpFrames, inbound.UdpFrames,
                                        inbound.OtherFrames, inbound.TcpPayloadBytes,
                                    tickSkipped, tickRetained,
                                    organicCapFrames ? static_cast<double>(pipeUs) / organicCapFrames / 1000.0 : 0.0,
                                        organicCapFrames
                                            ? static_cast<double>(organicCapUs) / organicCapFrames / 1000.0
                                            : 0.0,
                                        tickFrameCount
                                            ? static_cast<double>(tickSendUs) / tickFrameCount / 1000.0
                                            : 0.0,
                                        gapP95Ms, gapMaxMs, longGaps, ageP95Ms, ageMaxMs,
                                        batches.writes, batches.writeMs, batches.maxWriteMs,
                                        batches.waits, batches.waitMs, batches.maxWaitMs,
                                        neighborReplies.load(std::memory_order_relaxed) - setupNeighborReplies,
                                        controlPumpStatus.load(std::memory_order_relaxed));
                                    tickSendUs = 0;
                                    tickFrameCount = 0;
                                    tickSkipped = 0;
                                    tickRetained = 0;
                                    tickFrameGapsMs.clear();
                                    tickFrameAgesMs.clear();
                                }
                            }
                            stopCapture();
                            if (FAILED(captureHr)) encFrameHr = captureHr;
                            liveFfmpegEncoder->End();
                            usbVideoSent = avcSession.PacketsWritten() > 0;
                        }
                    }
                    else if (SUCCEEDED(avcInitHr))
                    {
                        OpenSidecar::LiveAvcConfig encCfg{};
                        encCfg.Width = relayReport.StartWidth ? static_cast<UINT>(relayReport.StartWidth) : 1280u;
                        encCfg.Height = relayReport.StartHeight ? static_cast<UINT>(relayReport.StartHeight) : 720u;
                        encCfg.FrameRateNum = 30;
                        encCfg.FrameRateDen = 1;
                        encCfg.Bitrate = 6000000;
                        encCfg.KeyFrameSpacing = 15;
                        // Slice budget per frame. The Microsoft H.264 MFT defaults
                        // to a fixed 10 slices per frame, but the iPad's
                        // VideoPacketBuffer accepts at most 8 slices ("Too many
                        // slices"). The live Mac reference sends exactly one slice
                        // per frame, so a ~6 KB budget (CODECAPI slice control in
                        // bits, applied before SetOutputType) matches it: the
                        // packetizer then fragments that slice into FU-B chains.
                        encCfg.MaxSliceBytes = 48000;
                        // Match the live Mac reference profile (avcC 0x64, High)
                        // and its POC mode: the MFT default emits
                        // pic_order_cnt_type 2 + CAVLC + 1 reference, while the
                        // Mac stream is pic_order_cnt_type 0 with B-frames.
                        encCfg.H264Profile = 100;
                        encCfg.BFrameCount = 2;
                        encCfg.CabacEnabled = true;
                        encInitHr = liveEncoder.Begin(encCfg,
                            [&](const uint8_t* annexB, size_t size, bool, LONGLONG timeHns) -> HRESULT
                            {
                                return avcSession.SendAccessUnit(annexB, size, timeHns);
                            });
                        std::printf("{\"slice_control_applied\":%s,\"max_slice_bytes\":%u}\n",
                            liveEncoder.SliceControlApplied() ? "true" : "false",
                            static_cast<unsigned>(encCfg.MaxSliceBytes));
                        if (SUCCEEDED(encInitHr))
                        {
                            std::vector<uint8_t> nv12(static_cast<size_t>(encCfg.Width) * encCfg.Height * 3 / 2, 128);
                            const size_t ySize = static_cast<size_t>(encCfg.Width) * encCfg.Height;
                            // Rich blue chroma background (U=192, V=96) so rendered video is unmistakably vivid.
                            for (size_t uv = ySize; uv + 1 < nv12.size(); uv += 2)
                            {
                                nv12[uv] = 192;
                                nv12[uv + 1] = 96;
                            }
                            const auto mftStart = std::chrono::steady_clock::now();
                            auto lastMftReport = mftStart - std::chrono::seconds(1);
                            for (UINT frameIdx = 0; frameIdx < 360; ++frameIdx)
                            {
                                if (endMedia()) break;
                                // Moving bright bar on dark-blue background so frame updates are unmistakable.
                                std::fill(nv12.begin(), nv12.begin() + ySize, uint8_t{ 32 });
                                const UINT barX = (frameIdx * 16) % encCfg.Width;
                                const UINT barW = 160;
                                const UINT barH = (encCfg.Height > 200) ? (encCfg.Height - 160) : encCfg.Height;
                                const UINT barY0 = (encCfg.Height - barH) / 2;
                                for (UINT y = barY0; y < barY0 + barH; ++y)
                                {
                                    uint8_t* row = nv12.data() + static_cast<size_t>(y) * encCfg.Width;
                                    for (UINT dx = 0; dx < barW; ++dx)
                                        row[(barX + dx) % encCfg.Width] = 235;
                                }
                                // Offset the presentation clock by one second so the
                                // first RTP timestamp is 90000 rather than 0. The
                                // live Mac stream never starts at 0, and the iPad
                                // logged the rejected sample as RTPTimestamp=0.
                                const LONGLONG ptsHns = 1000000LL +
                                    static_cast<LONGLONG>(frameIdx) * 333333LL;
                                encFrameHr = liveEncoder.EncodeNv12(nv12.data(), nv12.size(), ptsHns);
                                if (FAILED(encFrameHr))
                                    break;
                                const LONGLONG reportHns = 1000000LL +
                                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        std::chrono::steady_clock::now() - mftStart).count() / 100;
                                sendRtcpIfDue(lastMftReport, reportHns);
                                // Let the receiver build its decoder before the
                                // first slices arrive: the live Mac capture shows
                                // a burst of imgdescs and a gap before the first
                                // slice, and the iPad logs the decoder creation
                                // only after the first sample otherwise.
                                Sleep(frameIdx < 3 ? 200 : 20);
                            }
                            liveEncoder.End();
                            usbVideoSent = avcSession.PacketsWritten() > 0;
                        }
                    }
                    std::printf("{\"usb_avc_media_stream\":true,\"avc_session_hr\":\"0x%08lX\",\"encoder_hr\":\"0x%08lX\",\"encode_hr\":\"0x%08lX\",\"start_sent\":%s,\"replay_mode\":%s,\"replay_frames\":%zu,\"replay_access_units\":%zu,\"profile_applied\":%s,\"bframes_applied\":%s,\"cabac_applied\":%s,\"slice_control_applied\":%s,\"ans_w\":%llu,\"ans_h\":%llu,\"ans_scale\":%llu,\"enc_w\":%u,\"enc_h\":%u,\"frames_submitted\":%llu,\"access_units_emitted\":%llu,\"idr_frames\":%llu,\"sps_units\":%llu,\"pps_units\":%llu,\"rtp_packets_written\":%llu,\"rtcp_sender_reports\":%llu,\"srtcp_index\":%lu,\"rtp_payload_octets\":%llu,\"last_write_error\":%lu,\"video_sent\":%s}\n",
                        static_cast<unsigned long>(avcInitHr),
                        static_cast<unsigned long>(encInitHr),
                        static_cast<unsigned long>(encFrameHr),
                        relayReport.DisplayStartSent ? "true" : "false",
                        replayMode ? "true" : "false",
                        replayFrames,
                        replayAccessUnits,
                        liveEncoder.ProfileApplied() ? "true" : "false",
                        liveEncoder.BFrameApplied() ? "true" : "false",
                        liveEncoder.CabacApplied() ? "true" : "false",
                        liveEncoder.SliceControlApplied() ? "true" : "false",
                        static_cast<unsigned long long>(relayReport.AnswerWidth),
                        static_cast<unsigned long long>(relayReport.AnswerHeight),
                        static_cast<unsigned long long>(relayReport.AnswerScale),
                        static_cast<unsigned>(relayReport.StartWidth ? relayReport.StartWidth : 1280),
                        static_cast<unsigned>(relayReport.StartHeight ? relayReport.StartHeight : 720),
                        static_cast<unsigned long long>(liveEncoder.FramesSubmitted()),
                        static_cast<unsigned long long>(liveEncoder.AccessUnitsEmitted()),
                        static_cast<unsigned long long>(liveEncoder.IdRFramesEmitted()),
                        static_cast<unsigned long long>(liveEncoder.SpsUnitsEmitted()),
                        static_cast<unsigned long long>(liveEncoder.PpsUnitsEmitted()),
                        static_cast<unsigned long long>(avcSession.PacketsWritten()),
                        static_cast<unsigned long long>(avcSession.RtcpPacketsWritten()),
                        static_cast<unsigned long>(avcSession.NextSrtcpIndex()),
                        static_cast<unsigned long long>(avcSession.Stats()
                            ? avcSession.Stats()->PayloadOctetsAcceptedBySink : 0),
                        static_cast<unsigned long>(avcSession.LastWriteError()),
                        usbVideoSent ? "true" : "false");
                    mediaWindowFinished.store(true, std::memory_order_release);
                    controlPumpThread.join();
                    std::printf("{\"rdlink_control_pump\":true,\"status\":%u,\"win32\":%lu,"
                        "\"in_transfers\":%llu,\"out_ntbs\":%llu,\"rdlink_requests\":%llu,"
                        "\"rdlink_events\":%llu}\n",
                        static_cast<unsigned>(controlPump.Status),
                        static_cast<unsigned long>(controlPump.Win32Error),
                        static_cast<unsigned long long>(controlPump.InputTransferCount),
                        static_cast<unsigned long long>(controlPump.OutputNtbCount),
                        static_cast<unsigned long long>(controlPump.SessionAHandledRapportRequests),
                        static_cast<unsigned long long>(controlPump.SessionAHandledRapportEvents));
                }
                if (rdLinkHostAdvertise)
                {
                    const char* passiveTcpState = "none";
                    if (hostListener)
                    {
                        switch (hostListener->CurrentState())
                        {
                        case OpenSidecar::Ipv6TcpPassiveOpen::State::Listening: passiveTcpState = "listening"; break;
                        case OpenSidecar::Ipv6TcpPassiveOpen::State::SynAckPrepared: passiveTcpState = "syn_ack_prepared"; break;
                        case OpenSidecar::Ipv6TcpPassiveOpen::State::SynAckSent: passiveTcpState = "syn_ack_sent"; break;
                        case OpenSidecar::Ipv6TcpPassiveOpen::State::Established: passiveTcpState = "established"; break;
                        case OpenSidecar::Ipv6TcpPassiveOpen::State::Failed: passiveTcpState = "failed"; break;
                        }
                    }
                    std::printf("{\"post_relay_companion_host_adv\":true,\"announcements_sent\":%zu,\"mdns_replies_sent\":%zu,\"passive_tcp_state\":\"%s\",\"passive_tcp_accepted\":%s,\"passive_pairverify_verified\":%s,\"passive_request_count\":%zu,\"passive_event_count\":%zu,\"passive_system_info_replied\":%s,\"passive_session_start_replied\":%s}\n",
                        companionAnnouncementsSent, companionMdnsRepliesSent,
                        passiveTcpState,
                        companionPassiveTcpAccepted ? "true" : "false",
                        companionPassiveVerified ? "true" : "false",
                        companionPassiveRequestCount, companionPassiveEventCount,
                        companionPassiveSystemInfoReplied ? "true" : "false",
                        companionPassiveSessionStartReplied ? "true" : "false");
                }
                if (rdLinkRelayDisplay)
                    std::printf("{\"usb_relay_display_probe\":true,\"relay_open_sent\":%s,\"display_request_sent\":%s,\"ddisp_sent\":%s,\"display_accept_correlated\":%s,\"matching_relay_packets\":%llu,\"peer_closed\":%s,\"peer_error_present\":%s,\"peer_error_code\":%llu,\"init_profile_loaded\":%s,\"init_sent\":%s,\"init_packets_sent\":%zu,\"completed_transfer_groups\":%zu,\"last_xfer_type\":%u,\"last_xfer_items\":%zu,\"last_xfer_bytes\":%zu,\"last_avc_hr\":\"0x%08lX\",\"avc_answer_correlated\":%s,\"avc_answer_bytes\":%zu,\"relay_hr\":\"0x%08lX\",\"relay_phase\":%u,\"video_sent\":false}\n",
                        relayReport.RelayOpenSent ? "true" : "false",
                        relayReport.DisplayRequestSent ? "true" : "false",
                        relayReport.DdispSent ? "true" : "false",
                        relayReport.DisplayServiceAccepted ? "true" : "false",
                        static_cast<unsigned long long>(relayReport.MatchingRelayPackets),
                        relayReport.RelayPeerClosed ? "true" : "false",
                        relayReport.RelayPeerErrorPresent ? "true" : "false",
                        static_cast<unsigned long long>(relayReport.RelayPeerErrorCode),
                        autoDisplayInitLoaded ? "true" : "false",
                        relayReport.DisplayInitSent ? "true" : "false",
                        relayReport.DisplayInitPacketsSent,
                        relayReport.CompletedTransferGroups,
                        static_cast<unsigned>(relayReport.LastTransferInitialType),
                        relayReport.LastTransferItemCount,
                        relayReport.LastTransferFirstItemBytes,
                        static_cast<unsigned long>(relayReport.LastAvcAnswerHr),
                        relayReport.AvcAnswerCorrelated ? "true" : "false",
                        relayReport.AvcAnswerBytes,
                        static_cast<unsigned long>(relayReport.RelayHr),
                        static_cast<unsigned>(relayReport.RelayPhase));
                const bool response = (rdLinkRelayDisplay && relayReport.ResponseReceived) ||
                    rdLinkSession.CurrentState() == OpenSidecar::CompanionNcmDuplexPairVerify::State::RapportResponseReceived;
                const bool observationTransportOkay =
                    probe.Status == OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::TimedOut ||
                    probe.Status == OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Stopped;
                const auto pendingKind = [](const auto& flow) -> const char*
                {
                    using Flow = std::decay_t<decltype(flow)>;
                    const typename Flow::PendingRapportRequest* request = nullptr;
                    if (!flow.PeekPendingRapportRequest(request) || !request) return "none";
                    const auto& id = request->Envelope.RequestId;
                    if (id == "_streamStart") return "stream_start";
                    if (id == "_systemInfo") return "system_info";
                    if (id == "_sessionStart") return "session_start";
                    return "other";
                };
                std::printf("{\"rdlink_post_systeminfo_observation\":true,\"budget_expired\":%s,\"observation_transport_ok\":%s,\"rdlink_pending_requests\":%llu,\"companion_pending_requests\":%llu,\"rdlink_first_request_kind\":\"%s\",\"companion_first_request_kind\":\"%s\",\"rdlink_pending_events\":%llu,\"companion_pending_events\":%llu,\"requests_answered\":%s,\"requests_answered_count\":%zu,\"sidecar_admitted\":%s}\n",
                    probe.Status == OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::TimedOut ? "true" : "false",
                    observationTransportOkay ? "true" : "false",
                    static_cast<unsigned long long>(probe.SessionAPendingRapportRequests),
                    static_cast<unsigned long long>(probe.SessionBPendingRapportRequests),
                    pendingKind(rdLinkSession), pendingKind(session),
                    static_cast<unsigned long long>(probe.SessionAPendingRapportEvents),
                    static_cast<unsigned long long>(probe.SessionBPendingRapportEvents),
                    probe.SessionAHandledRapportRequests > 0 ? "true" : "false",
                    probe.SessionAHandledRapportRequests,
                    relayReport.AvcAnswerCorrelated ? "true" : "false");
                std::printf("{\"rdlink_inbound_streams\":true,\"hid_tcp_accepted\":%s,\"hid_msgs\":%zu,\"hid_read_failures\":%zu,\"udp_accepted\":%s,\"udp_local_port\":%u,\"udp_peer_port\":%u,\"other_request_ids\":\"%s\"}\n",
                    rdLinkHidRelayTcpAccepted ? "true" : "false",
                    rdLinkHidRelayMessagesReceived,
                    rdLinkHidRelayReadFailures,
                    (rdLinkUdpAcceptance && SUCCEEDED(rdLinkUdpAcceptance->Status)) ? "true" : "false",
                    static_cast<unsigned>(rdLinkUdpLocalPort),
                    static_cast<unsigned>((rdLinkUdpAcceptance && SUCCEEDED(rdLinkUdpAcceptance->Status)) ? rdLinkUdpAcceptance->Request.PeerPort : 0),
                    rdLinkOtherRequestIds.c_str());
                std::string unmatchedTermsJson = "[";
                bool firstUnmatchedTerm = true;
                for (size_t i = 0; i < OpenSidecar::RapportErrorTerms.size(); ++i)
                {
                    if (!(rdLinkSession.UnmatchedErrorTermMask() & (uint32_t{ 1 } << i))) continue;
                    const auto term = OpenSidecar::RapportErrorTerms[i];
                    if (!firstUnmatchedTerm) unmatchedTermsJson.push_back(',');
                    unmatchedTermsJson.push_back('"');
                    unmatchedTermsJson.append(term.data(), term.size());
                    unmatchedTermsJson.push_back('"');
                    firstUnmatchedTerm = false;
                }
                unmatchedTermsJson.push_back(']');
                std::printf("{\"rdlink_systeminfo_probe\":true,\"request_sent\":%s,\"response_received\":%s,\"identity_proof_sent\":false,\"frame_tag\":8,\"win32_error\":%lu,\"decode_stage\":\"%s\",\"rdlink_decrypted_frames\":%llu,\"peer_error_present\":%s,\"peer_error_code\":%llu,\"unmatched_responses\":%zu,\"last_unmatched_xid\":%u,\"unmatched_error_present\":%s,\"unmatched_error_code\":%llu,\"unmatched_error_terms\":%s,\"continuity_display_launch_verified\":false,\"video_verified\":false}\n",
                    probe.InitialApplicationOutputSent ? "true" : "false", response ? "true" : "false",
                    static_cast<unsigned long>(probe.Win32Error), rdLinkSession.RapportDecodeStage(),
                    static_cast<unsigned long long>(rdLinkSession.RapportDecryptedFrameCount()),
                    rdLinkSession.RapportErrorCodePresent() ? "true" : "false",
                    static_cast<unsigned long long>(rdLinkSession.RapportErrorCode()),
                    rdLinkSession.UnmatchedRapportResponseCount(),
                    rdLinkSession.LastUnmatchedResponseXid(),
                    rdLinkSession.UnmatchedErrorCodePresent() ? "true" : "false",
                    static_cast<unsigned long long>(rdLinkSession.UnmatchedErrorCode()),
                    unmatchedTermsJson.c_str());
                SecureZeroMemory(computerName, sizeof(computerName));
                rdLinkSession.Cancel(); session.Cancel();
                return response && observationTransportOkay &&
                    (!rdLinkRelayDisplay || relayReport.DisplayServiceAccepted) ? 0 : 5;
            }
            bool rdLinkStreamStartValid = false;
            bool rdLinkMediaRouteValid = false;
            DWORD rdLinkStreamStartError = ERROR_SUCCESS;
            uint16_t rdLinkMediaLocalPort = 0;
            uint32_t rdLinkStreamStartXid = 0;
            HRESULT rdLinkMediaRuntimeHr = S_FALSE;
            bool rdLinkMediaRuntimeReady = false;
            OpenSidecar::NativeSidecarAvcIpcPumpStats rdLinkMediaStats{};
            OpenSidecar::NativeNcmEstablishedSessionPumpReport rdLinkControlPump{};
            bool rdLinkControlPumpStarted = false;
            if (rdLinkStreamStart && rdLinkAuthenticated)
            {
                uint8_t portBytes[2]{};
                if (BCryptGenRandom(nullptr, portBytes, sizeof(portBytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                {
                    rdLinkStreamStartError = ERROR_GEN_FAILURE;
                }
                else
                {
                    rdLinkMediaLocalPort = static_cast<uint16_t>(49152u +
                        (((static_cast<uint16_t>(portBytes[0]) << 8) | portBytes[1]) & 0x3FFFu));
                    const std::string localAddress = FormatDnsSdAddress(report.LocalAddress, 16);
                    OpenSidecar::UdpNwPathStreamStart request{};
                    request.StreamId = nwPathStreamProfile.StreamId;
                    request.LocalPort = rdLinkMediaLocalPort;
                    request.StreamFlags = nwPathStreamProfile.StreamFlags;
                    request.TrafficFlags = nwPathStreamProfile.TrafficFlags;
                    request.LocalAddress = localAddress;
                    request.LocalMacAddress = report.LocalMac.data();
                    request.LocalMacAddressSize = report.LocalMac.size();
                    if (nwPathStreamProfile.ServiceType)
                        request.ServiceType = *nwPathStreamProfile.ServiceType;
                    auto streamStart = OpenSidecar::RunNativeUdpNwPathStreamStartAlongside(
                        channel, session, rdLinkSession, request, false, 0x0C, budgetMs);
                    rdLinkStreamStartXid = streamStart.Request.Xid;
                    rdLinkStreamStartValid = streamStart.IsComplete();
                    rdLinkStreamStartError = streamStart.Request.Win32Error;
                    if (rdLinkStreamStartValid)
                    {
                        OpenSidecar::NcmIpv6UdpRtpConfig mediaTransport{};
                        const bool peerEndpointMatches =
                            streamStart.Response.AddressBytes == report.RdLinkPeerAddress &&
                            (!streamStart.Response.MacAddress ||
                                *streamStart.Response.MacAddress == report.RdLinkPeerMac);
                        rdLinkMediaRouteValid = peerEndpointMatches && SUCCEEDED(
                            OpenSidecar::BuildSidecarMediaNcmConfig(
                                streamStart.Response, rdLinkMediaLocalPort,
                                report.LocalMac, report.LocalAddress,
                                report.RdLinkPeerMac, channel.OutputLimits(), mediaTransport));

                        if (rdLinkMediaRuntimeRequested && rdLinkMediaRouteValid)
                        {
                            uint8_t mediaRandom[6]{};
                            OpenSidecar::NativeSidecarAvcRuntime mediaRuntime;
                            OpenSidecar::H264RtpPacketizerConfig packetizer{};
                            packetizer.PayloadType = *nwPathStreamProfile.RtpPayloadType;
                            packetizer.MaxPacketSize = *nwPathStreamProfile.RtpMaxPacketSize;
                            // Sidecar AVConference clocks video at 24 kHz.
                            packetizer.RtpClockRateHz = 24000;
                            if (BCryptGenRandom(nullptr, mediaRandom, sizeof(mediaRandom),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0)
                            {
                                packetizer.Ssrc =
                                    (static_cast<uint32_t>(mediaRandom[0]) << 24) |
                                    (static_cast<uint32_t>(mediaRandom[1]) << 16) |
                                    (static_cast<uint32_t>(mediaRandom[2]) << 8) |
                                    static_cast<uint32_t>(mediaRandom[3]);
                                packetizer.InitialSequence =
                                    static_cast<uint16_t>((static_cast<uint16_t>(mediaRandom[4]) << 8) |
                                        mediaRandom[5]);
                                const uint16_t nextNtbSequence = static_cast<uint16_t>(
                                    report.OutputNtbCount + authentication.OutputNtbCount +
                                    rdLinkOpen.OutputNtbCount +
                                    rdLinkAuthentication.OutputNtbCount +
                                    streamStart.Request.OutputNtbCount);
                                rdLinkMediaRuntimeHr = mediaRuntime.InitializeFromAuthenticatedRouteWithCallerSuppliedSessionId(
                                    streamStart, mediaSessionId, packetizer, 12,
                                    rdLinkMediaLocalPort, report.LocalMac,
                                    report.LocalAddress, report.RdLinkPeerMac,
                                    channel.OutputLimits(), nextNtbSequence,
                                    OpenSidecar::NcmBulkChannel::WriteNtbCallback,
                                    static_cast<OpenSidecar::NcmBulkChannel*>(&channel));
                                SecureZeroMemory(mediaRandom, sizeof(mediaRandom));
                                if (SUCCEEDED(rdLinkMediaRuntimeHr))
                                {
                                    rdLinkMediaRuntimeReady = true;
                                    std::wprintf(L"{\"media_runtime_ready\":true,\"authenticated_rdlink\":true,\"peer_route_matched\":true,\"diagnostic_media_uuid_unverified\":true,\"sidecar_admitted\":false,\"video_verified\":false}\n");
                                    std::atomic<bool> bridgeFinished{ false };
                                    std::thread mediaBridgeThread([&]()
                                    {
                                        rdLinkMediaRuntimeHr = mediaRuntime.RunInputBridge(
                                            &rdLinkMediaStats);
                                        bridgeFinished.store(true, std::memory_order_release);
                                    });
                                    rdLinkControlPumpStarted = true;
                                    rdLinkControlPump =
                                        OpenSidecar::RunNativeNcmEstablishedSessionPump(
                                            channel, session, rdLinkSession, bridgeFinished,
                                            budgetMs);
                                    if (!bridgeFinished.load(std::memory_order_acquire))
                                    {
                                        (void)mediaRuntime.RequestInputBridgeStop();
                                        const HANDLE worker = mediaBridgeThread.native_handle();
                                        // ConnectNamedPipe and the pipe reader use synchronous I/O.
                                        // Keep cancelling until the bridge thread exits so a
                                        // cancellation between pipe operations cannot strand join.
                                        while (WaitForSingleObject(worker, 100) == WAIT_TIMEOUT)
                                            (void)CancelSynchronousIo(worker);
                                    }
                                    mediaBridgeThread.join();
                                    if (rdLinkControlPump.Status !=
                                            OpenSidecar::NativeNcmEstablishedSessionPumpReport::Result::Stopped &&
                                        SUCCEEDED(rdLinkMediaRuntimeHr))
                                    {
                                        rdLinkMediaRuntimeHr = rdLinkControlPump.Win32Error
                                            ? HRESULT_FROM_WIN32(rdLinkControlPump.Win32Error)
                                            : E_FAIL;
                                    }
                                }
                            }
                            else
                            {
                                SecureZeroMemory(mediaRandom, sizeof(mediaRandom));
                                rdLinkMediaRuntimeHr = HRESULT_FROM_WIN32(ERROR_GEN_FAILURE);
                            }
                            std::wprintf(L"{\"media_bridge_hresult\":0x%08lX,\"access_units_sent\":%llu,\"bytes_sent\":%llu,\"control_pump_started\":%s,\"control_pump_status\":%u,\"control_pump_error\":%lu,\"control_input_transfers\":%llu,\"control_output_ntbs\":%llu,\"sidecar_admitted\":false,\"video_verified\":false}\n",
                                static_cast<unsigned long>(rdLinkMediaRuntimeHr),
                                static_cast<unsigned long long>(rdLinkMediaStats.AccessUnitsSent),
                                static_cast<unsigned long long>(rdLinkMediaStats.BytesSent),
                                rdLinkControlPumpStarted ? L"true" : L"false",
                                static_cast<unsigned>(rdLinkControlPump.Status),
                                static_cast<unsigned long>(rdLinkControlPump.Win32Error),
                                static_cast<unsigned long long>(rdLinkControlPump.InputTransferCount),
                                static_cast<unsigned long long>(rdLinkControlPump.OutputNtbCount));
                            mediaSessionId.Clear();
                        }
                        else if (rdLinkMediaRuntimeRequested)
                        {
                            rdLinkMediaRuntimeHr = E_ACCESSDENIED;
                        }
                    }
                    SecureZeroMemory(streamStart.Response.StreamKey.data(),
                        streamStart.Response.StreamKey.size());
                }
                std::wprintf(L"{\"rdlink_streamstart\":\"%s\",\"xid\":%lu,\"win32_error\":%lu,\"local_port\":%u,\"media_route_valid\":%s,\"diagnostic_media_uuid_unverified\":%s,\"media_runtime_ready\":%s,\"media_bridge_hresult\":0x%08lX,\"access_units_sent\":%llu,\"media_packets_verified\":false,\"sidecar_admitted\":false,\"video_verified\":false,\"companion_flow_pumped_during_streamstart\":true}\n",
                    rdLinkStreamStartValid ? L"valid" : L"failed",
                    static_cast<unsigned long>(rdLinkStreamStartXid),
                    static_cast<unsigned long>(rdLinkStreamStartError),
                    static_cast<unsigned>(rdLinkMediaLocalPort),
                    rdLinkMediaRouteValid ? L"true" : L"false",
                    rdLinkMediaRuntimeRequested ? L"true" : L"false",
                    rdLinkMediaRuntimeReady ? L"true" : L"false",
                    static_cast<unsigned long>(rdLinkMediaRuntimeHr),
                    static_cast<unsigned long long>(rdLinkMediaStats.AccessUnitsSent));
            }
            rdLinkSession.Cancel();
            session.Cancel();
            return OpenSidecar::IsNativeRdLinkRunSuccessful(
                rdLinkAuthenticated, rdLinkStreamStart, rdLinkStreamStartValid,
                rdLinkMediaRouteValid, rdLinkMediaRuntimeRequested,
                rdLinkMediaRuntimeReady, SUCCEEDED(rdLinkMediaRuntimeHr)) ? 0 : 5;
        }
        session.Cancel();
        return authenticated ? 0 : 5;
    }
    if (verifyCommand)
    {
        std::wprintf(L"{\"companion_auth\":\"not_started\",\"usb_target_matches\":true,\"credential_loaded\":true,\"m1_sent\":false,\"transport_result\":\"%s\"}\n",
            ResultName(report.Status));
        return 5;
    }
    return completed && (report.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::CompanionTcpConnected ||
        report.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::CandidatesFound ||
        report.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::NeighborResolved ||
        report.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved ||
        report.Status == OpenSidecar::NativeNcmDiscoveryReport::Result::RemoteDisplayNeighborResolved) ? 0 : 1;
}
