#include "../OpenSidecarEncoder/NativeUsbNcmNetworkAttachment.h"
#include "../OpenSidecarEncoder/NativeInboxNcmVerification.h"
#include "../OpenSidecarEncoder/NativeCompanionOperatorPassword.h"
#include "../OpenSidecarEncoder/NativeCompanionSocketEnrollment.h"
#include "../OpenSidecarEncoder/NativeSidecarApplicationSessionHost.h"
#include "../OpenSidecarEncoder/NativeSidecarPnpReadiness.h"
#include "../OpenSidecarEncoder/NativeSidecarHostConfig.h"
#include "../OpenSidecarEncoder/NativeRdLinkDnsSdBrowser.h"

#include <cmath>
#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <cstdint>
#include <string>
#include <vector>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/base.h>

namespace
{
    HANDLE g_stopEvent = nullptr;

    BOOL WINAPI ConsoleHandler(DWORD control)
    {
        if (control != CTRL_C_EVENT && control != CTRL_BREAK_EVENT) return FALSE;
        if (g_stopEvent) SetEvent(g_stopEvent);
        return TRUE;
    }

    const wchar_t* StateName(OpenSidecar::NativeSidecarApplicationSessionState state) noexcept
    {
        using State = OpenSidecar::NativeSidecarApplicationSessionState;
        switch (state)
        {
        case State::WaitingForAttachment: return L"waiting_for_attachment";
        case State::Preflighting: return L"preflighting";
        case State::RouteReady: return L"route_ready";
        case State::AwaitingSenderIdentityEvidence: return L"awaiting_sender_identity_evidence";
        case State::RelayOpenSent: return L"relay_open_sent";
        case State::DisplayServicePending: return L"display_service_pending";
        case State::DisplayServiceAccepted: return L"display_service_request_accepted";
        case State::Pumping: return L"pumping";
        case State::Cancelled: return L"cancelled";
        case State::Failed: return L"failed";
        case State::Stopped: return L"stopped";
        default: return L"unknown";
        }
    }

    const char* TransportReadinessStage(
        const OpenSidecar::NativeSidecarPnpReadinessSnapshot& pnp) noexcept
    {
        using RegistryState =
            OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState;
        if (FAILED(pnp.EnumerationResult) ||
            pnp.DeviceInstanceReadFailureCount != 0 ||
            pnp.AppleParentReadFailureCount != 0)
            return "waiting_for_pnp_inventory";
        if (pnp.NcmParentCorrelationUnknownCount != 0)
            return "waiting_for_ncm_parent_correlation";
        if (pnp.AppleUsbDeviceCount == 0)
            return "waiting_for_apple_usb_attachment";
        if (pnp.AppleUsbDeviceCount != 1)
            return "waiting_for_unique_apple_usb_attachment";
        if (FAILED(pnp.BoundInterfaceResult))
            return "waiting_for_winusb_ncm_inventory";
        if (!pnp.PnpInventoryComplete)
            return "waiting_for_pnp_inventory";
        if (pnp.ActiveConfigurationState != RegistryState::Present)
            return "waiting_for_usb_configuration_state";
        if (pnp.ActiveConfigurationValue != 5)
            return "waiting_for_ncm_mode_configuration";
        if (!pnp.UsbNcmInventoryComplete &&
            pnp.BoundNcmInterfaceCount == 0)
            return "waiting_for_usbncm_service_inventory";
        if (pnp.UsbNcmInventoryComplete &&
            pnp.UsbNcmAppleParentMatchedDevnodeCount != 0 &&
            pnp.BoundNcmInterfaceCount == 0)
            return "waiting_for_inbox_usbncm_network_backend";
        if (pnp.NcmParentPairCount == 0)
            return "waiting_for_ncm_function_children";
        if (pnp.HealthyNcmParentPairCount == 0)
            return "waiting_for_healthy_ncm_function_children";
        if (pnp.BoundNcmInterfaceCount == 0)
            return "waiting_for_winusb_ncm_binding";
        // PnP MI_04/MI_05 and registered WinUSB paths are only aggregate
        // readiness. Production discovery still requires the active-config
        // CDC Union map and an exact same-parent control/data path join.
        return "waiting_for_cdc_union_function_validation";
    }

    const char* CandidateJoinStatusName(
        OpenSidecar::WinUsbNcmCandidateJoinStatus status) noexcept
    {
        using JoinStatus = OpenSidecar::WinUsbNcmCandidateJoinStatus;
        switch (status)
        {
        case JoinStatus::NoFunctionPathMatch: return "no_function_path_match";
        case JoinStatus::IncompletePathMatch: return "incomplete_path_match";
        case JoinStatus::AmbiguousPathMatch: return "ambiguous_path_match";
        case JoinStatus::DescriptorInterfaceOverlap: return "descriptor_interface_overlap";
        case JoinStatus::ExactlyOnePathPerInterface: return "exactly_one_path_per_interface";
        default: return "unknown";
        }
    }

    const wchar_t* CandidateJoinStatusNameWide(
        OpenSidecar::WinUsbNcmCandidateJoinStatus status) noexcept
    {
        using JoinStatus = OpenSidecar::WinUsbNcmCandidateJoinStatus;
        switch (status)
        {
        case JoinStatus::NoFunctionPathMatch: return L"no_function_path_match";
        case JoinStatus::IncompletePathMatch: return L"incomplete_path_match";
        case JoinStatus::AmbiguousPathMatch: return L"ambiguous_path_match";
        case JoinStatus::DescriptorInterfaceOverlap: return L"descriptor_interface_overlap";
        case JoinStatus::ExactlyOnePathPerInterface: return L"exactly_one_path_per_interface";
        default: return L"unknown";
        }
    }

    DWORD RunReadOnlyNcmCandidateInventory() noexcept
    {
        OpenSidecar::NativeSidecarDeviceHost::ReadOnlyCandidateInventory inventory{};
        const HRESULT result =
            OpenSidecar::NativeSidecarDeviceHost::QueryReadOnlyCandidateInventory(inventory);
        const DWORD error = FAILED(result)
            ? (HRESULT_FACILITY(result) == FACILITY_WIN32
                ? HRESULT_CODE(result) : ERROR_GEN_FAILURE)
            : ERROR_SUCCESS;
        std::printf(
            "{\"mode\":\"read_only_ncm_candidate_inventory\","
            "\"scope\":\"registered_winusb_ncm_guid_paths_only\","
            "\"ncm_guid_path_inventory_complete\":%s,"
            "\"descriptor_inventory_attempted\":%s,"
            "\"descriptor_inventory_complete\":%s,"
            "\"registered_ncm_apple_parent_count\":%lu,"
            "\"parent_mapping_ambiguous\":%s,"
            "\"descriptor_inventory_failure_count\":%lu,"
            "\"win32_error\":%lu,"
            "\"selection_attempted\":false,"
            "\"interface_path_opened\":false,"
            "\"functions\":[",
            inventory.NcmGuidPathInventoryComplete ? "true" : "false",
            inventory.DescriptorInventoryAttempted ? "true" : "false",
            inventory.DescriptorInventoryComplete ? "true" : "false",
            static_cast<unsigned long>(inventory.RegisteredNcmAppleParentCount),
            inventory.ParentMappingAmbiguous ? "true" : "false",
            static_cast<unsigned long>(inventory.DescriptorInventoryFailureCount),
            static_cast<unsigned long>(error));
        for (size_t index = 0; index < inventory.Functions.size(); ++index)
        {
            const auto& function = inventory.Functions[index];
            const auto& descriptor = function.DescriptorMetadata;
            std::printf(
                "%s{\"configuration_value\":%u,"
                "\"control_interface\":%u,\"data_interface\":%u,"
                "\"ncm_capabilities\":%u,\"ncm_version_bcd\":%u,"
                "\"ethernet_max_segment\":%u,"
                "\"control_path_match_count\":%lu,"
                "\"data_path_match_count\":%lu,\"join_status\":\"%s\"}",
                index == 0 ? "" : ",",
                static_cast<unsigned>(descriptor.configurationValue),
                static_cast<unsigned>(descriptor.controlInterfaceNumber),
                static_cast<unsigned>(descriptor.dataInterfaceNumber),
                static_cast<unsigned>(descriptor.ncmCapabilities),
                static_cast<unsigned>(descriptor.ncmVersion),
                static_cast<unsigned>(descriptor.ethernetMaxSegment),
                static_cast<unsigned long>(function.ControlPathMatchCount),
                static_cast<unsigned long>(function.DataPathMatchCount),
                CandidateJoinStatusName(function.JoinStatus));
        }
        std::printf("]}\n");
        std::fflush(stdout);
        return error;
    }

    bool LoadRouteProfile(const std::wstring& path,
        OpenSidecar::NativeSidecarRouteRequest& route, DWORD& error)
    {
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER length{};
        if (!GetFileInformationByHandle(file, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(file, &length) || length.QuadPart <= 0 || length.QuadPart > 4096)
        {
            CloseHandle(file); error = ERROR_INVALID_DATA; return false;
        }
        std::string bytes;
        try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
        catch (...) { CloseHandle(file); error = ERROR_NOT_ENOUGH_MEMORY; return false; }
        DWORD read = 0;
        const BOOL okay = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
        const DWORD readError = okay ? ERROR_SUCCESS : GetLastError();
        CloseHandle(file);
        if (!okay || read != bytes.size())
        { error = readError ? readError : ERROR_HANDLE_EOF; return false; }
        try
        {
            const auto object = winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(bytes));
            using winrt::Windows::Data::Json::JsonValueType;
            if (object.Size() < 4 || object.Size() > 5 || !object.HasKey(L"version") ||
                !object.HasKey(L"streamID") || !object.HasKey(L"streamFlags") ||
                !object.HasKey(L"trafficFlags") ||
                object.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                object.GetNamedNumber(L"version") != 1.0 ||
                object.GetNamedValue(L"streamID").ValueType() != JsonValueType::String ||
                object.GetNamedValue(L"streamFlags").ValueType() != JsonValueType::Number ||
                object.GetNamedValue(L"trafficFlags").ValueType() != JsonValueType::Number ||
                (object.Size() == 5 && (!object.HasKey(L"serviceType") ||
                    object.GetNamedValue(L"serviceType").ValueType() != JsonValueType::String)))
            { error = ERROR_INVALID_DATA; return false; }

            const auto flags = [&](const wchar_t* key, uint32_t& output)
            {
                const double value = object.GetNamedNumber(key);
                if (!std::isfinite(value) || std::floor(value) != value ||
                    value < 0 || value > static_cast<double>(UINT32_MAX)) return false;
                output = static_cast<uint32_t>(value);
                return true;
            };
            route = {};
            route.StreamId = winrt::to_string(object.GetNamedString(L"streamID"));
            if (route.StreamId.empty() || route.StreamId.size() > 128 ||
                std::any_of(route.StreamId.begin(), route.StreamId.end(),
                    [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; }) ||
                !flags(L"streamFlags", route.StreamFlags) ||
                !flags(L"trafficFlags", route.TrafficFlags))
            { error = ERROR_INVALID_DATA; return false; }
            if (object.HasKey(L"serviceType"))
            {
                route.ServiceType = winrt::to_string(object.GetNamedString(L"serviceType"));
                if (route.ServiceType->empty() || route.ServiceType->size() > 256 ||
                    std::any_of(route.ServiceType->begin(), route.ServiceType->end(),
                        [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; }))
                { error = ERROR_INVALID_DATA; return false; }
            }
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...) { error = ERROR_INVALID_DATA; return false; }
    }

    DWORD Run(OpenSidecar::NativeSidecarApplicationSessionOptions options)
    {
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop) return GetLastError() ? GetLastError() : ERROR_GEN_FAILURE;
        g_stopEvent = stop;
        if (!SetConsoleCtrlHandler(ConsoleHandler, TRUE))
        { DWORD e = GetLastError(); g_stopEvent = nullptr; CloseHandle(stop); return e; }
        OpenSidecar::NativeSidecarApplicationSessionHost host;
        const HRESULT result = host.Start(std::move(options));
        if (FAILED(result))
        {
            SetConsoleCtrlHandler(ConsoleHandler, FALSE); g_stopEvent = nullptr; CloseHandle(stop);
            return HRESULT_FACILITY(result) == FACILITY_WIN32 ? HRESULT_CODE(result) : ERROR_GEN_FAILURE;
        }
        std::wprintf(L"OpenSidecar session host started. Waiting for an already-bound Apple NCM attachment. This host does not request a USB mode change or select a whole-device USB configuration. It stops before Relay open until sender identity is observed; no Sidecar admission or media request is sent. Ctrl+C stops the host.\n");
        std::wstring previous;
        OpenSidecar::NativeSidecarPnpReadinessSnapshot pnp{};
        ULONGLONG nextPnpScan = 0;
        while (WaitForSingleObject(stop, 1000) == WAIT_TIMEOUT)
        {
            const ULONGLONG now = GetTickCount64();
            if (now >= nextPnpScan)
            {
                (void)OpenSidecar::QueryNativeSidecarPnpReadiness(pnp);
                nextPnpScan = now + 2500;
            }
            OpenSidecar::NativeSidecarApplicationSessionHost::Status status{};
            host.Query(status);
            std::wstring current;
            if (status.Sessions.empty())
            {
                const char* stage = TransportReadinessStage(pnp);
                while (*stage)
                    current.push_back(static_cast<wchar_t>(
                        static_cast<unsigned char>(*stage++)));
            }
            else
            {
                current = L"sessions:";
            }
            if (FAILED(pnp.EnumerationResult))
            {
                const DWORD error = HRESULT_FACILITY(pnp.EnumerationResult) == FACILITY_WIN32
                    ? HRESULT_CODE(pnp.EnumerationResult) : ERROR_GEN_FAILURE;
                wchar_t pnpError[80]{};
                swprintf_s(pnpError, L"\npnp_scan_error=%lu",
                    static_cast<unsigned long>(error));
                current += pnpError;
            }
            else
            {
                wchar_t readiness[512]{};
                swprintf_s(readiness,
                    L"\nusb_apple=%lu active_config_state=%lu active_config=%lu active_config_error=%lu ncm_mi04=%lu_present/%lu_ok/%lu_problem_unknown ncm_mi05=%lu_present/%lu_ok/%lu_problem_unknown ncm02_pairs=%lu/%lu_healthy ncm45_pairs=%lu/%lu_healthy parent_unknown=%lu pnp_id_read_failures=%lu winusb_ncm_interfaces=%lu usbncm_service_nodes=%lu usbncm_apple_parent_matches=%lu usbncm_parent_unknown=%lu usbncm_parent_ambiguous=%lu usbncm_healthy_parent_matches=%lu usbncm_problem_unknown=%lu usbncm_inventory_complete=%lu",
                    static_cast<unsigned long>(pnp.AppleUsbDeviceCount),
                    static_cast<unsigned long>(pnp.ActiveConfigurationState),
                    static_cast<unsigned long>(pnp.ActiveConfigurationValue),
                    static_cast<unsigned long>(pnp.ActiveConfigurationError),
                    static_cast<unsigned long>(pnp.Mi04PresentCount),
                    static_cast<unsigned long>(pnp.Mi04ProblemFreeCount),
                    static_cast<unsigned long>(pnp.Mi04ProblemUnknownCount),
                    static_cast<unsigned long>(pnp.Mi05PresentCount),
                    static_cast<unsigned long>(pnp.Mi05ProblemFreeCount),
                    static_cast<unsigned long>(pnp.Mi05ProblemUnknownCount),
                    static_cast<unsigned long>(pnp.Ncm02ParentPairCount),
                    static_cast<unsigned long>(pnp.HealthyNcm02ParentPairCount),
                    static_cast<unsigned long>(pnp.NcmParentPairCount),
                    static_cast<unsigned long>(pnp.HealthyNcmParentPairCount),
                    static_cast<unsigned long>(pnp.NcmParentCorrelationUnknownCount),
                    static_cast<unsigned long>(pnp.DeviceInstanceReadFailureCount),
                    static_cast<unsigned long>(pnp.BoundNcmInterfaceCount),
                    static_cast<unsigned long>(pnp.UsbNcmServiceDevnodeCount),
                    static_cast<unsigned long>(pnp.UsbNcmAppleParentMatchedDevnodeCount),
                    static_cast<unsigned long>(pnp.UsbNcmParentCorrelationUnknownCount),
                    static_cast<unsigned long>(pnp.UsbNcmAmbiguousParentMatchCount),
                    static_cast<unsigned long>(pnp.UsbNcmHealthyAppleParentMatchedDevnodeCount),
                    static_cast<unsigned long>(pnp.UsbNcmAppleParentMatchedProblemUnknownCount),
                    static_cast<unsigned long>(pnp.UsbNcmInventoryComplete ? 1u : 0u));
                current += readiness;
                if (FAILED(pnp.BoundInterfaceResult))
                {
                    const DWORD error = HRESULT_FACILITY(pnp.BoundInterfaceResult) == FACILITY_WIN32
                        ? HRESULT_CODE(pnp.BoundInterfaceResult) : ERROR_GEN_FAILURE;
                    wchar_t boundError[80]{};
                    swprintf_s(boundError, L" winusb_scan_error=%lu",
                        static_cast<unsigned long>(error));
                    current += boundError;
                }
            }
            {
                wchar_t inventoryLine[512]{};
                swprintf_s(inventoryLine,
                    L"\nncm_guid_path_inventory_complete=%ls registered_ncm_guid_apple_parents=%lu ncm_descriptor_inventory_attempted_parents=%lu ncm_descriptor_inventory_complete_parents=%lu ncm_descriptor_inventory_incomplete_parents=%lu ncm_candidate_functions=%zu candidate_inventory_selection_attempted=false",
                    status.RegisteredNcmGuidPathInventoryComplete ? L"true" : L"false",
                    static_cast<unsigned long>(
                        status.RegisteredNcmGuidAppleParentCount),
                    static_cast<unsigned long>(
                        status.CandidateInventoryAttemptedParentCount),
                    static_cast<unsigned long>(
                        status.CandidateInventoryCompleteParentCount),
                    static_cast<unsigned long>(
                        status.CandidateInventoryIncompleteParentCount),
                    status.CandidateFunctions.size());
                current += inventoryLine;
                for (const auto& function : status.CandidateFunctions)
                {
                    const auto& descriptor = function.DescriptorMetadata;
                    wchar_t candidateLine[320]{};
                    swprintf_s(candidateLine,
                        L"\nncm_candidate config=%u control_if=%u data_if=%u capabilities=0x%02x version_bcd=%04x max_segment=%u control_paths=%lu data_paths=%lu join=%ls",
                        static_cast<unsigned>(descriptor.configurationValue),
                        static_cast<unsigned>(descriptor.controlInterfaceNumber),
                        static_cast<unsigned>(descriptor.dataInterfaceNumber),
                        static_cast<unsigned>(descriptor.ncmCapabilities),
                        static_cast<unsigned>(descriptor.ncmVersion),
                        static_cast<unsigned>(descriptor.ethernetMaxSegment),
                        static_cast<unsigned long>(function.ControlPathMatchCount),
                        static_cast<unsigned long>(function.DataPathMatchCount),
                        CandidateJoinStatusNameWide(function.JoinStatus));
                    current += candidateLine;
                }
            }
            if (status.LastScanError != ERROR_SUCCESS)
            {
                wchar_t scanError[96]{};
                swprintf_s(scanError, L"\ninterface_scan_error=%lu",
                    static_cast<unsigned long>(status.LastScanError));
                current += scanError;
            }
            for (const auto& session : status.Sessions)
            {
                wchar_t line[768]{};
                swprintf_s(line, L" generation=%llu state=%ls next_gate=%ls error=%lu worker_stage=%ls worker_last_stage=%ls worker_error=%lu ncm_open_stage=%ls ncm_restore_result_known=%ls ncm_restore_error=%lu ncm_device_state_known=%ls ncm_device_state_may_have_changed=%ls ncm_function_validated_this_generation=%ls ncm_config=%u ncm_control_if=%u ncm_data_if=%u ncm_version_bcd=%04x ncm_capabilities=0x%02x ncm_max_segment=%u authenticated_route_ready=%ls route_stage=%ls route_busy=%ls route_step_ok=%ls route_step_win32_error=%lu relay_open_sent=%ls display_service_request_accepted=%ls admitted=false media=false",
                    static_cast<unsigned long long>(session.AttachmentGeneration), StateName(session.State),
                    OpenSidecar::NativeSidecarApplicationSessionGateName(session.NextGate),
                    static_cast<unsigned long>(session.Win32Error),
                    session.WorkerCurrentStage ? session.WorkerCurrentStage : L"Unknown",
                    session.WorkerLastStage ? session.WorkerLastStage : L"Unknown",
                    static_cast<unsigned long>(session.WorkerError),
                    session.NcmOpenFailureStage && *session.NcmOpenFailureStage
                        ? session.NcmOpenFailureStage : L"none",
                    session.NcmRestoreResultKnown ? L"true" : L"false",
                    static_cast<unsigned long>(session.NcmRestoreError),
                    session.NcmDeviceStateObservationValid ? L"true" : L"false",
                    session.NcmDeviceStateMayHaveChanged ? L"true" : L"false",
                    session.NcmFunctionValidatedThisGeneration ? L"true" : L"false",
                    static_cast<unsigned>(session.NcmConfigurationValue),
                    static_cast<unsigned>(session.NcmControlInterfaceNumber),
                    static_cast<unsigned>(session.NcmDataInterfaceNumber),
                    static_cast<unsigned>(session.NcmVersionBcd),
                    static_cast<unsigned>(session.NcmCapabilities),
                    static_cast<unsigned>(session.NcmMaxSegmentSize),
                    session.RouteReady ? L"true" : L"false",
                    OpenSidecar::NativeSidecarRouteBootstrapStepName(
                        session.RouteBootstrapStep),
                    session.RouteBootstrapStepInProgress ? L"true" : L"false",
                    session.RouteBootstrapStepSucceeded ? L"true" : L"false",
                    static_cast<unsigned long>(session.RouteBootstrapStepError),
                    session.RelayOpenRequestSent ? L"true" : L"false",
                    session.DisplayServiceAccepted ? L"true" : L"false");
                current += L"\n"; current += line;
            }
            if (current != previous) { std::wprintf(L"%ls\n", current.c_str()); std::fflush(stdout); previous = std::move(current); }
        }
        host.Stop();
        SetConsoleCtrlHandler(ConsoleHandler, FALSE); g_stopEvent = nullptr; CloseHandle(stop);
        std::wprintf(L"Session host stopped.\n");
        return ERROR_SUCCESS;
    }

    int RunReadOnlyPreflight() noexcept
    {
        OpenSidecar::NativeSidecarPnpReadinessSnapshot snapshot{};
        (void)OpenSidecar::QueryNativeSidecarPnpReadiness(snapshot);
        using RegistryState = OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState;
        const char* const infBasenamePrefix = snapshot.DriverInfBasenameState == RegistryState::Present ? "\"" : "null";
        const char* const infBasenameValue = snapshot.DriverInfBasenameState == RegistryState::Present ? snapshot.DriverInfBasename.c_str() : "";
        const char* const infBasenameSuffix = snapshot.DriverInfBasenameState == RegistryState::Present ? "\"" : "";
        const char* const infSectionPrefix = snapshot.DriverInfSectionState == RegistryState::Present ? "\"" : "null";
        const char* const infSectionValue = snapshot.DriverInfSectionState == RegistryState::Present ? snapshot.DriverInfSection.c_str() : "";
        const char* const infSectionSuffix = snapshot.DriverInfSectionState == RegistryState::Present ? "\"" : "";
        const char* const infSectionExtPrefix = snapshot.DriverInfSectionExtState == RegistryState::Present ? "\"" : "null";
        const char* const infSectionExtValue = snapshot.DriverInfSectionExtState == RegistryState::Present ? snapshot.DriverInfSectionExt.c_str() : "";
        const char* const infSectionExtSuffix = snapshot.DriverInfSectionExtState == RegistryState::Present ? "\"" : "";
        const char* const providerPrefix = snapshot.DriverProviderState == RegistryState::Present ? "\"" : "null";
        const char* const providerValue = snapshot.DriverProviderState == RegistryState::Present ? snapshot.DriverProvider.c_str() : "";
        const char* const providerSuffix = snapshot.DriverProviderState == RegistryState::Present ? "\"" : "";
        const char* const versionPrefix = snapshot.DriverVersionState == RegistryState::Present ? "\"" : "null";
        const char* const versionValue = snapshot.DriverVersionState == RegistryState::Present ? snapshot.DriverVersion.c_str() : "";
        const char* const versionSuffix = snapshot.DriverVersionState == RegistryState::Present ? "\"" : "";
        std::printf(
            "{\"mode\":\"read_only_pnp_preflight\",\"transport_readiness_stage\":\"%s\",\"enumeration_hresult\":\"0x%08lX\","
            "\"bound_interface_hresult\":\"0x%08lX\",\"apple_usb_parents\":%lu,"
            "\"active_configuration_state\":%lu,\"active_configuration_value\":%lu,"
            "\"active_configuration_error\":%lu,\"active_configuration_stage\":\"%s\","
            "\"apple_mi00_present\":%lu,\"apple_mi01_present\":%lu,"
            "\"apple_mi02_present\":%lu,\"apple_mi03_present\":%lu,"
            "\"mi04_present\":%lu,\"mi04_problem_free\":%lu,\"mi04_problem_unknown\":%lu,"
            "\"mi05_present\":%lu,\"mi05_problem_free\":%lu,\"mi05_problem_unknown\":%lu,"
            "\"ncm02_parent_pairs\":%lu,\"healthy_ncm02_parent_pairs\":%lu,"
            "\"ncm45_parent_pairs\":%lu,\"healthy_ncm45_parent_pairs\":%lu,"
            "\"parent_correlation_unknown\":%lu,\"device_instance_read_failures\":%lu,"
            "\"registered_winusb_ncm_interfaces\":%lu,"
            "\"usbncm_service_devnodes\":%lu,"
            "\"usbncm_apple_parent_matched_devnodes\":%lu,"
            "\"usbncm_parent_correlation_unknown\":%lu,"
            "\"usbncm_ambiguous_parent_matches\":%lu,"
            "\"usbncm_healthy_apple_parent_matched_devnodes\":%lu,"
            "\"usbncm_apple_parent_matched_problem_unknown\":%lu,"
            "\"usbncm_inventory_complete\":%s,"
            "\"lower_filters_state\":%lu,\"apple_lower_filter_parent_count\":%lu,"
            "\"other_lower_filter_entry_count\":%lu,"
            "\"usbccgp_parent_count\":%lu,\"enumerator_class_state\":%lu,"
            "\"enumerator_class_registry_type\":%lu,"
            "\"enumerator_class_approved_020000\":%s,\"enumerator_class_bytes_hex\":%s,"
            "\"original_configuration_state\":%lu,\"original_configuration_value\":%lu,"
            "\"alt_configuration_state\":%lu,\"alt_configuration_value\":%lu,"
            "\"device_parameters_original_configuration_state\":%lu,"
            "\"device_parameters_original_configuration_value\":%lu,"
            "\"device_parameters_alt_configuration_state\":%lu,"
            "\"device_parameters_alt_configuration_value\":%lu,"
            "\"selected_driver_inf_basename_state\":%lu,"
            "\"selected_driver_inf_basename\":%s%s%s,"
            "\"selected_driver_inf_section_state\":%lu,"
            "\"selected_driver_inf_section\":%s%s%s,"
            "\"selected_driver_inf_section_ext_state\":%lu,"
            "\"selected_driver_inf_section_ext\":%s%s%s,"
            "\"selected_driver_provider_state\":%lu,"
            "\"selected_driver_provider\":%s%s%s,"
            "\"selected_driver_version_state\":%lu,"
            "\"selected_driver_version\":%s%s%s,"
            "\"apple_parent_read_failures\":%lu,\"pnp_inventory_complete\":%s,"
            "\"active_protocol_requests_sent\":false,"
            "\"sidecar_admitted\":false,\"media_ready\":false}\n",
            TransportReadinessStage(snapshot),
            static_cast<unsigned long>(snapshot.EnumerationResult),
            static_cast<unsigned long>(snapshot.BoundInterfaceResult),
            static_cast<unsigned long>(snapshot.AppleUsbDeviceCount),
            static_cast<unsigned long>(snapshot.ActiveConfigurationState),
            static_cast<unsigned long>(snapshot.ActiveConfigurationValue),
            static_cast<unsigned long>(snapshot.ActiveConfigurationError),
            snapshot.ActiveConfigurationStage,
            static_cast<unsigned long>(snapshot.Mi00PresentCount),
            static_cast<unsigned long>(snapshot.Mi01PresentCount),
            static_cast<unsigned long>(snapshot.Mi02PresentCount),
            static_cast<unsigned long>(snapshot.Mi03PresentCount),
            static_cast<unsigned long>(snapshot.Mi04PresentCount),
            static_cast<unsigned long>(snapshot.Mi04ProblemFreeCount),
            static_cast<unsigned long>(snapshot.Mi04ProblemUnknownCount),
            static_cast<unsigned long>(snapshot.Mi05PresentCount),
            static_cast<unsigned long>(snapshot.Mi05ProblemFreeCount),
            static_cast<unsigned long>(snapshot.Mi05ProblemUnknownCount),
            static_cast<unsigned long>(snapshot.Ncm02ParentPairCount),
            static_cast<unsigned long>(snapshot.HealthyNcm02ParentPairCount),
            static_cast<unsigned long>(snapshot.NcmParentPairCount),
            static_cast<unsigned long>(snapshot.HealthyNcmParentPairCount),
            static_cast<unsigned long>(snapshot.NcmParentCorrelationUnknownCount),
            static_cast<unsigned long>(snapshot.DeviceInstanceReadFailureCount),
            static_cast<unsigned long>(snapshot.BoundNcmInterfaceCount),
            static_cast<unsigned long>(snapshot.UsbNcmServiceDevnodeCount),
            static_cast<unsigned long>(snapshot.UsbNcmAppleParentMatchedDevnodeCount),
            static_cast<unsigned long>(snapshot.UsbNcmParentCorrelationUnknownCount),
            static_cast<unsigned long>(snapshot.UsbNcmAmbiguousParentMatchCount),
            static_cast<unsigned long>(snapshot.UsbNcmHealthyAppleParentMatchedDevnodeCount),
            static_cast<unsigned long>(snapshot.UsbNcmAppleParentMatchedProblemUnknownCount),
            snapshot.UsbNcmInventoryComplete ? "true" : "false",
            static_cast<unsigned long>(snapshot.LowerFiltersState),
            static_cast<unsigned long>(snapshot.LowerFiltersApplePresentParentCount),
            static_cast<unsigned long>(snapshot.LowerFiltersOtherEntryCount),
            static_cast<unsigned long>(snapshot.UsbccgpParentCount),
            static_cast<unsigned long>(snapshot.EnumeratorClassState),
            static_cast<unsigned long>(snapshot.EnumeratorClassRegistryType),
            snapshot.EnumeratorClassApprovedValue ? "true" : "false",
            snapshot.EnumeratorClassApprovedValue ? "\"020000\"" : "null",
            static_cast<unsigned long>(snapshot.OriginalConfigurationState),
            static_cast<unsigned long>(snapshot.OriginalConfigurationValue),
            static_cast<unsigned long>(snapshot.AltConfigurationState),
            static_cast<unsigned long>(snapshot.AltConfigurationValue),
            static_cast<unsigned long>(snapshot.DeviceParametersOriginalConfigurationState),
            static_cast<unsigned long>(snapshot.DeviceParametersOriginalConfigurationValue),
            static_cast<unsigned long>(snapshot.DeviceParametersAltConfigurationState),
            static_cast<unsigned long>(snapshot.DeviceParametersAltConfigurationValue),
            static_cast<unsigned long>(snapshot.DriverInfBasenameState),
            infBasenamePrefix, infBasenameValue, infBasenameSuffix,
            static_cast<unsigned long>(snapshot.DriverInfSectionState),
            infSectionPrefix, infSectionValue, infSectionSuffix,
            static_cast<unsigned long>(snapshot.DriverInfSectionExtState),
            infSectionExtPrefix, infSectionExtValue, infSectionExtSuffix,
            static_cast<unsigned long>(snapshot.DriverProviderState),
            providerPrefix, providerValue, providerSuffix,
            static_cast<unsigned long>(snapshot.DriverVersionState),
            versionPrefix, versionValue, versionSuffix,
            static_cast<unsigned long>(snapshot.AppleParentReadFailureCount),
            snapshot.PnpInventoryComplete ? "true" : "false");
        std::fflush(stdout);

        HRESULT failure = snapshot.EnumerationResult;
        if (SUCCEEDED(failure) && FAILED(snapshot.BoundInterfaceResult))
            failure = snapshot.BoundInterfaceResult;
        if (SUCCEEDED(failure) && !snapshot.PnpInventoryComplete)
            failure = HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY);
        if (SUCCEEDED(failure)) return ERROR_SUCCESS;
        return HRESULT_FACILITY(failure) == FACILITY_WIN32
            ? HRESULT_CODE(failure) : ERROR_GEN_FAILURE;
    }

    bool ParseBoundedUnsigned(const wchar_t* value, unsigned long minimum,
        unsigned long maximum, unsigned long& parsed) noexcept
    {
        if (!value || !*value) return false;
        wchar_t* end = nullptr;
        const unsigned long result = std::wcstoul(value, &end, 10);
        if (!end || *end != L'\0' || result < minimum || result > maximum) return false;
        parsed = result;
        return true;
    }

    DWORD RunReadOnlyRdLinkDiscovery(ULONG interfaceIndex, DWORD durationMs) noexcept
    {
        OpenSidecar::NativeRdLinkDnsSdBrowser browser;
        std::vector<std::wstring> instances;
        const char* browseFailureStage = "none";
        std::fwprintf(stderr, L"opensidecar_rdlink_stage=browse\n");
        std::fflush(stderr);
        const HRESULT browseResult = browser.Browse(durationMs, instances, interfaceIndex,
            &browseFailureStage);
        std::vector<OpenSidecar::NativeRdLinkDnsSdEndpoint> endpoints;
        DWORD resolveFailures = 0;
        constexpr size_t MaxInstances = 16;
        constexpr DWORD ResolveDurationMs = 1500;
        if (SUCCEEDED(browseResult))
        {
            if (instances.size() > MaxInstances) instances.resize(MaxInstances);
            for (const auto& instance : instances)
            {
                OpenSidecar::NativeRdLinkDnsSdResolver resolver;
                std::vector<OpenSidecar::NativeRdLinkDnsSdEndpoint> resolved;
                std::fwprintf(stderr, L"opensidecar_rdlink_stage=resolve\n");
                std::fflush(stderr);
                if (FAILED(resolver.Resolve(instance, ResolveDurationMs, resolved, interfaceIndex,
                    [](const wchar_t* stage) {
                        std::fwprintf(stderr, L"opensidecar_rdlink_stage=%ls\n", stage);
                        std::fflush(stderr);
                    })))
                {
                    ++resolveFailures;
                    continue;
                }
                if (endpoints.size() + resolved.size() > MaxInstances * 4)
                {
                    ++resolveFailures;
                    continue;
                }
                endpoints.insert(endpoints.end(), resolved.begin(), resolved.end());
            }
        }

        size_t ipv4Count = 0;
        size_t ipv6Count = 0;
        size_t interfaceMismatchCount = 0;
        const bool instanceLimitReached = instances.size() > MaxInstances;
        std::vector<WORD> ports;
        for (const auto& endpoint : endpoints)
        {
            if (endpoint.interfaceIndex != interfaceIndex)
            {
                ++interfaceMismatchCount;
                continue;
            }
            for (const auto& address : endpoint.addresses)
            {
                if (address.find(L':') != std::wstring::npos) ++ipv6Count;
                else ++ipv4Count;
            }
            if (endpoint.port != 0 && std::find(ports.begin(), ports.end(), endpoint.port) == ports.end())
                ports.push_back(endpoint.port);
        }
        std::sort(ports.begin(), ports.end());
        std::printf(
            "{\"mode\":\"read_only_rdlink_dns_sd_discovery\","
            "\"requested_interface_index\":%lu,\"browse_duration_ms\":%lu,"
            "\"browse_hresult\":\"0x%08lX\",\"browse_succeeded\":%s,"
            "\"browse_failure_stage\":\"%s\","
            "\"service_instance_count\":%zu,\"instance_limit_reached\":%s,"
            "\"resolve_failure_count\":%lu,"
            "\"resolved_endpoint_count\":%zu,\"interface_mismatch_count\":%zu,"
            "\"ipv4_address_count\":%zu,\"ipv6_address_count\":%zu,\"ports\":[",
            static_cast<unsigned long>(interfaceIndex), static_cast<unsigned long>(durationMs),
            static_cast<unsigned long>(browseResult), SUCCEEDED(browseResult) ? "true" : "false",
            browseFailureStage,
            instances.size(), instanceLimitReached ? "true" : "false",
            static_cast<unsigned long>(resolveFailures), endpoints.size(),
            interfaceMismatchCount, ipv4Count, ipv6Count);
        for (size_t i = 0; i < ports.size(); ++i)
            std::printf("%s%u", i == 0 ? "" : ",", static_cast<unsigned>(ports[i]));
        std::printf(
            "],\"dns_sd_browse_completed\":%s,\"tcp_connected\":false,"
            "\"sidecar_or_rapport_requests_sent\":false,"
            "\"peer_authenticated\":false,\"sidecar_admitted\":false}\n",
            SUCCEEDED(browseResult) ? "true" : "false");
        std::fflush(stdout);
        return SUCCEEDED(browseResult) ? ERROR_SUCCESS :
            (HRESULT_FACILITY(browseResult) == FACILITY_WIN32
                ? HRESULT_CODE(browseResult) : ERROR_GEN_FAILURE);
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 5 && std::wcscmp(argv[1], L"--inbox-ncm-imported-verify") == 0)
    {
        const char* stage = "apartment";
        HRESULT result = E_FAIL;
        bool peerVerified = false;
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            struct ApartmentCleanup { ~ApartmentCleanup() { winrt::uninit_apartment(); } } cleanup;
            auto run = [&]() -> HRESULT
            {
                stage = "usb_parent";
                std::wstring parent;
                DWORD error = OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(parent);
                if (error) return HRESULT_FROM_WIN32(error);
                stage = "credential_target";
                std::string binding;
                if (!OpenSidecar::HostConfig::LoadCredentialTarget(argv[2], parent, binding, error))
                    return HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
                stage = "imported_credential";
                OpenSidecar::CompanionPairVerifyClient verifier;
                HRESULT hr = OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(argv[3], binding, verifier);
                if (FAILED(hr)) return hr;
                stage = "ncm_attachment";
                OpenSidecar::NativeUsbNcmNetworkAttachment attachment;
                hr = OpenSidecar::ReadNativeUsbNcmNetworkAttachment(parent, attachment);
                if (FAILED(hr)) return hr;
                std::wstring currentParent;
                if (OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(currentParent) != ERROR_SUCCESS ||
                    !OpenSidecar::EqualNativeUsbNcmId(parent, currentParent))
                    return HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
                WSADATA data{};
                const int started = WSAStartup(MAKEWORD(2, 2), &data);
                if (started) return HRESULT_FROM_WIN32(started);
                struct SocketCleanup { ~SocketCleanup() { WSACleanup(); } } socketCleanup;
                OpenSidecar::NativeCompanionSocketSession connection;
                OpenSidecar::NativeCompanionSocketSessionReport report;
                hr = connection.DiscoverConnectAndVerify(attachment.InterfaceIndex, argv[4],
                    5000, 15000, verifier, report);
                stage = report.Stage;
                peerVerified = report.PeerVerified;
                // Closing this diagnostic session sends no session/stream-start request.
                return hr;
            };
            result = run();
        }
        catch (...) { result = E_FAIL; }
        std::printf("{\"mode\":\"imported_companion_pair_verify_only\",\"stage\":\"%s\",\"hresult\":\"0x%08lX\",\"peer_verified\":%s,\"sidecar_admitted\":false}\n",
            stage, static_cast<unsigned long>(result), peerVerified ? "true" : "false");
        return SUCCEEDED(result) && peerVerified ? 0 : 1;
    }
    if (argc == 4 && (std::wcscmp(argv[1], L"--inbox-ncm-credential-check") == 0 ||
        std::wcscmp(argv[1], L"--inbox-ncm-imported-credential-check") == 0))
    {
        const bool imported = std::wcscmp(argv[1], L"--inbox-ncm-imported-credential-check") == 0;
        const char* stage = "apartment";
        HRESULT result = E_FAIL;
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            struct ApartmentCleanup { ~ApartmentCleanup() { winrt::uninit_apartment(); } } cleanup;
            stage = "usb_parent";
            std::wstring parent;
            DWORD error = OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(parent);
            result = HRESULT_FROM_WIN32(error);
            if (SUCCEEDED(result))
            {
                stage = "credential_target";
                std::string binding;
                if (!OpenSidecar::HostConfig::LoadCredentialTarget(argv[2], parent, binding, error))
                    result = HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
                else
                {
                    stage = "credential_binding";
                    OpenSidecar::CompanionPairVerifyClient verifier;
                    result = imported
                        ? OpenSidecar::InitializeCompanionImportedClientFromDpapiFile(argv[3], binding, verifier)
                        : OpenSidecar::InitializeCompanionPairVerifyClientFromDpapiFile(argv[3], binding, verifier);
                    if (SUCCEEDED(result) && imported)
                    {
                        OpenSidecar::CompanionPairVerifyServer responder;
                        result = OpenSidecar::InitializeCompanionImportedServerFromDpapiFile(argv[3], binding, responder);
                    }
                    if (SUCCEEDED(result)) stage = "credential_validated";
                }
            }
        }
        catch (...) { result = E_FAIL; }
        std::printf("{\"mode\":\"%s\",\"stage\":\"%s\",\"hresult\":\"0x%08lX\"}\n",
            imported ? "read_only_imported_credential_check" : "read_only_peer_credential_check",
            stage, static_cast<unsigned long>(result));
        return SUCCEEDED(result) ? 0 : 1;
    }
    if (argc == 4 && std::wcscmp(argv[1], L"--inbox-ncm-enroll-check") == 0)
    {
        const char* stage = "apartment";
        HRESULT result = E_FAIL;
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            struct ApartmentCleanup { ~ApartmentCleanup() { winrt::uninit_apartment(); } } cleanup;
            stage = "usb_parent";
            std::wstring parent;
            DWORD error = OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(parent);
            if (error == ERROR_SUCCESS)
            {
                stage = "credential_target";
                std::string binding;
                if (OpenSidecar::HostConfig::LoadCredentialTarget(argv[2], parent, binding, error))
                {
                    stage = "self_info";
                    OpenSidecar::RapportOpackValue info;
                    if (OpenSidecar::HostConfig::LoadPairingSelfInfo(argv[3], info, error))
                        stage = "inputs_validated";
                    else if (!error) error = ERROR_INVALID_DATA;
                    OpenSidecar::SecureClearRapportOpackValue(info);
                }
                else if (!error) error = ERROR_INVALID_DATA;
            }
            result = HRESULT_FROM_WIN32(error);
        }
        catch (...) { result = E_FAIL; }
        std::printf("{\"mode\":\"read_only_enrollment_input_check\",\"stage\":\"%s\",\"hresult\":\"0x%08lX\"}\n",
            stage, static_cast<unsigned long>(result));
        return SUCCEEDED(result) ? 0 : 1;
    }
    if ((argc == 8 || argc == 9) && std::wcscmp(argv[1], L"--inbox-ncm-enroll") == 0)
    {
        if (std::wcscmp(argv[7], L"0") != 0 && std::wcscmp(argv[7], L"3") != 0 &&
            std::wcscmp(argv[7], L"10") != 0)
            return 2;
        const uint8_t passwordType = std::wcscmp(argv[7], L"0") == 0 ? 0 :
            (std::wcscmp(argv[7], L"3") == 0 ? 3 : 10);
        const char* stage = "apartment";
        const auto recordProgress = [&](const char* marker)
        {
            if (argc != 9) return;
            const std::wstring path = std::wstring(argv[8]) + L".stage.txt";
            const std::string line = std::string(marker) + "\n";
            HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file == INVALID_HANDLE_VALUE) return;
            DWORD written = 0;
            WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
            CloseHandle(file);
        };
        HRESULT result = E_FAIL;
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            auto run = [&]() -> HRESULT
            {
                stage = "console_validation";
                DWORD consoleMode = 0;
                if (!GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &consoleMode))
                    return HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE);
                stage = "output_paths";
                std::wstring outputPaths[2];
                for (unsigned index = 0; index < 2; ++index)
                {
                    std::vector<wchar_t> buffer(32768);
                    const DWORD length = GetFullPathNameW(argv[4 + index],
                        static_cast<DWORD>(buffer.size()), buffer.data(), nullptr);
                    if (!length || length >= buffer.size()) return E_INVALIDARG;
                    outputPaths[index].assign(buffer.data(), length);
                    SetLastError(ERROR_SUCCESS);
                    if (GetFileAttributesW(outputPaths[index].c_str()) != INVALID_FILE_ATTRIBUTES ||
                        GetLastError() != ERROR_FILE_NOT_FOUND)
                        return HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
                }
                if (CompareStringOrdinal(outputPaths[0].c_str(), -1,
                    outputPaths[1].c_str(), -1, TRUE) == CSTR_EQUAL) return E_INVALIDARG;
                stage = "attachment";
                recordProgress(stage);
                std::wstring parent;
                DWORD error = OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(parent);
                if (error != ERROR_SUCCESS) return HRESULT_FROM_WIN32(error);
                OpenSidecar::NativeUsbNcmNetworkAttachment attachment;
                HRESULT hr = OpenSidecar::ReadNativeUsbNcmNetworkAttachment(parent, attachment);
                if (FAILED(hr)) return hr;
                stage = "host_inputs";
                std::string binding;
                OpenSidecar::RapportOpackValue selfInfo;
                if (!OpenSidecar::HostConfig::LoadCredentialTarget(argv[2], parent, binding, error) ||
                    !OpenSidecar::HostConfig::LoadPairingSelfInfo(argv[3], selfInfo, error))
                    return HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
                auto recheck = [&]() -> HRESULT
                {
                    std::wstring currentParent;
                    if (OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(currentParent) != ERROR_SUCCESS ||
                        !OpenSidecar::EqualNativeUsbNcmId(parent, currentParent))
                        return HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
                    OpenSidecar::NativeUsbNcmNetworkAttachment current;
                    const HRESULT checked = OpenSidecar::ReadNativeUsbNcmNetworkAttachment(parent, current);
                    if (FAILED(checked)) return checked;
                    return OpenSidecar::SameNativeUsbNcmNetworkAttachment(attachment, current)
                        ? S_OK : HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
                };
                WSADATA data{};
                const int started = WSAStartup(MAKEWORD(2, 2), &data);
                if (started) return HRESULT_FROM_WIN32(started);
                struct Cleanup final { ~Cleanup() { WSACleanup(); } } cleanup;
                stage = "companion_connect";
                recordProgress(stage);
                OpenSidecar::NativeCompanionSocketSession connection;
                OpenSidecar::NativeCompanionSocketSessionReport connected;
                hr = connection.DiscoverConnectForPairSetup(attachment.InterfaceIndex,
                    argv[6], 5000, 15000, connected);
                if (FAILED(hr)) return hr;
                recordProgress("pair_setup_started");
                return OpenSidecar::EnrollNativeCompanionSocket(
                    connection.ConnectedSocketForPairSetup(), parent, argv[2], argv[3],
                    outputPaths[0], outputPaths[1], passwordType, recheck,
                    [&](std::string& password)
                    {
                        if (passwordType == 0) return false;
                        recordProgress("operator_password_prompt");
                        const bool supplied = OpenSidecar::ReadNativeCompanionOperatorPassword(passwordType, password);
                        if (supplied) recordProgress("operator_password_supplied");
                        return supplied;
                    }, stage);
            };
            result = run();
            winrt::uninit_apartment();
        }
        catch (...) { result = E_FAIL; }
        char summary[512]{};
        const int summarySize = std::snprintf(summary, sizeof(summary),
            "{\"mode\":\"attended_inbox_ncm_enrollment\",\"stage\":\"%s\",\"pairing_password_type\":%u,\"pairing_auth_type\":%u,\"native_public_profile\":%s,\"hresult\":\"0x%08lX\",\"enrollment_saved\":%s,\"sidecar_admitted\":false}\n",
            stage, static_cast<unsigned>(passwordType), static_cast<unsigned>(passwordType == 0 ? 0 : 8),
            passwordType == 0 ? "true" : "false", static_cast<unsigned long>(result),
            SUCCEEDED(result) ? "true" : "false");
        if (summarySize <= 0 || summarySize >= sizeof(summary)) return 1;
        std::fputs(summary, stdout);
        if (argc == 9)
        {
            HANDLE file = CreateFileW(argv[8], GENERIC_WRITE, 0, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file == INVALID_HANDLE_VALUE) return 1;
            DWORD written = 0;
            const BOOL saved = WriteFile(file, summary, static_cast<DWORD>(summarySize), &written, nullptr);
            const BOOL closed = CloseHandle(file);
            if (!saved || !closed || written != static_cast<DWORD>(summarySize)) return 1;
        }
        return SUCCEEDED(result) ? 0 : 1;
    }
    if (argc == 5 && std::wcscmp(argv[1], L"--inbox-ncm-verify") == 0)
    {
        try
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            const auto report = OpenSidecar::VerifyNativeInboxNcmPeer(argv[2], argv[3], argv[4]);
            std::printf("{\"mode\":\"diagnostic_inbox_ncm_peer_verify\",\"stage\":\"%s\",\"hresult\":\"0x%08lX\",\"companion_verified\":%s,\"rdlink_verified\":%s,\"same_peer\":%s,\"sidecar_admitted\":false,\"media_ready\":false}\n",
                report.Stage, static_cast<unsigned long>(report.Status),
                report.CompanionVerified ? "true" : "false",
                report.RdLinkVerified ? "true" : "false", report.SamePeer ? "true" : "false");
            winrt::uninit_apartment();
            return SUCCEEDED(report.Status) ? 0 : 1;
        }
        catch (...) { return 1; }
    }
    const bool inboxDiscovery = argc == 2 && std::wcscmp(argv[1], L"--inbox-ncm-discover") == 0;
    if (inboxDiscovery || (argc == 2 && std::wcscmp(argv[1], L"--inbox-ncm-inventory") == 0))
    {
        const HRESULT apartment = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(apartment)) return 1;
        OpenSidecar::NativeUsbNcmNetworkAttachment attachment{};
        const wchar_t* inventoryStage = L"parent_selection";
        HRESULT result = E_FAIL;
        HRESULT companionDiscovery = E_PENDING, rdLinkDiscovery = E_PENDING;
        size_t companionCount = 0, rdLinkCount = 0;
        try
        {
            std::wstring parent;
            const DWORD error = OpenSidecar::ReadUniqueNativeUsbNcmAppleParent(parent);
            result = error == ERROR_SUCCESS
                ? OpenSidecar::ReadNativeUsbNcmNetworkAttachment(parent, attachment, &inventoryStage)
                : HRESULT_FROM_WIN32(error);
            if (inboxDiscovery && SUCCEEDED(result))
            {
                WSADATA winsock{};
                const int started = WSAStartup(MAKEWORD(2, 2), &winsock);
                if (started) result = HRESULT_FROM_WIN32(started);
                else
                {
                    struct Cleanup final { ~Cleanup() { WSACleanup(); } } cleanup;
                    std::vector<OpenSidecar::NativeRdLinkDnsSdEndpoint> endpoints;
                    companionDiscovery = OpenSidecar::DiscoverNativeScopedMdnsEndpoints(
                        attachment.InterfaceIndex, 5000, "_companion-link._tcp.local.", endpoints);
                    if (SUCCEEDED(companionDiscovery)) companionCount = endpoints.size();
                    rdLinkDiscovery = OpenSidecar::DiscoverNativeScopedMdnsEndpoints(
                        attachment.InterfaceIndex, 5000, "_rdlink._tcp.local.", endpoints);
                    if (SUCCEEDED(rdLinkDiscovery)) rdLinkCount = endpoints.size();
                }
            }
        }
        catch (...) { result = E_OUTOFMEMORY; }
        if (inboxDiscovery)
        {
            std::wprintf(L"{\"mode\":\"inbox_ncm_discovery_only\",\"inventory_stage\":\"%ls\",\"inventory_hresult\":\"0x%08lX\",\"companion_hresult\":\"0x%08lX\",\"rdlink_hresult\":\"0x%08lX\",\"companion_endpoint_count\":%zu,\"rdlink_endpoint_count\":%zu,\"tcp_connected\":false}\n",
                inventoryStage, static_cast<unsigned long>(result), static_cast<unsigned long>(companionDiscovery),
                static_cast<unsigned long>(rdLinkDiscovery), companionCount, rdLinkCount);
            CoUninitialize();
            return SUCCEEDED(result) && SUCCEEDED(companionDiscovery) && SUCCEEDED(rdLinkDiscovery) ? 0 : 1;
        }
        std::wprintf(L"{\"mode\":\"read_only_inbox_ncm_inventory\",\"stage\":\"%ls\",\"hresult\":\"0x%08lX\",\"adapter_matched\":%s,\"interface_index\":%lu,\"control_interface\":%u,\"protocol_requests_sent\":false}\n",
            inventoryStage, static_cast<unsigned long>(result), SUCCEEDED(result) ? L"true" : L"false",
            attachment.InterfaceIndex, static_cast<unsigned>(attachment.ControlInterface));
        CoUninitialize();
        return SUCCEEDED(result) ? 0 : 1;
    }
    // This one-shot command performs only SetupAPI path enumeration and the
    // existing bracketed parent-hub descriptor read. It never initializes
    // WinUSB, opens an NCM path, starts a worker, or selects a function.
    if (argc == 2 && std::wcscmp(argv[1], L"--ncm-candidate-inventory") == 0)
        return static_cast<int>(RunReadOnlyNcmCandidateInventory());

    if (argc >= 3 && argc <= 4 && std::wcscmp(argv[1], L"--rdlink-discovery") == 0)
    {
        unsigned long interfaceIndex = 0;
        unsigned long durationMs = 5000;
        if (!ParseBoundedUnsigned(argv[2], 1, 65535, interfaceIndex) ||
            (argc == 4 && !ParseBoundedUnsigned(argv[3], 1000, 10000, durationMs)))
        {
            std::fwprintf(stderr, L"Usage: OpenSidecarSessionHost.exe --rdlink-discovery <interface-index> [duration-ms 1000..10000]\n");
            return ERROR_INVALID_PARAMETER;
        }
        return static_cast<int>(RunReadOnlyRdLinkDiscovery(
            static_cast<ULONG>(interfaceIndex), static_cast<DWORD>(durationMs)));
    }

    // This path deliberately precedes WinRT initialization, configuration
    // loading, and session-host startup. It observes PnP state only and never
    // sends protocol traffic, even when an NCM pair is already available.
    if (argc == 2 && std::wcscmp(argv[1], L"--preflight") == 0)
        return RunReadOnlyPreflight();

    if (argc != 6)
    {
        std::fwprintf(stderr, L"Usage: OpenSidecarSessionHost.exe --preflight\n       OpenSidecarSessionHost.exe --ncm-candidate-inventory (read-only descriptor/PnP join; opens no NCM path)\n       OpenSidecarSessionHost.exe --rdlink-discovery <interface-index> [duration-ms 1000..10000] (read-only DNS-SD browse/resolve)\n       OpenSidecarSessionHost.exe <credential-target.json> <credential-result.dpapi> <host-profile.json> <native-self-info.json> <nwpath-stream-profile.json>\n");
        return 2;
    }
    try
    {
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
    }
    catch (const winrt::hresult_error& error)
    {
        std::fwprintf(stderr, L"Could not initialize the Windows Runtime (HRESULT 0x%08lX).\n",
            static_cast<unsigned long>(error.code().value));
        return ERROR_INVALID_STATE;
    }
    struct WinrtApartmentGuard final
    {
        ~WinrtApartmentGuard() { winrt::uninit_apartment(); }
    } apartmentGuard;

    OpenSidecar::NativeSidecarApplicationSessionOptions options{};
    options.CredentialTargetPath = argv[1];
    options.CredentialFile = argv[2];
    options.ProfilePath = argv[3];
    options.SelfInfoPath = argv[4];
    OpenSidecar::NativeSidecarRouteRequest route{};
    DWORD error = ERROR_SUCCESS;
    if (!LoadRouteProfile(argv[5], route, error))
    {
        std::fwprintf(stderr, L"Invalid NWPath stream profile (Win32 %lu). No device request was sent.\n", static_cast<unsigned long>(error));
        return 2;
    }
    options.RouteRequest = std::move(route);

    {
        // Validate static host inputs before waiting for a particular NCM
        // attachment. The credential target's USB-instance binding remains
        // attachment-specific and is checked by the worker after discovery.
        [[maybe_unused]] OpenSidecar::RapportCompanionLinkTxtProfile hostProfile{};
        if (!OpenSidecar::HostConfig::LoadCompanionHostProfile(
                options.ProfilePath, hostProfile, error))
        {
            std::fwprintf(stderr, L"Invalid Companion host profile (Win32 %lu). No device request was sent.\n",
                static_cast<unsigned long>(error));
            return 2;
        }
        [[maybe_unused]] OpenSidecar::RapportOpackValue selfInfo{};
        OpenSidecar::RapportOpackValueClearGuard clearSelfInfo(selfInfo);
        if (!OpenSidecar::HostConfig::LoadPairingSelfInfo(
                options.SelfInfoPath, selfInfo, error))
        {
            std::fwprintf(stderr, L"Invalid native self-info (Win32 %lu). No device request was sent.\n",
                static_cast<unsigned long>(error));
            return 2;
        }
    }

    if (!OpenSidecar::IsValidNativeSidecarApplicationSessionOptions(options))
    { std::fwprintf(stderr, L"Invalid session configuration. No device request was sent.\n"); return 2; }
    return static_cast<int>(Run(std::move(options)));
}
