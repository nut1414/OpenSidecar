#include "../OpenSidecarModeService/LocalOperatorPipeSecurity.h"

#include <array>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace
{
    using namespace OpenSidecar::ModeService;

    class UniqueHandle final
    {
    public:
        explicit UniqueHandle(HANDLE value = INVALID_HANDLE_VALUE) noexcept
            : m_Value(value) {}
        ~UniqueHandle()
        {
            if (m_Value != INVALID_HANDLE_VALUE && m_Value != nullptr)
                CloseHandle(m_Value);
        }
        UniqueHandle(const UniqueHandle&) = delete;
        UniqueHandle& operator=(const UniqueHandle&) = delete;
        HANDLE Get() const noexcept { return m_Value; }
        void Reset(HANDLE value) noexcept
        {
            if (m_Value != INVALID_HANDLE_VALUE && m_Value != nullptr)
                CloseHandle(m_Value);
            m_Value = value;
        }

    private:
        HANDLE m_Value;
    };

    bool OpenOperatorPipe(UniqueHandle& pipe, DWORD& error) noexcept
    {
        if (!WaitNamedPipeW(c_LocalOperatorPipeName, 3000))
        {
            error = GetLastError();
            return false;
        }
        pipe.Reset(CreateFileW(c_LocalOperatorPipeName,
            GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (pipe.Get() == INVALID_HANDLE_VALUE)
        {
            error = GetLastError();
            return false;
        }
        DWORD mode = PIPE_READMODE_MESSAGE;
        if (!SetNamedPipeHandleState(pipe.Get(), &mode, nullptr, nullptr))
        {
            error = GetLastError();
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool SendRequest(const OperatorRequest& request,
        std::array<BYTE, c_OperatorPipeMaxResponseBytes>& response,
        DWORD& responseBytes, DWORD& error) noexcept
    {
        response = {};
        responseBytes = 0;
        UniqueHandle pipe;
        if (!OpenOperatorPipe(pipe, error)) return false;

        DWORD written = 0;
        if (!WriteFile(pipe.Get(), &request, sizeof(request), &written, nullptr) ||
            written != sizeof(request))
        {
            error = GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_WRITE_FAULT;
            return false;
        }
        if (!ReadFile(pipe.Get(), response.data(),
                static_cast<DWORD>(response.size()), &responseBytes, nullptr))
        {
            error = GetLastError();
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool ValidResponseHeader(uint32_t size, uint32_t version,
        uint32_t operation, uint32_t requestId, DWORD bytesRead,
        uint32_t expectedOperation, uint32_t expectedSize) noexcept
    {
        return size == expectedSize && bytesRead == expectedSize &&
            version == c_OperatorPipeProtocolVersion &&
            operation == expectedOperation && requestId == 1;
    }

    // Sanitized GET_MODE diagnostics (protocol v10): a failure point only on
    // failure, bounded byte counts, and known validator-check bits.
    bool ValidBaselineDiagnostics(const OperatorModeBaselineResponse& response) noexcept
    {
        return response.FailurePoint <= c_OperatorBaselineFailurePointMax &&
            (response.Win32Error != ERROR_SUCCESS || response.FailurePoint == 0) &&
            response.FilterBytesTransferred <= 4096 &&
            response.FilterBytesReturned <= 4096 &&
            (response.ValidatorChecks & ~c_OperatorBaselineValidatorCheckMask) == 0;
    }

    void PrintBaselineDiagnostics(const OperatorModeBaselineResponse& response)
    {
        std::wcout << L"failure_point=" << response.FailurePoint
            << L" filter_status=" << response.FilterOperationStatus
            << L" filter_bytes=" << response.FilterBytesTransferred
            << L" filter_reply_bytes=" << response.FilterBytesReturned
            << L" validator_checks=" << response.ValidatorChecks << L"\n";
    }

    void SetConfirmation(OperatorRequest& request, std::wstring_view value)
    {
        if (value.size() + 1 > std::size(request.Confirmation))
            throw std::invalid_argument("operator confirmation is too long");
        std::memcpy(request.Confirmation, value.data(),
            value.size() * sizeof(wchar_t));
    }

    int QueryStatus()
    {
        OperatorRequest request{};
        request.Size = sizeof(request);
        request.Version = c_OperatorPipeProtocolVersion;
        request.Operation = static_cast<uint32_t>(
            OperatorRequestKind::QueryServiceStatus);
        request.RequestId = 1;

        std::array<BYTE, c_OperatorPipeMaxResponseBytes> bytes{};
        DWORD returned = 0, error = ERROR_SUCCESS;
        if (!SendRequest(request, bytes, returned, error))
        {
            std::wcerr << L"Operator pipe request failed; Win32 error=" << error << L"\n";
            return 2;
        }
        OperatorStatusResponse response{};
        if (returned != sizeof(response))
        {
            std::wcerr << L"Unexpected status response size.\n";
            return 3;
        }
        std::memcpy(&response, bytes.data(), sizeof(response));
        if (!ValidResponseHeader(response.Size, response.Version,
                response.Operation, response.RequestId, returned,
                request.Operation, sizeof(response)) ||
            response.TopologyObserverStarted > 1 || response.Reserved != 0)
        {
            std::wcerr << L"Invalid status response.\n";
            return 3;
        }
        std::wcout << L"service_state=" << response.ServiceState
            << L" win32_error=" << response.LastError
            << L" topology_observer_started="
            << response.TopologyObserverStarted << L"\n";
        return 0;
    }

    const wchar_t* RecoveryStateName(uint32_t value) noexcept
    {
        switch (value)
        {
        case 0: return L"none";
        case 1: return L"armed";
        case 2: return L"may_have_been_sent";
        case 3: return L"reply_recorded";
        default: return L"invalid";
        }
    }

    const wchar_t* ResultCategoryName(uint32_t value) noexcept
    {
        switch (value)
        {
        case 0: return L"unavailable";
        case 1: return L"succeeded";
        case 2: return L"failed";
        default: return L"invalid";
        }
    }

    bool FetchRecoveryStatus(OperatorModeRecoveryResponse& output,
        DWORD& error) noexcept
    {
        output = {};
        OperatorRequest request{};
        request.Size = sizeof(request);
        request.Version = c_OperatorPipeProtocolVersion;
        request.Operation = static_cast<uint32_t>(
            OperatorRequestKind::QueryMode3Recovery);
        request.RequestId = 1;

        std::array<BYTE, c_OperatorPipeMaxResponseBytes> bytes{};
        DWORD returned = 0;
        if (!SendRequest(request, bytes, returned, error)) return false;
        if (returned != sizeof(output))
        {
            error = ERROR_INVALID_DATA;
            return false;
        }
        std::memcpy(&output, bytes.data(), sizeof(output));
        if (!ValidResponseHeader(output.Size, output.Version,
                output.Operation, output.RequestId, returned,
                request.Operation, sizeof(output)) ||
            output.Disposition > 1 || output.LastPersistedState > 3 ||
            output.InnerReplyPresent > 1 || output.OuterResultCategory > 2 ||
            output.OperationResultCategory > 2 ||
            output.TransferInvokedKnown > 1 || output.TransferInvoked > 1 ||
            output.BytesTransferred > 1 || output.GetModeTransferComplete > 1 ||
            output.SetMode3ResponseCategory > 2 ||
            output.FreshForCurrentAttachment > 1 ||
            output.PnpInventoryComplete > 1 ||
            output.DescriptorCaptureComplete > 1 ||
            output.SameTargetBracketed > 1 ||
            output.ExactlyOneAppleTarget > 1 ||
            output.ExactlyOneReadyModeFilter > 1 ||
            output.PreviousGetModeBaselineMatched > 1 ||
            output.PostObservationReceiptPresent > 1 ||
            output.ActiveConfiguration > 255 ||
            output.AdvertisedConfigurationCount > 255 ||
            output.NcmFunctionalDescriptorCount > 4096 ||
            output.CdcUnionDescriptorCount > 4096 ||
            output.UnionFunctionPdoCandidateCount > 4096 ||
            (output.TransferInvoked && !output.TransferInvokedKnown) ||
            (output.BytesTransferred != 0 && !output.TransferInvoked) ||
            (!output.PostObservationReceiptPresent &&
                output.PostObservationSequence != 0) ||
            (output.PostObservationReceiptPresent &&
                ((output.LastPersistedState != 2 && output.LastPersistedState != 3) ||
                    output.PostObservationSequence != output.Sequence)) ||
            (output.LastPersistedState == 1 &&
                output.PostObservationReceiptPresent != 0) ||
            (output.Disposition == 0 &&
                (output.LastPersistedState != 0 || output.Sequence != 0 ||
                    output.PreviousSequence != 0 || output.InnerReplyPresent != 0 ||
                    output.OuterResultCategory != 0 ||
                    output.OperationResultCategory != 0 ||
                    output.TransferInvokedKnown != 0 ||
                    output.TransferInvoked != 0 || output.BytesTransferred != 0 ||
                    output.SetMode3ResponseCategory != 0 ||
                    output.GetModeTransferComplete != 0 ||
                    output.FreshForCurrentAttachment != 0 ||
                    output.PnpInventoryComplete != 0 ||
                    output.DescriptorCaptureComplete != 0 ||
                    output.SameTargetBracketed != 0 ||
                    output.ExactlyOneAppleTarget != 0 ||
                    output.ExactlyOneReadyModeFilter != 0 ||
                    output.PreviousGetModeBaselineMatched != 0 ||
                    output.PostObservationReceiptPresent != 0 ||
                    output.PostObservationSequence != 0 ||
                    output.ActiveConfiguration != 0 ||
                    output.AdvertisedConfigurationCount != 0 ||
                    output.NcmFunctionalDescriptorCount != 0 ||
                    output.CdcUnionDescriptorCount != 0 ||
                    output.UnionFunctionPdoCandidateCount != 0)) ||
            (output.Disposition == 1 &&
                (output.LastPersistedState == 0 || output.Sequence == 0 ||
                    output.PreviousSequence >= output.Sequence)) ||
            (output.LastPersistedState != 3 &&
                (output.InnerReplyPresent != 0 || output.OuterResultCategory != 0 ||
                    output.OperationResultCategory != 0 ||
                    output.TransferInvokedKnown != 0 ||
                    output.TransferInvoked != 0 || output.BytesTransferred != 0 ||
                    output.SetMode3ResponseCategory != 0)) ||
            (output.LastPersistedState == 3 &&
                (output.OuterResultCategory == 0 ||
                    (output.InnerReplyPresent != 0) !=
                        (output.OperationResultCategory != 0) ||
                    ((output.SetMode3ResponseCategory != 0) !=
                        (output.InnerReplyPresent != 0 && output.TransferInvoked != 0 &&
                            output.OperationResultCategory == 1 && output.BytesTransferred == 1)))))
        {
            error = ERROR_INVALID_DATA;
            return false;
        }
        if (output.Win32Error != ERROR_SUCCESS)
        {
            error = output.Win32Error;
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    void PrintRecoveryStatus(const OperatorModeRecoveryResponse& response)
    {
        if (response.Disposition == 0)
        {
            std::wcout << L"journal=empty\n";
            return;
        }
        std::wcout << L"journal=operator_review_required"
            << L" state=" << RecoveryStateName(response.LastPersistedState)
            << L" sequence=" << response.Sequence
            << L" previous_sequence=" << response.PreviousSequence
            << L" inner_reply_present=" << response.InnerReplyPresent
            << L" outer_result=" << ResultCategoryName(response.OuterResultCategory)
            << L" operation_result=" << ResultCategoryName(response.OperationResultCategory)
            << L" transfer_invoked_known=" << response.TransferInvokedKnown
            << L" transfer_invoked=" << response.TransferInvoked
            << L" bytes_transferred=" << response.BytesTransferred
            << L" set_mode3_reply=" << (response.SetMode3ResponseCategory == 1 ? L"zero" :
                response.SetMode3ResponseCategory == 2 ? L"nonzero" : L"unknown")
            << L" get_mode_complete=" << response.GetModeTransferComplete
            << L" recorded_config=" << response.ActiveConfiguration
            << L" recorded_advertised_configs=" << response.AdvertisedConfigurationCount
            << L" recorded_ncm_descriptors=" << response.NcmFunctionalDescriptorCount
            << L" recorded_union_descriptors=" << response.CdcUnionDescriptorCount
            << L" recorded_union_pdo_candidates="
            << response.UnionFunctionPdoCandidateCount
            << L" recorded_fresh=" << response.FreshForCurrentAttachment
            << L" recorded_pnp_complete=" << response.PnpInventoryComplete
            << L" recorded_descriptors_complete=" << response.DescriptorCaptureComplete
            << L" recorded_target_bracketed=" << response.SameTargetBracketed
            << L" recorded_one_apple_target=" << response.ExactlyOneAppleTarget
            << L" recorded_one_ready_filter=" << response.ExactlyOneReadyModeFilter
            << L" previous_get_mode_baseline_matched="
            << response.PreviousGetModeBaselineMatched
            << L" post_observation_receipt=" << response.PostObservationReceiptPresent
            << L" post_observation_sequence=" << response.PostObservationSequence << L"\n";
    }

    int QueryRecoveryStatus()
    {
        OperatorModeRecoveryResponse response{};
        DWORD error = ERROR_SUCCESS;
        if (!FetchRecoveryStatus(response, error))
        {
            std::wcerr << L"Recovery status unavailable; no mode request was sent.\n";
            return 4;
        }
        PrintRecoveryStatus(response);
        return 0;
    }

    int CapturePostMode3Topology(uint64_t expectedSequence)
    {
        OperatorRequest request{};
        request.Size = sizeof(request);
        request.Version = c_OperatorPipeProtocolVersion;
        request.Operation = static_cast<uint32_t>(
            OperatorRequestKind::CapturePostMode3Topology);
        request.RequestId = 1;
        request.ExpectedSequence = expectedSequence;

        std::array<BYTE, c_OperatorPipeMaxResponseBytes> bytes{};
        DWORD returned = 0, error = ERROR_SUCCESS;
        if (!SendRequest(request, bytes, returned, error))
        {
            std::wcerr << L"Post-attempt topology request failed; Win32 error="
                << error << L"\n";
            return 2;
        }
        OperatorPostMode3TopologyResponse response{};
        if (returned != sizeof(response))
        {
            std::wcerr << L"Unexpected post-attempt topology response size.\n";
            return 3;
        }
        std::memcpy(&response, bytes.data(), sizeof(response));
        if (!ValidResponseHeader(response.Size, response.Version,
                response.Operation, response.RequestId, returned,
                request.Operation, sizeof(response)) ||
            response.PnpInventoryComplete > 1 ||
            response.DescriptorCaptureComplete > 1 ||
            response.SameTargetBracketed > 1 ||
            response.ExactlyOneAppleTarget > 1 ||
            response.ActiveConfigurationConsistent > 1 ||
            response.ConfigurationValue5Present > 1 ||
            response.ActiveConfiguration > 255 ||
            response.AdvertisedConfigurationCount > 255 ||
            response.NcmFunctionalDescriptorCount > 4096 ||
            response.CdcUnionDescriptorCount > 4096 ||
            response.Mi04PresentCount > 4096 ||
            response.Mi05PresentCount > 4096 ||
            response.Mi04Mi05ParentShapePairCount > 4096 ||
            response.HealthyMi04Mi05ParentShapePairCount >
                response.Mi04Mi05ParentShapePairCount ||
            response.BoundNcmInterfaceCount > 4096 ||
            response.UsbNcmServiceDevnodeCount > 4096 ||
            response.UsbNcmAppleParentMatchedDevnodeCount >
                response.UsbNcmServiceDevnodeCount ||
            response.UsbNcmParentCorrelationUnknownCount >
                response.UsbNcmServiceDevnodeCount ||
            response.UsbNcmAmbiguousParentMatchCount >
                response.UsbNcmServiceDevnodeCount ||
            response.UsbNcmHealthyAppleParentMatchedDevnodeCount >
                response.UsbNcmAppleParentMatchedDevnodeCount ||
            response.UsbNcmAppleParentMatchedProblemUnknownCount >
                response.UsbNcmAppleParentMatchedDevnodeCount ||
            response.UsbNcmHealthyAppleParentMatchedDevnodeCount +
                response.UsbNcmAppleParentMatchedProblemUnknownCount >
                response.UsbNcmAppleParentMatchedDevnodeCount ||
            (response.UsbNcmInventoryComplete &&
                (response.UsbNcmParentCorrelationUnknownCount != 0 ||
                    response.UsbNcmAmbiguousParentMatchCount != 0)) ||
            response.UsbNcmParentCorrelationUnknownCount +
                response.UsbNcmAmbiguousParentMatchCount +
                response.UsbNcmAppleParentMatchedDevnodeCount >
                response.UsbNcmServiceDevnodeCount ||
            response.UsbNcmInventoryComplete > 1 ||
            response.ProductionCandidateInventoryComplete > 1 ||
            response.ProductionDiscoverySucceeded > 1 ||
            response.ProductionJoinedFunctionCount > 4096 ||
            response.ProductionDiscoveryUnique > 1 ||
            response.ProductionFunctionCandidateCount > 4096 ||
            response.ProductionNoFunctionPathMatchCount > 4096 ||
            response.ProductionIncompletePathMatchCount > 4096 ||
            response.ProductionAmbiguousPathMatchCount > 4096 ||
            response.ProductionDescriptorInterfaceOverlapCount > 4096 ||
            response.ProductionExactlyOnePathPerInterfaceCount > 4096 ||
            response.PostObservationReceiptPersisted > 1 ||
            (response.ProductionCandidateInventoryComplete &&
                response.ProductionFunctionCandidateCount !=
                    response.ProductionNoFunctionPathMatchCount +
                    response.ProductionIncompletePathMatchCount +
                    response.ProductionAmbiguousPathMatchCount +
                    response.ProductionDescriptorInterfaceOverlapCount +
                    response.ProductionExactlyOnePathPerInterfaceCount) ||
            (!response.ProductionCandidateInventoryComplete &&
                response.ProductionFunctionCandidateCount != 0) ||
            (response.ProductionDiscoveryUnique &&
                (!response.ProductionDiscoverySucceeded ||
                    response.ProductionJoinedFunctionCount != 1)) ||
            (response.ProductionDiscoverySucceeded &&
                (!response.ProductionCandidateInventoryComplete ||
                    response.ProductionJoinedFunctionCount == 0)) ||
            (!response.ProductionDiscoverySucceeded &&
                response.ProductionJoinedFunctionCount != 0) ||
            response.OriginalConfigurationState > 5 ||
            response.OriginalConfigurationValue > 255 ||
            response.AltConfigurationState > 5 ||
            response.AltConfigurationValue > 255 ||
            response.DeviceParametersOriginalConfigurationState > 5 ||
            response.DeviceParametersOriginalConfigurationValue > 255 ||
            response.DeviceParametersAltConfigurationState > 5 ||
            response.DeviceParametersAltConfigurationValue > 255 ||
            response.LowerFiltersState > 5 ||
            response.LowerFiltersApplePresentParentCount > 4096 ||
            response.LowerFiltersOtherEntryCount > 4096 ||
            response.EnumeratorClassState > 5 ||
            response.EnumeratorClassRegistryType > 11 ||
            response.EnumeratorClassApprovedValue > 1 ||
            (response.OriginalConfigurationState != 1 &&
                response.OriginalConfigurationValue != 0) ||
            (response.AltConfigurationState != 1 &&
                response.AltConfigurationValue != 0) ||
            (response.DeviceParametersOriginalConfigurationState != 1 &&
                response.DeviceParametersOriginalConfigurationValue != 0) ||
            (response.DeviceParametersAltConfigurationState != 1 &&
                response.DeviceParametersAltConfigurationValue != 0))
        {
            std::wcerr << L"Invalid post-attempt topology response.\n";
            return 3;
        }
        if (response.Win32Error != ERROR_SUCCESS)
        {
            std::wcerr << L"Post-attempt topology unavailable; Win32 error="
                << response.Win32Error << L"\n";
            return 4;
        }
        if (response.Sequence != expectedSequence ||
            (response.LastPersistedState != 2 &&
                response.LastPersistedState != 3) ||
            response.PostObservationReceiptPersisted != 1)
        {
            std::wcerr << L"Journal sequence/state does not match the requested attempt.\n";
            return 3;
        }
        std::wcout << L"journal_state=" << RecoveryStateName(response.LastPersistedState)
            << L" sequence=" << response.Sequence
            << L" pnp_complete=" << response.PnpInventoryComplete
            << L" descriptors_complete=" << response.DescriptorCaptureComplete
            << L" target_bracketed=" << response.SameTargetBracketed
            << L" one_apple_target=" << response.ExactlyOneAppleTarget
            << L" active_config_consistent=" << response.ActiveConfigurationConsistent
            << L" config_value5_present=" << response.ConfigurationValue5Present
            << L" active_config=" << response.ActiveConfiguration
            << L" device_key_original_state=" << response.OriginalConfigurationState
            << L" device_key_original=" << response.OriginalConfigurationValue
            << L" device_key_alt_state=" << response.AltConfigurationState
            << L" device_key_alt=" << response.AltConfigurationValue
            << L" device_parameters_original_state="
            << response.DeviceParametersOriginalConfigurationState
            << L" device_parameters_original="
            << response.DeviceParametersOriginalConfigurationValue
            << L" device_parameters_alt_state="
            << response.DeviceParametersAltConfigurationState
            << L" device_parameters_alt="
            << response.DeviceParametersAltConfigurationValue
            << L" lower_filters_state=" << response.LowerFiltersState
            << L" apple_lower_filter_parents="
            << response.LowerFiltersApplePresentParentCount
            << L" other_lower_filter_entries=" << response.LowerFiltersOtherEntryCount
            << L" enumerator_class_state=" << response.EnumeratorClassState
            << L" enumerator_class_type=" << response.EnumeratorClassRegistryType
            << L" enumerator_class_approved="
            << response.EnumeratorClassApprovedValue
            << L" advertised_configs=" << response.AdvertisedConfigurationCount
            << L" ncm_descriptors=" << response.NcmFunctionalDescriptorCount
            << L" union_descriptors=" << response.CdcUnionDescriptorCount
            << L" mi04_present=" << response.Mi04PresentCount
            << L" mi05_present=" << response.Mi05PresentCount
            << L" mi04_mi05_parent_shape_pairs="
            << response.Mi04Mi05ParentShapePairCount
            << L" healthy_mi04_mi05_parent_shape_pairs="
            << response.HealthyMi04Mi05ParentShapePairCount
            << L" bound_ncm_interfaces=" << response.BoundNcmInterfaceCount
            << L" usbncm_service_devnodes="
            << response.UsbNcmServiceDevnodeCount
            << L" usbncm_apple_parent_matches="
            << response.UsbNcmAppleParentMatchedDevnodeCount
            << L" usbncm_parent_correlation_unknown="
            << response.UsbNcmParentCorrelationUnknownCount
            << L" usbncm_ambiguous_parent_matches="
            << response.UsbNcmAmbiguousParentMatchCount
            << L" usbncm_healthy_apple_parent_matches="
            << response.UsbNcmHealthyAppleParentMatchedDevnodeCount
            << L" usbncm_matched_problem_unknown="
            << response.UsbNcmAppleParentMatchedProblemUnknownCount
            << L" usbncm_inventory_complete="
            << response.UsbNcmInventoryComplete
            << L" production_candidate_inventory_complete="
            << response.ProductionCandidateInventoryComplete
            << L" production_discovery_succeeded="
            << response.ProductionDiscoverySucceeded
            << L" production_joined_function_count="
            << response.ProductionJoinedFunctionCount
            << L" production_discovery_unique="
            << response.ProductionDiscoveryUnique
            << L" production_function_candidates="
            << response.ProductionFunctionCandidateCount
            << L" production_candidate_no_paths="
            << response.ProductionNoFunctionPathMatchCount
            << L" production_candidate_incomplete_paths="
            << response.ProductionIncompletePathMatchCount
            << L" production_candidate_ambiguous_paths="
            << response.ProductionAmbiguousPathMatchCount
            << L" production_candidate_interface_overlap="
            << response.ProductionDescriptorInterfaceOverlapCount
            << L" production_candidate_one_path_per_interface="
            << response.ProductionExactlyOnePathPerInterfaceCount
            << L" post_observation_receipt_persisted="
            << response.PostObservationReceiptPersisted
            << L" mode_transition_proven=0"
            << L" physical_continuity_proven=0"
            << L" vendor_requests_sent=0" << L"\n";
        return response.PnpInventoryComplete && response.DescriptorCaptureComplete &&
            response.SameTargetBracketed && response.ExactlyOneAppleTarget &&
            response.ActiveConfigurationConsistent ? 0 : 5;
    }

    int CaptureBaseline()
    {
        std::wcout << L"This sends read-only GET_MODE only; no mode change is sent.\n"
            << L"Type ARM MODE3 to authorize this baseline capture: " << std::flush;
        std::wstring confirmation;
        if (!std::getline(std::wcin, confirmation) || confirmation != L"ARM MODE3")
        {
            std::wcerr << L"Confirmation did not match; no request was sent.\n";
            return 1;
        }

        OperatorRequest request{};
        request.Size = sizeof(request);
        request.Version = c_OperatorPipeProtocolVersion;
        request.Operation = static_cast<uint32_t>(
            OperatorRequestKind::CaptureReadOnlyModeBaseline);
        request.RequestId = 1;
        SetConfirmation(request, L"ARM MODE3");

        std::array<BYTE, c_OperatorPipeMaxResponseBytes> bytes{};
        DWORD returned = 0, error = ERROR_SUCCESS;
        if (!SendRequest(request, bytes, returned, error))
        {
            std::wcerr << L"Operator pipe request failed; Win32 error=" << error << L"\n";
            return 2;
        }
        OperatorModeBaselineResponse response{};
        if (returned != sizeof(response))
        {
            std::wcerr << L"Unexpected baseline response size.\n";
            return 3;
        }
        std::memcpy(&response, bytes.data(), sizeof(response));
        if (!ValidResponseHeader(response.Size, response.Version,
                response.Operation, response.RequestId, returned,
                request.Operation, sizeof(response)) ||
            !ValidBaselineDiagnostics(response) ||
            response.FreshForCurrentAttachment > 1 ||
            response.PnpInventoryComplete > 1 ||
            response.DescriptorCaptureComplete > 1 ||
            response.SameTargetBracketed > 1 ||
            response.ExactlyOneAppleTarget > 1 ||
            response.ExactlyOneReadyModeFilter > 1 ||
            response.PreviousGetModeBaselineMatched > 1 ||
            response.ActiveConfiguration > 255 ||
            response.AdvertisedConfigurationCount > 255 ||
            response.NcmFunctionalDescriptorCount > 4096 ||
            response.CdcUnionDescriptorCount > 4096 ||
            response.UnionFunctionPdoCandidateCount > 4096 ||
            response.OriginalConfigurationState > 5 ||
            response.OriginalConfigurationValue > 255 ||
            response.AltConfigurationState > 5 ||
            response.AltConfigurationValue > 255 ||
            response.DeviceParametersOriginalConfigurationState > 5 ||
            response.DeviceParametersOriginalConfigurationValue > 255 ||
            response.DeviceParametersAltConfigurationState > 5 ||
            response.DeviceParametersAltConfigurationValue > 255 ||
            response.LowerFiltersState > 5 ||
            response.LowerFiltersApplePresentParentCount > 4096 ||
            response.LowerFiltersOtherEntryCount > 4096 ||
            response.EnumeratorClassState > 5 ||
            response.EnumeratorClassRegistryType > 11 ||
            response.EnumeratorClassApprovedValue > 1 ||
            (response.OriginalConfigurationState != 1 &&
                response.OriginalConfigurationValue != 0) ||
            (response.AltConfigurationState != 1 &&
                response.AltConfigurationValue != 0) ||
            (response.DeviceParametersOriginalConfigurationState != 1 &&
                response.DeviceParametersOriginalConfigurationValue != 0) ||
            (response.DeviceParametersAltConfigurationState != 1 &&
                response.DeviceParametersAltConfigurationValue != 0))
        {
            std::wcerr << L"Invalid baseline response.\n";
            return 3;
        }
        PrintBaselineDiagnostics(response);
        if (response.Win32Error != ERROR_SUCCESS)
        {
            std::wcerr << L"Baseline capture did not complete; Win32 error="
                << response.Win32Error << L"\n";
            return 4;
        }
        std::wcout << L"fresh=" << response.FreshForCurrentAttachment
            << L" pnp_complete=" << response.PnpInventoryComplete
            << L" descriptors_complete=" << response.DescriptorCaptureComplete
            << L" same_target_bracketed=" << response.SameTargetBracketed
            << L" one_apple_target=" << response.ExactlyOneAppleTarget
            << L" one_ready_filter=" << response.ExactlyOneReadyModeFilter
            << L" previous_get_mode_baseline_matched="
            << response.PreviousGetModeBaselineMatched
            << L" active_config=" << response.ActiveConfiguration
            << L" advertised_configs=" << response.AdvertisedConfigurationCount
            << L" ncm_descriptors=" << response.NcmFunctionalDescriptorCount
            << L" union_descriptors=" << response.CdcUnionDescriptorCount
            << L" union_pdo_candidates="
            << response.UnionFunctionPdoCandidateCount
            << L" device_key_original_state=" << response.OriginalConfigurationState
            << L" device_key_original=" << response.OriginalConfigurationValue
            << L" device_key_alt_state=" << response.AltConfigurationState
            << L" device_key_alt=" << response.AltConfigurationValue
            << L" device_parameters_original_state="
            << response.DeviceParametersOriginalConfigurationState
            << L" device_parameters_original="
            << response.DeviceParametersOriginalConfigurationValue
            << L" device_parameters_alt_state="
            << response.DeviceParametersAltConfigurationState
            << L" device_parameters_alt="
            << response.DeviceParametersAltConfigurationValue
            << L" lower_filters_state=" << response.LowerFiltersState
            << L" apple_lower_filter_parents="
            << response.LowerFiltersApplePresentParentCount
            << L" other_lower_filter_entries=" << response.LowerFiltersOtherEntryCount
            << L" enumerator_class_state=" << response.EnumeratorClassState
            << L" enumerator_class_type=" << response.EnumeratorClassRegistryType
            << L" enumerator_class_approved="
            << response.EnumeratorClassApprovedValue << L"\n";
        return 0;
    }

    int ArmMode3()
    {
        OperatorModeRecoveryResponse recovery{};
        DWORD recoveryError = ERROR_SUCCESS;
        if (!FetchRecoveryStatus(recovery, recoveryError))
        {
            std::wcerr << L"Cannot inspect the previous transaction; no mode request was sent.\n";
            return 4;
        }
        PrintRecoveryStatus(recovery);
        if (recovery.Disposition == 1 &&
            (recovery.LastPersistedState == 2 || recovery.LastPersistedState == 3) &&
            (recovery.PostObservationReceiptPresent != 1 ||
                recovery.PostObservationSequence != recovery.Sequence))
        {
            std::wcerr << L"REARM requires a complete post-attempt topology observation for this journal sequence.\n";
            return 5;
        }
        const wchar_t* requiredPhrase = recovery.Disposition == 0
            ? L"ARM MODE3" : L"REARM MODE3";
        std::wcout << L"Review the journal state above. The service will capture a fresh config-1 baseline.\n"
            << L"Type " << requiredPhrase << L" to continue: " << std::flush;
        std::wstring confirmation;
        if (!std::getline(std::wcin, confirmation) || confirmation != requiredPhrase)
        {
            std::wcerr << L"Confirmation did not match; no request was sent.\n";
            return 1;
        }

        OperatorRequest request{};
        request.Size = sizeof(request);
        request.Version = c_OperatorPipeProtocolVersion;
        request.Operation = static_cast<uint32_t>(OperatorRequestKind::ArmMode3);
        request.RequestId = 1;
        SetConfirmation(request, confirmation);

        std::array<BYTE, c_OperatorPipeMaxResponseBytes> bytes{};
        DWORD returned = 0, error = ERROR_SUCCESS;
        if (!SendRequest(request, bytes, returned, error))
        {
            std::wcerr << L"Operator pipe request failed; Win32 error=" << error << L"\n";
            return 2;
        }
        OperatorModeBaselineResponse response{};
        if (returned != sizeof(response))
        {
            std::wcerr << L"Unexpected arm response size.\n";
            return 3;
        }
        std::memcpy(&response, bytes.data(), sizeof(response));
        if (!ValidResponseHeader(response.Size, response.Version,
                response.Operation, response.RequestId, returned,
                request.Operation, sizeof(response)) ||
            !ValidBaselineDiagnostics(response) ||
            response.FreshForCurrentAttachment > 1 ||
            response.PnpInventoryComplete > 1 ||
            response.DescriptorCaptureComplete > 1 ||
            response.SameTargetBracketed > 1 ||
            response.ExactlyOneAppleTarget > 1 ||
            response.ExactlyOneReadyModeFilter > 1 ||
            response.PreviousGetModeBaselineMatched > 1 ||
            response.ActiveConfiguration > 255 ||
            response.AdvertisedConfigurationCount > 255 ||
            response.NcmFunctionalDescriptorCount > 4096 ||
            response.CdcUnionDescriptorCount > 4096 ||
            response.UnionFunctionPdoCandidateCount > 4096 ||
            response.OriginalConfigurationState > 5 ||
            response.OriginalConfigurationValue > 255 ||
            response.AltConfigurationState > 5 ||
            response.AltConfigurationValue > 255 ||
            response.DeviceParametersOriginalConfigurationState > 5 ||
            response.DeviceParametersOriginalConfigurationValue > 255 ||
            response.DeviceParametersAltConfigurationState > 5 ||
            response.DeviceParametersAltConfigurationValue > 255 ||
            response.LowerFiltersState > 5 ||
            response.LowerFiltersApplePresentParentCount > 4096 ||
            response.LowerFiltersOtherEntryCount > 4096 ||
            response.EnumeratorClassState > 5 ||
            response.EnumeratorClassRegistryType > 11 ||
            response.EnumeratorClassApprovedValue > 1 ||
            (response.OriginalConfigurationState != 1 &&
                response.OriginalConfigurationValue != 0) ||
            (response.AltConfigurationState != 1 &&
                response.AltConfigurationValue != 0) ||
            (response.DeviceParametersOriginalConfigurationState != 1 &&
                response.DeviceParametersOriginalConfigurationValue != 0) ||
            (response.DeviceParametersAltConfigurationState != 1 &&
                response.DeviceParametersAltConfigurationValue != 0))
        {
            std::wcerr << L"Invalid arm response.\n";
            return 3;
        }
        PrintBaselineDiagnostics(response);
        if (response.Win32Error != ERROR_SUCCESS)
        {
            std::wcerr << L"Mode-3 arm failed; Win32 error="
                << response.Win32Error << L"\n";
            return 4;
        }
        std::wcout << L"armed=1 fresh=" << response.FreshForCurrentAttachment
            << L" pnp_complete=" << response.PnpInventoryComplete
            << L" descriptors_complete=" << response.DescriptorCaptureComplete
            << L" same_target_bracketed=" << response.SameTargetBracketed
            << L" one_apple_target=" << response.ExactlyOneAppleTarget
            << L" one_ready_filter=" << response.ExactlyOneReadyModeFilter
            << L" previous_get_mode_baseline_matched="
            << response.PreviousGetModeBaselineMatched
            << L" active_config=" << response.ActiveConfiguration
            << L" advertised_configs=" << response.AdvertisedConfigurationCount
            << L" ncm_descriptors=" << response.NcmFunctionalDescriptorCount
            << L" union_descriptors=" << response.CdcUnionDescriptorCount
            << L" union_pdo_candidates="
            << response.UnionFunctionPdoCandidateCount
            << L" device_key_original_state=" << response.OriginalConfigurationState
            << L" device_key_original=" << response.OriginalConfigurationValue
            << L" device_key_alt_state=" << response.AltConfigurationState
            << L" device_key_alt=" << response.AltConfigurationValue
            << L" device_parameters_original_state="
            << response.DeviceParametersOriginalConfigurationState
            << L" device_parameters_original="
            << response.DeviceParametersOriginalConfigurationValue
            << L" device_parameters_alt_state="
            << response.DeviceParametersAltConfigurationState
            << L" device_parameters_alt="
            << response.DeviceParametersAltConfigurationValue
            << L" lower_filters_state=" << response.LowerFiltersState
            << L" apple_lower_filter_parents="
            << response.LowerFiltersApplePresentParentCount
            << L" other_lower_filter_entries=" << response.LowerFiltersOtherEntryCount
            << L" enumerator_class_state=" << response.EnumeratorClassState
            << L" enumerator_class_type=" << response.EnumeratorClassRegistryType
            << L" enumerator_class_approved="
            << response.EnumeratorClassApprovedValue << L"\n"
            << L"No SET_MODE3 request was sent. A separate explicit commit is required.\n";
        return 0;
    }

    int CommitMode3()
    {
        std::wcout << L"This sends exactly one SET_MODE3 request and may disconnect/re-enumerate the iPad.\n"
            << L"Confirm the intended iPad is attached and the config-1 baseline is still current.\n"
            << L"Type COMMIT MODE3 to continue: " << std::flush;
        std::wstring confirmation;
        if (!std::getline(std::wcin, confirmation) || confirmation != L"COMMIT MODE3")
        {
            std::wcerr << L"Confirmation did not match; no request was sent.\n";
            return 1;
        }

        OperatorRequest request{};
        request.Size = sizeof(request);
        request.Version = c_OperatorPipeProtocolVersion;
        request.Operation = static_cast<uint32_t>(OperatorRequestKind::CommitMode3);
        request.RequestId = 1;
        SetConfirmation(request, confirmation);
        std::array<BYTE, c_OperatorPipeMaxResponseBytes> bytes{};
        DWORD returned = 0, error = ERROR_SUCCESS;
        if (!SendRequest(request, bytes, returned, error))
        {
            std::wcerr << L"Operator pipe request failed; Win32 error=" << error << L"\n";
            return 2;
        }
        OperatorMode3AttemptResponse response{};
        if (returned != sizeof(response))
        {
            std::wcerr << L"Unexpected mode-transition response size.\n";
            return 3;
        }
        std::memcpy(&response, bytes.data(), sizeof(response));
        if (!ValidResponseHeader(response.Size, response.Version,
                response.Operation, response.RequestId, returned,
                request.Operation, sizeof(response)) ||
            response.JournalCommitComplete > 1 ||
            response.FilterIoctlInvoked > 1 || response.ReplyRecorded > 1 ||
            response.TransferInvokedKnown > 1 || response.TransferInvoked > 1 ||
            response.BytesTransferred > 1 ||
            response.SetMode3ResponseCategory > 2 ||
            (response.TransferInvoked && !response.TransferInvokedKnown) ||
            (!response.TransferInvokedKnown && response.TransferInvoked) ||
            (response.ReplyRecorded && !response.FilterIoctlInvoked) ||
            (response.TransferInvokedKnown && !response.FilterIoctlInvoked) ||
            (response.BytesTransferred != 0 &&
                (!response.FilterIoctlInvoked || !response.TransferInvokedKnown ||
                    !response.TransferInvoked)) ||
            (response.SetMode3ResponseCategory != 0 &&
                (!response.ReplyRecorded || !response.TransferInvoked ||
                    response.OperationStatus < 0 || response.BytesTransferred != 1)) ||
            ((response.SetMode3ResponseCategory != 0) !=
                (response.ReplyRecorded && response.TransferInvoked &&
                    response.OperationStatus >= 0 && response.BytesTransferred == 1)) ||
            (!response.JournalCommitComplete && (response.FilterIoctlInvoked ||
                response.ReplyRecorded || response.TransferInvokedKnown ||
                response.TransferInvoked || response.BytesTransferred != 0 ||
                response.SetMode3ResponseCategory != 0)))
        {
            std::wcerr << L"Invalid mode-transition response.\n";
            return 3;
        }
        std::wcout << L"journal_commit=" << response.JournalCommitComplete
            << L" filter_ioctl_invoked=" << response.FilterIoctlInvoked
            << L" reply_recorded=" << response.ReplyRecorded
            << L" transfer_invoked_known=" << response.TransferInvokedKnown
            << L" transfer_invoked=" << response.TransferInvoked
            << L" bytes_transferred=" << response.BytesTransferred
            << L" set_mode3_reply=" << (response.SetMode3ResponseCategory == 1 ? L"zero" :
                response.SetMode3ResponseCategory == 2 ? L"nonzero" : L"unknown")
            << L" operation_status=" << response.OperationStatus
            << L" outer_win32_error=" << response.OuterWin32Error
            << L" win32_error=" << response.Win32Error << L"\n";
        if (!response.ReplyRecorded)
            std::wcerr << L"The journal requires operator review; do not retry automatically.\n";
        return response.Win32Error == ERROR_SUCCESS && response.ReplyRecorded ? 0 : 4;
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 3 && std::wstring_view(argv[1]) == L"--observe-post-mode3")
    {
        try
        {
            size_t parsed = 0;
            const uint64_t sequence = std::stoull(argv[2], &parsed, 10);
            if (sequence == 0 || parsed != std::wcslen(argv[2]))
            {
                std::wcerr << L"Expected a nonzero journal sequence.\n";
                return 64;
            }
            return CapturePostMode3Topology(sequence);
        }
        catch (...)
        {
            std::wcerr << L"Expected a nonzero journal sequence.\n";
            return 64;
        }
    }
    if (argc != 2)
    {
        std::wcerr << L"Usage: OpenSidecarModeClient.exe --status | "
            << L"--recovery-status | --capture-readonly-mode-baseline | "
            << L"--arm-mode3 | --commit-mode3 | "
            << L"--observe-post-mode3 <journal-sequence>\n";
        return 64;
    }
    const std::wstring_view command(argv[1]);
    if (command == L"--status") return QueryStatus();
    if (command == L"--recovery-status") return QueryRecoveryStatus();
    if (command == L"--capture-readonly-mode-baseline") return CaptureBaseline();
    if (command == L"--arm-mode3") return ArmMode3();
    if (command == L"--commit-mode3") return CommitMode3();
    std::wcerr << L"Unknown command.\n";
    return 64;
}

