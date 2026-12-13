#pragma once

#include <windows.h>

#include <cstdint>

namespace OpenSidecar::ModeService
{
    inline constexpr wchar_t c_LocalOperatorPipeName[] =
        L"\\\\.\\pipe\\OpenSidecar.ModeOwner.v3";

    // v10: the baseline/arm response carries sanitized GET_MODE diagnostics.
    inline constexpr uint32_t c_OperatorPipeProtocolVersion = 10;

    enum class OperatorRequestKind : uint32_t
    {
        QueryServiceStatus = 1,
        CaptureReadOnlyModeBaseline = 2,
        ArmMode3 = 3,
        CommitMode3 = 4,
        QueryMode3Recovery = 5,
        CapturePostMode3Topology = 6,
    };

#pragma pack(push, 1)
    struct OperatorRequest final
    {
        uint32_t Size;
        uint32_t Version;
        uint32_t Operation;
        uint32_t RequestId;
        uint32_t Reserved;
        uint64_t ExpectedSequence;
        wchar_t Confirmation[16];
    };

    struct OperatorStatusResponse final
    {
        uint32_t Size;
        uint32_t Version;
        uint32_t Operation;
        uint32_t RequestId;
        uint32_t ServiceState;
        uint32_t LastError;
        uint32_t TopologyObserverStarted;
        uint32_t Reserved;
    };

    struct OperatorModeBaselineResponse final
    {
        uint32_t Size;
        uint32_t Version;
        uint32_t Operation;
        uint32_t RequestId;
        uint32_t Win32Error;
        uint32_t FreshForCurrentAttachment;
        uint32_t PnpInventoryComplete;
        uint32_t DescriptorCaptureComplete;
        uint32_t SameTargetBracketed;
        uint32_t ExactlyOneAppleTarget;
        uint32_t ExactlyOneReadyModeFilter;
        uint32_t PreviousGetModeBaselineMatched;
        uint32_t ActiveConfiguration;
        uint32_t AdvertisedConfigurationCount;
        uint32_t NcmFunctionalDescriptorCount;
        uint32_t CdcUnionDescriptorCount;
        uint32_t UnionFunctionPdoCandidateCount;
        uint32_t OriginalConfigurationState;
        uint32_t OriginalConfigurationValue;
        uint32_t AltConfigurationState;
        uint32_t AltConfigurationValue;
        uint32_t DeviceParametersOriginalConfigurationState;
        uint32_t DeviceParametersOriginalConfigurationValue;
        uint32_t DeviceParametersAltConfigurationState;
        uint32_t DeviceParametersAltConfigurationValue;
        uint32_t LowerFiltersState;
        uint32_t LowerFiltersApplePresentParentCount;
        uint32_t LowerFiltersOtherEntryCount;
        uint32_t EnumeratorClassState;
        uint32_t EnumeratorClassRegistryType;
        uint32_t EnumeratorClassApprovedValue;
        // Sanitized diagnostics (GetModeBaselineDiagnostics): where a failed
        // request stopped, the filter's inner NTSTATUS, two byte counts and
        // the validator's rejected-check bitmask. No reply or token bytes.
        uint32_t FailurePoint;
        int32_t FilterOperationStatus;
        uint32_t FilterBytesTransferred;
        uint32_t FilterBytesReturned;
        uint32_t ValidatorChecks;
    };

    struct OperatorMode3AttemptResponse final
    {
        uint32_t Size;
        uint32_t Version;
        uint32_t Operation;
        uint32_t RequestId;
        uint32_t Win32Error;
        uint32_t JournalCommitComplete;
        uint32_t FilterIoctlInvoked;
        uint32_t ReplyRecorded;
        uint32_t TransferInvokedKnown;
        uint32_t TransferInvoked;
        uint32_t BytesTransferred;
        uint32_t SetMode3ResponseCategory; // 0=unknown, 1=zero, 2=nonzero
        int32_t OperationStatus;
        uint32_t OuterWin32Error;
    };

    // Sanitized recovery view. It deliberately omits the persisted opaque
    // GET_MODE bytes, SET reply bytes, device/peer identifiers, and ephemeral
    // filter attachment token.
    struct OperatorModeRecoveryResponse final
    {
        uint32_t Size;
        uint32_t Version;
        uint32_t Operation;
        uint32_t RequestId;
        uint32_t Win32Error;
        uint32_t Disposition; // 0=empty, 1=operator review required
        uint32_t LastPersistedState; // 0=none, 1=armed, 2=may-have-been-sent, 3=reply-recorded
        uint64_t Sequence;
        uint64_t PreviousSequence;
        uint32_t InnerReplyPresent;
        uint32_t OuterResultCategory; // 0=unavailable, 1=succeeded, 2=failed
        uint32_t OperationResultCategory; // 0=unavailable, 1=succeeded, 2=failed
        uint32_t TransferInvokedKnown;
        uint32_t TransferInvoked;
        uint32_t BytesTransferred;
        uint32_t SetMode3ResponseCategory; // 0=unknown, 1=zero, 2=nonzero
        uint32_t GetModeTransferComplete;
        uint32_t FreshForCurrentAttachment;
        uint32_t PnpInventoryComplete;
        uint32_t DescriptorCaptureComplete;
        uint32_t SameTargetBracketed;
        uint32_t ExactlyOneAppleTarget;
        uint32_t ExactlyOneReadyModeFilter;
        uint32_t PreviousGetModeBaselineMatched;
        uint32_t PostObservationReceiptPresent;
        uint64_t PostObservationSequence;
        uint32_t ActiveConfiguration;
        uint32_t AdvertisedConfigurationCount;
        uint32_t NcmFunctionalDescriptorCount;
        uint32_t CdcUnionDescriptorCount;
        uint32_t UnionFunctionPdoCandidateCount;
    };

    struct OperatorPostMode3TopologyResponse final
    {
        uint32_t Size;
        uint32_t Version;
        uint32_t Operation;
        uint32_t RequestId;
        uint32_t Win32Error;
        uint32_t LastPersistedState;
        uint64_t Sequence;
        uint32_t PnpInventoryComplete;
        uint32_t DescriptorCaptureComplete;
        uint32_t SameTargetBracketed;
        uint32_t ExactlyOneAppleTarget;
        uint32_t ActiveConfigurationConsistent;
        uint32_t ConfigurationValue5Present;
        uint32_t ActiveConfiguration;
        uint32_t AdvertisedConfigurationCount;
        uint32_t NcmFunctionalDescriptorCount;
        uint32_t CdcUnionDescriptorCount;
        uint32_t Mi04PresentCount;
        uint32_t Mi05PresentCount;
        uint32_t Mi04Mi05ParentShapePairCount;
        uint32_t HealthyMi04Mi05ParentShapePairCount;
        uint32_t BoundNcmInterfaceCount;
        uint32_t ProductionCandidateInventoryComplete;
        uint32_t ProductionDiscoverySucceeded;
        uint32_t ProductionJoinedFunctionCount;
        uint32_t ProductionDiscoveryUnique;
        uint32_t ProductionFunctionCandidateCount;
        uint32_t ProductionNoFunctionPathMatchCount;
        uint32_t ProductionIncompletePathMatchCount;
        uint32_t ProductionAmbiguousPathMatchCount;
        uint32_t ProductionDescriptorInterfaceOverlapCount;
        uint32_t ProductionExactlyOnePathPerInterfaceCount;
        uint32_t PostObservationReceiptPersisted;
        uint32_t UsbNcmServiceDevnodeCount;
        uint32_t UsbNcmAppleParentMatchedDevnodeCount;
        uint32_t UsbNcmParentCorrelationUnknownCount;
        uint32_t UsbNcmAmbiguousParentMatchCount;
        uint32_t UsbNcmHealthyAppleParentMatchedDevnodeCount;
        uint32_t UsbNcmAppleParentMatchedProblemUnknownCount;
        uint32_t UsbNcmInventoryComplete;
        uint32_t OriginalConfigurationState;
        uint32_t OriginalConfigurationValue;
        uint32_t AltConfigurationState;
        uint32_t AltConfigurationValue;
        uint32_t DeviceParametersOriginalConfigurationState;
        uint32_t DeviceParametersOriginalConfigurationValue;
        uint32_t DeviceParametersAltConfigurationState;
        uint32_t DeviceParametersAltConfigurationValue;
        uint32_t LowerFiltersState;
        uint32_t LowerFiltersApplePresentParentCount;
        uint32_t LowerFiltersOtherEntryCount;
        uint32_t EnumeratorClassState;
        uint32_t EnumeratorClassRegistryType;
        uint32_t EnumeratorClassApprovedValue;
    };
#pragma pack(pop)

    static_assert(sizeof(OperatorRequest) == 60);
    static_assert(sizeof(OperatorStatusResponse) == 32);
    static_assert(sizeof(OperatorModeBaselineResponse) == 144);
    // Mirrors ModeOwner's GetModeBaselineFailurePoint / validator-check
    // ranges (the service static_asserts that they agree).
    inline constexpr uint32_t c_OperatorBaselineFailurePointMax = 16;
    inline constexpr uint32_t c_OperatorBaselineValidatorCheckMask = 0x3FFF;
    static_assert(sizeof(OperatorMode3AttemptResponse) == 56);
    static_assert(sizeof(OperatorModeRecoveryResponse) == 136);
    static_assert(sizeof(OperatorPostMode3TopologyResponse) == 220);
    inline constexpr auto c_OperatorPipeBaseMaxResponseBytes =
        sizeof(OperatorPostMode3TopologyResponse) >
            sizeof(OperatorModeRecoveryResponse)
        ? sizeof(OperatorPostMode3TopologyResponse)
        : sizeof(OperatorModeRecoveryResponse);
    inline constexpr auto c_OperatorPipeMaxResponseBytes =
        c_OperatorPipeBaseMaxResponseBytes > sizeof(OperatorModeBaselineResponse)
        ? c_OperatorPipeBaseMaxResponseBytes
        : sizeof(OperatorModeBaselineResponse);

    // The service must call this before accepting a connection. The pipe ACL
    // admits only SYSTEM and Administrators, and remote clients are rejected.
    HANDLE CreateLocalOperatorPipe(DWORD& error) noexcept;
    // Call on a dedicated client-request thread. If RevertToSelf fails, the
    // caller must not reuse that thread and must stop the service.
    bool ValidateElevatedLocalOperator(HANDLE connectedPipe,
        bool& fatalRevertFailure, DWORD& error) noexcept;
    bool IsValidStatusRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept;
    bool IsValidBaselineRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept;
    bool IsValidArmMode3Request(const OperatorRequest& request,
        DWORD bytesRead) noexcept;
    bool IsValidCommitMode3Request(const OperatorRequest& request,
        DWORD bytesRead) noexcept;
    bool IsValidRecoveryStatusRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept;
    bool IsValidPostMode3TopologyRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept;
}
