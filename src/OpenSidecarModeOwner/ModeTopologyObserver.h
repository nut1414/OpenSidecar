#pragma once

#include "ModeOwnerJournal.h"

#include <cfgmgr32.h>
#include <mutex>
#include <string>

namespace OpenSidecar::ModeOwner
{
    struct Mode3AttemptSummary final
    {
        bool JournalCommitComplete = false;
        bool FilterIoctlInvoked = false;
        bool ReplyRecorded = false;
        bool TransferInvokedKnown = false;
        bool TransferInvoked = false;
        ULONG BytesTransferred = 0;
        // Sanitized SET_MODE3 response: 0 unknown, 1 zero, 2 nonzero.
        ULONG ResponseCategory = 0;
        LONG OperationStatus = 0;
        DWORD OuterWin32Error = ERROR_SUCCESS;
    };

    // Sanitized host-local snapshot taken after a journaled mode attempt.
    // It deliberately carries no device paths, IDs, descriptor bytes, or
    // mode-transfer payloads. It does not prove physical continuity across
    // re-enumeration.
    struct PostMode3TopologySummary final
    {
        bool PnpInventoryComplete = false;
        bool DescriptorCaptureComplete = false;
        bool SameTargetBracketed = false;
        bool ExactlyOneAppleTarget = false;
        bool ActiveConfigurationConsistent = false;
        bool ConfigurationValue5Present = false;
        ULONG ActiveConfiguration = 0;
        ULONG AdvertisedConfigurationCount = 0;
        ULONG NcmFunctionalDescriptorCount = 0;
        ULONG CdcUnionDescriptorCount = 0;
        ULONG Mi04PresentCount = 0;
        ULONG Mi05PresentCount = 0;
        // These are MI-number/parent health shapes from the passive PnP
        // inventory, not CDC Union-validated NCM function joins.
        ULONG Mi04Mi05ParentShapePairCount = 0;
        ULONG HealthyMi04Mi05ParentShapePairCount = 0;
        ULONG BoundNcmInterfaceCount = 0;
        // Inbox UsbNcm devnodes are service-filtered by Configuration
        // Manager and correlated to the current Apple parent chain. This is
        // separate from BoundNcmInterfaceCount, which is WinUSB-only.
        ULONG UsbNcmServiceDevnodeCount = 0;
        ULONG UsbNcmAppleParentMatchedDevnodeCount = 0;
        ULONG UsbNcmParentCorrelationUnknownCount = 0;
        ULONG UsbNcmAmbiguousParentMatchCount = 0;
        ULONG UsbNcmHealthyAppleParentMatchedDevnodeCount = 0;
        ULONG UsbNcmAppleParentMatchedProblemUnknownCount = 0;
        bool UsbNcmInventoryComplete = false;
        // Result of the same descriptor-to-PDO discovery routine used by the
        // production host. This does not open an interface or establish NCM
        // negotiation/session readiness.
        bool ProductionCandidateInventoryComplete = false;
        bool ProductionDiscoverySucceeded = false;
        ULONG ProductionJoinedFunctionCount = 0;
        bool ProductionDiscoveryUnique = false;
        // Sanitized per-function descriptor-to-registered-path outcome
        // histogram. These rows describe candidate joins only; no function
        // is selected or opened by the topology observer.
        ULONG ProductionFunctionCandidateCount = 0;
        ULONG ProductionNoFunctionPathMatchCount = 0;
        ULONG ProductionIncompletePathMatchCount = 0;
        ULONG ProductionAmbiguousPathMatchCount = 0;
        ULONG ProductionDescriptorInterfaceOverlapCount = 0;
        ULONG ProductionExactlyOnePathPerInterfaceCount = 0;
        // These are separate USBCCGP/PnP registry observations, not USB
        // configuration-selection outcomes. State values match
        // NativeSidecarPnpReadinessSnapshot::RegistryValueState.
        ULONG OriginalConfigurationState = 0;
        ULONG OriginalConfigurationValue = 0;
        ULONG AltConfigurationState = 0;
        ULONG AltConfigurationValue = 0;
        ULONG DeviceParametersOriginalConfigurationState = 0;
        ULONG DeviceParametersOriginalConfigurationValue = 0;
        ULONG DeviceParametersAltConfigurationState = 0;
        ULONG DeviceParametersAltConfigurationValue = 0;
        ULONG LowerFiltersState = 0;
        ULONG LowerFiltersApplePresentParentCount = 0;
        ULONG LowerFiltersOtherEntryCount = 0;
        ULONG EnumeratorClassState = 0;
        ULONG EnumeratorClassRegistryType = 0;
        ULONG EnumeratorClassApprovedValue = 0;
    };

    // Where the pre-transition topology check stopped, with the descriptor
    // reader's own step when that is where it failed. Numbers only: no IDs,
    // paths or descriptor bytes. (Stage A8, 2026-11-04: the baseline stopped
    // at this check with ERROR_INVALID_DATA before any GET_MODE.)
    enum class PreTopologyStep : uint32_t
    {
        None = 0,
        ObserverState = 1,
        UniqueTargetBefore = 2,
        DescriptorTopology = 3,
        PnpQuery = 4,
        PnpIncomplete = 5,        // Expected/Actual: see PnpAppleCount, PnpInventoryComplete
        UniqueTargetAfter = 6,
        BracketChanged = 7,
        BaselineShape = 8,        // config 1 / 4 configurations / no NCM or Union
    };
    inline constexpr uint32_t c_PreTopologyStepMax = 8;
    struct PreTopologyDiagnostics final
    {
        uint32_t Step = 0;
        uint32_t Win32Error = 0;
        uint32_t DescriptorStep = 0;
        uint32_t DescriptorOrdinal = 0;
        uint32_t DescriptorExpected = 0;
        uint32_t DescriptorActual = 0;
        uint32_t PnpInventoryComplete = 0;
        uint32_t PnpAppleCount = 0;
        uint32_t PnpExpectedParentPresent = 0;
        uint32_t ActiveConfiguration = 0;
        uint32_t AdvertisedConfigurationCount = 0;
        uint32_t NcmFunctionalDescriptorCount = 0;
        uint32_t CdcUnionDescriptorCount = 0;
    };

    // Owns the PnP notification registration and the only producer of the
    // pre-transition topology token. Device paths/IDs and descriptor bytes are
    // retained only during CapturePreTransitionTopology.
    class ModeTopologyObserver final
    {
    public:
        ModeTopologyObserver() noexcept = default;
        ~ModeTopologyObserver();
        ModeTopologyObserver(const ModeTopologyObserver&) = delete;
        ModeTopologyObserver& operator=(const ModeTopologyObserver&) = delete;

        bool Start(DWORD& error) noexcept;
        void Stop() noexcept;

        bool CapturePreTransitionTopology(
            BracketedPreTransitionTopology& output, DWORD& error) noexcept;
        // Performs two same-target PnP/hub brackets around the read-only
        // GET_MODE IOCTL while holding the observer's service operation lock.
        // This method sends a USB vendor request and must remain behind the
        // service's explicit operator-authorization gate.
        // diagnostics, when supplied, records where a failed capture stopped
        // (sanitized: no reply bytes, token or identifiers).
        bool CaptureReadOnlyModeBaseline(const wchar_t* operatorConfirmation,
            HANDLE cancellationEvent, CapturedGetModeBaseline& output,
            DWORD& error,
            GetModeBaselineDiagnostics* diagnostics = nullptr) noexcept;
        // Executes the one already-armed mode transition as a single trusted
        // operation. It keeps the attachment generation private, takes a new
        // topology bracket, durably commits before the single filter IOCTL,
        // and journals the result. After commit, cancellation is ignored until
        // the attempt result has been recorded; a failed/ambiguous result is
        // never retried automatically.
        bool ExecuteMode3Once(ModeTransitionCoordinator& coordinator,
            ArmedOperation& operation, HANDLE cancellationEvent,
            Mode3AttemptSummary& output, DWORD& error) noexcept;
        // Captures the current host-local topology after a caller has checked
        // and tied the journal sequence/state to the operator request. This
        // performs only bounded standard descriptor reads and read-only PnP
        // inventory; it never sends GET_MODE or SET_MODE3. A changed
        // notification generation during this snapshot fails closed.
        // Produces receiptEvidence only for a complete stable same-target
        // snapshot. The service must bind it to the exact journal sequence;
        // the evidence itself carries no target identity.
        bool CapturePostMode3Topology(HANDLE cancellationEvent,
            PostMode3TopologySummary& output,
            PostMode3ObservationEvidence& receiptEvidence,
            DWORD& error) noexcept;
        // Checks only whether a matching PnP notification changed the observer
        // epoch. It is not proof that the same attachment is still present;
        // callers must take a fresh bracketed PnP/hub snapshot at the guarded
        // operation boundary.
        bool HasUnchangedNotificationEpoch(
            const BracketedPreTransitionTopology& topology) const noexcept;
        // Read-only diagnostic: runs the same bracketed PnP + hub-descriptor
        // check the baseline uses, records where it stopped, and discards the
        // token. Never sends GET_MODE or SET_MODE3 and never opens the filter.
        bool DiagnosePreTransitionTopology(HANDLE cancellationEvent,
            PreTopologyDiagnostics& output) noexcept;

    private:
        struct TargetSnapshot final
        {
            std::wstring InstanceId;
            std::wstring ParentInstanceId;
            GUID ContainerId{};
            DWORD Port = 0;
        };

        struct NotificationState;
        bool CapturePreTransitionTopologyLocked(
            BracketedPreTransitionTopology& output,
            TargetSnapshot* targetSnapshot, HANDLE cancellationEvent,
            DWORD& error, PreTopologyDiagnostics* diagnostics = nullptr) noexcept;
        static DWORD CALLBACK OnNotification(HCMNOTIFICATION notification,
            PVOID context, CM_NOTIFY_ACTION action,
            PCM_NOTIFY_EVENT_DATA eventData, DWORD eventDataSize) noexcept;
        static void InvalidateGeneration(NotificationState* state) noexcept;

        mutable std::mutex m_CaptureMutex;
        NotificationState* m_State = nullptr;
        HCMNOTIFICATION m_Notification = nullptr;
        bool m_Started = false;
    };
}
