#pragma once

#include <windows.h>

#include <cstdint>
#include <atomic>
#include <mutex>

namespace OpenSidecar::ModeOwner
{
    enum class PersistedState : uint32_t
    {
        Armed = 1,
        MayHaveBeenSent = 2,
        ReplyRecorded = 3,
    };

    enum class RecoveryDisposition : uint32_t
    {
        Empty = 0,
        OperatorReviewRequired = 1,
    };

    class ModeTransitionCoordinator;
    class GetModeReplyValidator;
    class ModeTopologyObserver;
    class ModeFilterClient;

    // Sanitized topology evidence supplied by a separate, read-only observer.
    // PreviousGetModeBaselineMatched is set only by the coordinator after it
    // compares the fresh opaque GET_MODE reply with the journal. This structure
    // contains no device paths, PnP IDs, ContainerIds, serials, peer IDs, or
    // session/key material.
    struct FreshTopologyEvidence final
    {
        bool FreshForCurrentAttachment = false;
        bool PnpInventoryComplete = false;
        bool DescriptorCaptureComplete = false;
        bool SameTargetBracketed = false;
        bool ExactlyOneAppleTarget = false;
        bool ExactlyOneReadyModeFilter = false;
        // True only when this current GET_MODE baseline matched the previous
        // journal's opaque GET_MODE bytes. It is not a post-observation receipt.
        bool PreviousGetModeBaselineMatched = false;
        uint32_t ActiveConfiguration = 0;
        uint32_t AdvertisedConfigurationCount = 0;
        uint32_t NcmFunctionalDescriptorCount = 0;
        uint32_t CdcUnionDescriptorCount = 0;
        uint32_t UnionFunctionPdoCandidateCount = 0;
        // Host-local policy observations are reported separately from USB
        // descriptor topology. RegistryValueState values use the stable
        // NativeSidecarPnpReadinessSnapshot enum: 0 unknown, 1 present,
        // 2 absent, 3 malformed, 4 read error, 5 ambiguous. These fields are
        // not persisted in the transaction journal and never authorize a
        // registry or filter change.
        uint32_t OriginalConfigurationState = 0;
        uint32_t OriginalConfigurationValue = 0;
        uint32_t AltConfigurationState = 0;
        uint32_t AltConfigurationValue = 0;
        uint32_t DeviceParametersOriginalConfigurationState = 0;
        uint32_t DeviceParametersOriginalConfigurationValue = 0;
        uint32_t DeviceParametersAltConfigurationState = 0;
        uint32_t DeviceParametersAltConfigurationValue = 0;
        uint32_t LowerFiltersState = 0;
        uint32_t LowerFiltersApplePresentParentCount = 0;
        uint32_t LowerFiltersOtherEntryCount = 0;
        uint32_t EnumeratorClassState = 0;
        uint32_t EnumeratorClassRegistryType = 0;
        uint32_t EnumeratorClassApprovedValue = 0;
    };

    // Where a GET_MODE baseline (or arm) attempt stopped. Stage A7 hardware
    // (2026-11-04) returned only ERROR_INVALID_DATA, which several distinct
    // checks share; these values say which one.
    enum class GetModeBaselineFailurePoint : uint32_t
    {
        None = 0,
        Confirmation = 1,
        ObserverState = 2,
        Cancelled = 3,
        PreTopology = 4,
        PreGeneration = 5,
        ServiceIdentity = 6,
        FilterOpen = 7,
        FilterIoctl = 8,
        FilterReplyShape = 9,
        PostTopology = 10,
        BracketChanged = 11,
        FilterQuery = 12,
        Validator = 13,
        PostGeneration = 14,
        Arm = 15,
        EvidenceCopy = 16,
    };
    inline constexpr uint32_t c_GetModeBaselineFailurePointMax = 16;

    // Bits set by GetModeReplyValidator for each rejected condition.
    enum GetModeValidatorCheck : uint32_t
    {
        c_CheckOuterWin32Error = 1u << 0,
        c_CheckReplySize = 1u << 1,
        c_CheckReplyVersion = 1u << 2,
        c_CheckReplyOperation = 1u << 3,
        c_CheckBytesReturned = 1u << 4,
        c_CheckOperationStatus = 1u << 5,
        c_CheckBytesTransferred = 1u << 6,
        c_CheckModeBeforeBytes = 1u << 7,
        c_CheckFlags = 1u << 8,
        c_CheckModeBeforeNonzero = 1u << 9,
        c_CheckAttachmentTokenZero = 1u << 10,
        c_CheckGenerationZero = 1u << 11,
        c_CheckGenerationMismatch = 1u << 12,
        c_CheckTopology = 1u << 13,
    };
    inline constexpr uint32_t c_GetModeValidatorCheckMask = (1u << 14) - 1;

    // Sanitized diagnostics for one baseline/arm request: an enum, the
    // filter's inner NTSTATUS, two byte counts and a check bitmask. It never
    // holds the opaque GET_MODE bytes, the attachment token, identifiers or
    // paths.
    struct GetModeBaselineDiagnostics final
    {
        uint32_t FailurePoint = 0;
        int32_t FilterOperationStatus = 0;
        uint32_t FilterBytesTransferred = 0;
        uint32_t FilterBytesReturned = 0;
        uint32_t ValidatorChecks = 0;
    };

    inline void SetFailurePoint(GetModeBaselineDiagnostics* diagnostics,
        GetModeBaselineFailurePoint point) noexcept
    {
        if (diagnostics) diagnostics->FailurePoint = static_cast<uint32_t>(point);
    }

    // Encapsulated source contracts. The observer/client create these values;
    // the trusted service keeps them private while it joins topology and filter
    // replies to one attachment generation. C++ access control is an API
    // boundary, not an OS security boundary.
    class BracketedPreTransitionTopology final
    {
    public:
        BracketedPreTransitionTopology() noexcept = default;
        bool Valid() const noexcept { return m_Valid; }

    private:
        friend class ModeTopologyObserver;
        friend class ModeFilterClient;
        friend class GetModeReplyValidator;
        friend class ModeTransitionCoordinator;
        FreshTopologyEvidence m_Topology{};
        uint64_t m_AttachmentGeneration = 0;
        bool m_Valid = false;
    };

    class CapturedGetModeFilterReply final
    {
    public:
        CapturedGetModeFilterReply() noexcept = default;
        ~CapturedGetModeFilterReply()
        {
            SecureZeroMemory(m_AttachmentToken, sizeof(m_AttachmentToken));
        }
        void Reset() noexcept
        {
            SecureZeroMemory(m_AttachmentToken, sizeof(m_AttachmentToken));
            *this = CapturedGetModeFilterReply{};
        }
        bool Valid() const noexcept { return m_Valid; }

    private:
        friend class ModeFilterClient;
        friend class GetModeReplyValidator;
        DWORD m_OuterWin32Error = ERROR_GEN_FAILURE;
        ULONG m_Size = 0;
        ULONG m_Version = 0;
        ULONG m_Operation = 0;
        LONG m_OperationStatus = 0;
        ULONG m_BytesReturned = 0;
        ULONG m_BytesTransferred = 0;
        ULONG m_ModeBeforeRequestBytes = 0;
        ULONG m_Flags = 0;
        UCHAR m_ModeBeforeRequest[4]{};
        UCHAR m_Reply[4]{};
        UCHAR m_AttachmentToken[16]{};
        uint64_t m_AttachmentGeneration = 0;
        bool m_Valid = false;
    };

    class CapturedGetModeBaseline final
    {
    public:
        CapturedGetModeBaseline() noexcept = default;
        ~CapturedGetModeBaseline()
        {
            SecureZeroMemory(m_AttachmentToken, sizeof(m_AttachmentToken));
        }
        void Reset() noexcept
        {
            SecureZeroMemory(m_AttachmentToken, sizeof(m_AttachmentToken));
            *this = CapturedGetModeBaseline{};
        }
        bool Valid() const noexcept { return m_Valid; }
        bool CopyTopologyEvidence(FreshTopologyEvidence& output) const noexcept
        {
            if (!m_Valid)
            {
                output = {};
                return false;
            }
            output = m_Topology;
            return true;
        }

    private:
        friend class ModeTransitionCoordinator;
        friend class GetModeReplyValidator;
        FreshTopologyEvidence m_Topology{};
        UCHAR m_Reply[4]{};
        UCHAR m_AttachmentToken[16]{};
        uint64_t m_AttachmentGeneration = 0;
        bool m_Valid = false;
    };

    // Move-only proof that ModeTopologyObserver completed a stable,
    // same-target post-attempt topology snapshot. It does not prove that the
    // physical device is the same across re-enumeration or that mode changed.
    class PostMode3ObservationEvidence final
    {
    public:
        PostMode3ObservationEvidence() noexcept = default;
        PostMode3ObservationEvidence(const PostMode3ObservationEvidence&) = delete;
        PostMode3ObservationEvidence& operator=(
            const PostMode3ObservationEvidence&) = delete;
        PostMode3ObservationEvidence(PostMode3ObservationEvidence&& other) noexcept
            : m_Valid(other.m_Valid) { other.m_Valid = false; }
        PostMode3ObservationEvidence& operator=(
            PostMode3ObservationEvidence&& other) noexcept
        {
            if (this != &other)
            {
                m_Valid = other.m_Valid;
                other.m_Valid = false;
            }
            return *this;
        }
        bool Valid() const noexcept { return m_Valid; }

    private:
        friend class ModeTopologyObserver;
        friend class ModeTransitionCoordinator;
        bool m_Valid = false;
    };

    class GetModeReplyValidator final
    {
    public:
        // Validates transport completion/length and the measured config-1
        // baseline. The four reply bytes remain opaque and uninterpreted.
        static bool CaptureObservedBaseline(
            const BracketedPreTransitionTopology& topology,
            const CapturedGetModeFilterReply& reply,
            CapturedGetModeBaseline& output, DWORD& error,
            uint32_t* failedChecks = nullptr) noexcept;
    };

    // The filter ABI's inner result is retained separately from the outer
    // DeviceIoControl result. When the outer call fails, ReplyValid must be
    // false and the inner fields are ignored.
    struct SetMode3Reply final
    {
        bool ReplyValid = false;
        ULONG Size = 52;
        ULONG Version = 3;
        ULONG Operation = 2;
        DWORD OuterWin32Error = ERROR_SUCCESS;
        ULONG OuterBytesReturned = 52;
        LONG OperationStatus = 0;
        bool TransferInvokedKnown = false;
        bool TransferInvoked = false;
        ULONG BytesTransferred = 0;
        ULONG ModeBeforeRequestBytes = 0;
        ULONG Flags = 0;
        UCHAR ModeBeforeRequest[4]{};
        UCHAR Data[4]{};
        UCHAR AttachmentToken[16]{};
    };

    struct RecoverySnapshot final
    {
        RecoveryDisposition Disposition = RecoveryDisposition::Empty;
        PersistedState LastPersistedState = PersistedState::Armed;
        uint64_t Sequence = 0;
        uint64_t PreviousSequence = 0;
        bool ReplyPresent = false;
        DWORD OuterWin32Error = ERROR_SUCCESS;
        LONG OperationStatus = 0;
        bool TransferInvokedKnown = false;
        ULONG BytesTransferred = 0;
        ULONG ModeBeforeRequestBytes = 0;
        bool TransferInvoked = false;
        // Receipt means only that a stable host-local snapshot was durably
        // recorded for this exact journal sequence.
        bool PostObservationReceiptPresent = false;
        uint64_t PostObservationSequence = 0;
        bool GetModeTransferComplete = false;
        UCHAR ModeBeforeRequest[4]{};
        UCHAR Data[4]{};
        FreshTopologyEvidence ArmedFromTopology{};
    };

    // Opaque, move-only capabilities. There is intentionally no API that
    // reconstructs either capability from a journal read after process start.
    class ArmedOperation final
    {
    public:
        ArmedOperation() noexcept = default;
        ArmedOperation(const ArmedOperation&) = delete;
        ArmedOperation& operator=(const ArmedOperation&) = delete;
        ArmedOperation(ArmedOperation&& other) noexcept;
        ArmedOperation& operator=(ArmedOperation&& other) noexcept;
        bool Valid() const noexcept { return m_Valid; }

    private:
        friend class ModeTransitionCoordinator;
        uint64_t m_Sequence = 0;
        uint64_t m_AttachmentGeneration = 0;
        UCHAR m_OperationId[16]{};
        UCHAR m_AttachmentToken[16]{};
        bool m_Valid = false;
        void Invalidate() noexcept;
    };

    class SetMode3SendPermit final
    {
    public:
        SetMode3SendPermit() noexcept = default;
        ~SetMode3SendPermit();
        SetMode3SendPermit(const SetMode3SendPermit&) = delete;
        SetMode3SendPermit& operator=(const SetMode3SendPermit&) = delete;
        SetMode3SendPermit(SetMode3SendPermit&& other) noexcept;
        SetMode3SendPermit& operator=(SetMode3SendPermit&& other) noexcept = delete;
        bool Valid() const noexcept
        {
            return m_Valid && m_MutexHandle != nullptr &&
                m_OwningThreadId == GetCurrentThreadId();
        }

    private:
        friend class ModeTransitionCoordinator;
        friend class ModeFilterClient;
        // Must succeed immediately before the external SET_MODE3 DeviceIoControl.
        // Only the observer-owned executor can reach the private sender.
        bool MarkIoctlInvoked(
            const std::atomic<uint64_t>& attachmentGeneration,
            DWORD& error) noexcept;
        uint64_t m_Sequence = 0;
        uint64_t m_AttachmentGeneration = 0;
        UCHAR m_OperationId[16]{};
        UCHAR m_ExpectedModeReply[4]{};
        UCHAR m_ExpectedAttachmentToken[16]{};
        bool m_Valid = false;
        HANDLE m_MutexHandle = nullptr;
        DWORD m_OwningThreadId = 0;
        bool m_IoctlInvoked = false;
        void Invalidate() noexcept;
    };

    class ModeTransitionCoordinator final
    {
    public:
        ModeTransitionCoordinator() noexcept = default;
        ModeTransitionCoordinator(const ModeTransitionCoordinator&) = delete;
        ModeTransitionCoordinator& operator=(const ModeTransitionCoordinator&) = delete;

        // Loads the machine journal. Every existing record—including Armed—
        // recovers as operator-review-required. This method never returns a
        // send capability and never retries.
        bool Recover(RecoverySnapshot& snapshot, DWORD& error) noexcept;

        // This is the only arming API. The service must independently validate
        // the operator's local elevated token before passing the exact phrase.
        // For MayHaveBeenSent/ReplyRecorded, a durable post-observation receipt
        // for the exact previous sequence is required before REARM. A fresh
        // config-1 baseline and identical opaque GET_MODE bytes are still
        // required; neither establishes physical continuity across re-enumeration.
        bool ArmAfterExplicitOperatorReconciliation(
            const CapturedGetModeBaseline& getModeObservation,
            const wchar_t* operatorConfirmation,
            ArmedOperation& operation, DWORD& error) noexcept;

        // Persists a sequence-bound receipt only for a completed stable
        // observer snapshot and an unchanged MayHaveBeenSent/ReplyRecorded
        // journal record. The receipt does not claim a mode transition or
        // physical identity.
        bool RecordPostMode3ObservationReceipt(uint64_t expectedSequence,
            PersistedState expectedState,
            PostMode3ObservationEvidence&& observation, DWORD& error) noexcept;

        // No caller may issue SET_MODE3 unless this returns true and
        // yields a valid permit. The permit is returned only after both the
        // registry write and RegFlushKey succeed. The observer-owned service
        // executor consumes the permit for one filter IOCTL and never retries.
    private:
        friend class ModeTopologyObserver;
        // Private to the observer-owned transaction. The raw generation must
        // never cross the service/orchestrator boundary.
        bool CommitMayHaveBeenSent(
            ArmedOperation&& operation,
            const BracketedPreTransitionTopology& currentTopology,
            SetMode3SendPermit& permit, DWORD& error) noexcept;

        // Consumes the permit after the one filter IOCTL and journals all
        // observed outer/inner/transfer status. Recording never permits retry.
        bool RecordSetMode3Reply(
            SetMode3SendPermit&& permit, const SetMode3Reply& reply,
            DWORD& error) noexcept;

        std::mutex m_Mutex;
    };
}
