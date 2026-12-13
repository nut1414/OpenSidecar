#include "../OpenSidecarModeOwner/ModeTopologyObserver.h"
#include "LocalOperatorPipeSecurity.h"

#include <atomic>
#include <cstddef>
#include <cwchar>
#include <thread>
#include <utility>
#include <vector>
#include <sddl.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "setupapi.lib")

namespace
{
    constexpr wchar_t c_ServiceName[] = L"OpenSidecarModeOwner";
    constexpr wchar_t c_ServiceSidString[] =
        L"S-1-5-80-1856924102-1647572494-2492990846-2238348702-2486450135";
    constexpr ULONGLONG c_PipeWorkerStopTimeoutMs = 30000;
    constexpr ULONGLONG c_StopCheckpointIntervalMs = 3000;
    SERVICE_STATUS_HANDLE g_StatusHandle = nullptr;
    SERVICE_STATUS g_Status{};
    SRWLOCK g_StatusLock = SRWLOCK_INIT;
    HANDLE g_StopEvent = nullptr;
    DWORD g_CheckPoint = 0;
    std::atomic<bool> g_StopRequested{ false };
    std::atomic<bool> g_TopologyObserverStarted{ false };
    std::atomic<DWORD> g_PipeServerError{ ERROR_SUCCESS };
    std::atomic<HANDLE> g_StatusPipeHandle{ INVALID_HANDLE_VALUE };

    void ReportStatus(DWORD state, DWORD win32ExitCode,
        DWORD waitHint, DWORD controlsAccepted) noexcept
    {
        AcquireSRWLockExclusive(&g_StatusLock);
        g_Status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        g_Status.dwCurrentState = state;
        g_Status.dwWin32ExitCode = win32ExitCode;
        g_Status.dwWaitHint = waitHint;
        g_Status.dwControlsAccepted = controlsAccepted;
        g_Status.dwCheckPoint = (state == SERVICE_START_PENDING ||
            state == SERVICE_STOP_PENDING) ? ++g_CheckPoint : 0;
        if (g_StatusHandle)
            (void)SetServiceStatus(g_StatusHandle, &g_Status);
        ReleaseSRWLockExclusive(&g_StatusLock);
    }

    void SignalStop() noexcept
    {
        AcquireSRWLockExclusive(&g_StatusLock);
        if (g_StopEvent) (void)SetEvent(g_StopEvent);
        ReleaseSRWLockExclusive(&g_StatusLock);
    }

    void CloseStopEvent() noexcept
    {
        AcquireSRWLockExclusive(&g_StatusLock);
        HANDLE stopEvent = g_StopEvent;
        g_StopEvent = nullptr;
        ReleaseSRWLockExclusive(&g_StatusLock);
        if (stopEvent) CloseHandle(stopEvent);
    }

    void CloseOrphanedStatusPipe() noexcept
    {
        const HANDLE pipe = g_StatusPipeHandle.exchange(
            INVALID_HANDLE_VALUE, std::memory_order_acq_rel);
        if (pipe != INVALID_HANDLE_VALUE && pipe != nullptr) CloseHandle(pipe);
    }

    bool HasEnabledServiceSid(HANDLE token, DWORD& error) noexcept
    {
        PSID serviceSid = nullptr;
        if (!ConvertStringSidToSidW(c_ServiceSidString, &serviceSid))
        {
            error = GetLastError();
            return false;
        }

        DWORD requiredBytes = 0;
        (void)GetTokenInformation(token, TokenGroups, nullptr, 0, &requiredBytes);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
            requiredBytes < sizeof(TOKEN_GROUPS) ||
            requiredBytes > 1024 * 1024)
        {
            error = GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
            LocalFree(serviceSid);
            return false;
        }

        std::vector<BYTE> groupBytes;
        try { groupBytes.resize(requiredBytes); }
        catch (...)
        {
            LocalFree(serviceSid);
            error = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
        if (!GetTokenInformation(token, TokenGroups, groupBytes.data(),
                requiredBytes, &requiredBytes))
        {
            error = GetLastError();
            LocalFree(serviceSid);
            return false;
        }

        if (requiredBytes < sizeof(TOKEN_GROUPS) ||
            requiredBytes > groupBytes.size())
        {
            error = ERROR_INVALID_DATA;
            LocalFree(serviceSid);
            return false;
        }

        const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(groupBytes.data());
        const size_t groupCapacity =
            (requiredBytes - offsetof(TOKEN_GROUPS, Groups)) / sizeof(SID_AND_ATTRIBUTES);
        if (groups->GroupCount > groupCapacity)
        {
            error = ERROR_INVALID_DATA;
            LocalFree(serviceSid);
            return false;
        }

        bool enabled = false;
        for (DWORD index = 0; index < groups->GroupCount; ++index)
        {
            const auto& group = groups->Groups[index];
            if (EqualSid(group.Sid, serviceSid))
            {
                enabled = (group.Attributes &
                    (SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT)) != 0 &&
                    (group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0;
                break;
            }
        }
        LocalFree(serviceSid);
        if (!enabled)
        {
            error = ERROR_ACCESS_DENIED;
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool IsUnimpersonatedLocalSystem(DWORD& error) noexcept
    {
        HANDLE threadToken = nullptr;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &threadToken))
        {
            CloseHandle(threadToken);
            error = ERROR_ACCESS_DENIED;
            return false;
        }
        if (GetLastError() != ERROR_NO_TOKEN)
        {
            error = GetLastError();
            return false;
        }

        HANDLE processToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &processToken))
        {
            error = GetLastError();
            return false;
        }

        DWORD requiredBytes = 0;
        (void)GetTokenInformation(processToken, TokenUser, nullptr, 0, &requiredBytes);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
            requiredBytes < sizeof(TOKEN_USER) || requiredBytes > 65536)
        {
            error = GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
            CloseHandle(processToken);
            return false;
        }

        std::vector<BYTE> tokenBytes;
        try { tokenBytes.resize(requiredBytes); }
        catch (...) { CloseHandle(processToken); error = ERROR_NOT_ENOUGH_MEMORY; return false; }

        if (!GetTokenInformation(processToken, TokenUser,
                tokenBytes.data(), requiredBytes, &requiredBytes))
        {
            error = GetLastError();
            CloseHandle(processToken);
            return false;
        }
        BYTE systemSidStorage[SECURITY_MAX_SID_SIZE]{};
        DWORD systemSidBytes = sizeof(systemSidStorage);
        if (!CreateWellKnownSid(WinLocalSystemSid, nullptr,
                systemSidStorage, &systemSidBytes))
        {
            error = GetLastError();
            CloseHandle(processToken);
            return false;
        }

        const auto* user = reinterpret_cast<const TOKEN_USER*>(tokenBytes.data());
        if (!EqualSid(user->User.Sid, systemSidStorage))
        {
            error = ERROR_ACCESS_DENIED;
            CloseHandle(processToken);
            return false;
        }
        const bool hasServiceSid = HasEnabledServiceSid(processToken, error);
        CloseHandle(processToken);
        if (!hasServiceSid) return false;
        error = ERROR_SUCCESS;
        return true;
    }

    bool IsStopSignaled(HANDLE stopEvent) noexcept
    {
        return WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0;
    }

    bool WaitForPipeIo(HANDLE pipe, HANDLE stopEvent, OVERLAPPED& operation,
        DWORD& transferred, DWORD& error) noexcept
    {
        HANDLE waitHandles[] = { stopEvent, operation.hEvent };
        const DWORD waitResult = WaitForMultipleObjects(
            static_cast<DWORD>(std::size(waitHandles)), waitHandles,
            FALSE, INFINITE);
        if (waitResult == WAIT_OBJECT_0)
        {
            (void)CancelIoEx(pipe, &operation);
            DWORD ignored = 0;
            (void)GetOverlappedResult(pipe, &operation, &ignored, TRUE);
            error = ERROR_OPERATION_ABORTED;
            return false;
        }
        if (waitResult != WAIT_OBJECT_0 + 1)
        {
            error = waitResult == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
            return false;
        }
        if (!GetOverlappedResult(pipe, &operation, &transferred, FALSE))
        {
            error = GetLastError();
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool ConnectPipeClient(HANDLE pipe, HANDLE stopEvent, DWORD& error) noexcept
    {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event)
        {
            error = GetLastError();
            return false;
        }
        OVERLAPPED operation{};
        operation.hEvent = event;
        const BOOL connected = ConnectNamedPipe(pipe, &operation);
        if (connected)
        {
            CloseHandle(event);
            error = ERROR_SUCCESS;
            return true;
        }
        const DWORD connectError = GetLastError();
        if (connectError == ERROR_PIPE_CONNECTED)
        {
            CloseHandle(event);
            error = ERROR_SUCCESS;
            return true;
        }
        if (connectError != ERROR_IO_PENDING)
        {
            CloseHandle(event);
            error = connectError;
            return false;
        }

        DWORD transferred = 0;
        const bool okay = WaitForPipeIo(
            pipe, stopEvent, operation, transferred, error);
        CloseHandle(event);
        return okay;
    }

    bool ReadOperatorRequest(HANDLE pipe, HANDLE stopEvent,
        OpenSidecar::ModeService::OperatorRequest& request,
        DWORD& bytesRead, DWORD& error) noexcept
    {
        bytesRead = 0;
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event)
        {
            error = GetLastError();
            return false;
        }
        OVERLAPPED operation{};
        operation.hEvent = event;
        const BOOL completed = ReadFile(pipe, &request, sizeof(request),
            &bytesRead, &operation);
        if (!completed)
        {
            const DWORD readError = GetLastError();
            if (readError != ERROR_IO_PENDING)
            {
                CloseHandle(event);
                error = readError;
                return false;
            }
            const bool okay = WaitForPipeIo(
                pipe, stopEvent, operation, bytesRead, error);
            CloseHandle(event);
            return okay;
        }
        CloseHandle(event);
        error = ERROR_SUCCESS;
        return true;
    }

    template <typename TResponse>
    bool WriteOperatorResponse(HANDLE pipe, HANDLE stopEvent,
        const TResponse& response, DWORD& error) noexcept
    {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event)
        {
            error = GetLastError();
            return false;
        }
        OVERLAPPED operation{};
        operation.hEvent = event;
        DWORD bytesWritten = 0;
        const BOOL completed = WriteFile(pipe, &response, sizeof(response),
            &bytesWritten, &operation);
        if (!completed)
        {
            const DWORD writeError = GetLastError();
            if (writeError != ERROR_IO_PENDING)
            {
                CloseHandle(event);
                error = writeError;
                return false;
            }
            const bool okay = WaitForPipeIo(
                pipe, stopEvent, operation, bytesWritten, error);
            CloseHandle(event);
            return okay && bytesWritten == sizeof(response);
        }
        CloseHandle(event);
        error = bytesWritten == sizeof(response) ? ERROR_SUCCESS : ERROR_WRITE_FAULT;
        return bytesWritten == sizeof(response);
    }

    bool DisconnectClientPipe(HANDLE pipe, HANDLE stopEvent, DWORD& error) noexcept
    {
        if (DisconnectNamedPipe(pipe))
        {
            error = ERROR_SUCCESS;
            return true;
        }
        const DWORD disconnectError = GetLastError();
        if (disconnectError == ERROR_PIPE_NOT_CONNECTED)
        {
            error = ERROR_SUCCESS;
            return true;
        }
        error = disconnectError == ERROR_SUCCESS ? ERROR_GEN_FAILURE : disconnectError;
        g_PipeServerError.store(error, std::memory_order_release);
        (void)SetEvent(stopEvent);
        return false;
    }

    void RunStatusPipeServer(HANDLE stopEvent,
        OpenSidecar::ModeOwner::ModeTopologyObserver* topologyObserver,
        OpenSidecar::ModeOwner::ModeTransitionCoordinator* coordinator) noexcept
    {
        using namespace OpenSidecar::ModeService;
        OpenSidecar::ModeOwner::ArmedOperation armedOperation{};
        DWORD error = ERROR_SUCCESS;
        HANDLE pipe = CreateLocalOperatorPipe(error);
        if (pipe == INVALID_HANDLE_VALUE)
        {
            g_PipeServerError.store(error, std::memory_order_release);
            (void)SetEvent(stopEvent);
            return;
        }
        g_StatusPipeHandle.store(pipe, std::memory_order_release);

        while (!IsStopSignaled(stopEvent))
        {
            if (!ConnectPipeClient(pipe, stopEvent, error))
            {
                if (!IsStopSignaled(stopEvent))
                {
                    g_PipeServerError.store(error, std::memory_order_release);
                    (void)SetEvent(stopEvent);
                }
                break;
            }

            // Read the fixed-size request first: ImpersonateNamedPipeClient
            // fails with ERROR_CANNOT_IMPERSONATE (1368) until data has been
            // read from the pipe, which rejected every client (observed on
            // hardware, Stage A4 2026-11-04 03:35). The bytes are not parsed
            // or acted on until the elevated-administrator check passes.
            OperatorRequest request{};
            DWORD bytesRead = 0;
            if (!ReadOperatorRequest(pipe, stopEvent, request, bytesRead, error))
            {
                if (!DisconnectClientPipe(pipe, stopEvent, error)) break;
                if (IsStopSignaled(stopEvent)) break;
                continue;
            }

            bool fatalRevertFailure = false;
            if (!ValidateElevatedLocalOperator(
                    pipe, fatalRevertFailure, error))
            {
                if (fatalRevertFailure)
                {
                    g_PipeServerError.store(error, std::memory_order_release);
                    (void)SetEvent(stopEvent);
                    return;
                }
                SecureZeroMemory(&request, sizeof(request));
                if (!DisconnectClientPipe(pipe, stopEvent, error)) break;
                continue;
            }

            bool validRequest = false;
            if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::QueryServiceStatus))
                validRequest = IsValidStatusRequest(request, bytesRead);
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::CaptureReadOnlyModeBaseline))
                validRequest = IsValidBaselineRequest(request, bytesRead);
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::ArmMode3))
                validRequest = IsValidArmMode3Request(request, bytesRead);
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::CommitMode3))
                validRequest = IsValidCommitMode3Request(request, bytesRead);
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::QueryMode3Recovery))
                validRequest = IsValidRecoveryStatusRequest(request, bytesRead);
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::CapturePostMode3Topology))
                validRequest = IsValidPostMode3TopologyRequest(request, bytesRead);
            if (!validRequest)
            {
                if (!DisconnectClientPipe(pipe, stopEvent, error)) break;
                if (IsStopSignaled(stopEvent)) break;
                continue;
            }

            if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::QueryServiceStatus))
            {
                OperatorStatusResponse response{};
                response.Size = sizeof(response);
                response.Version = c_OperatorPipeProtocolVersion;
                response.Operation = request.Operation;
                response.RequestId = request.RequestId;
                response.TopologyObserverStarted =
                    g_TopologyObserverStarted.load(std::memory_order_acquire) ? 1u : 0u;
                AcquireSRWLockShared(&g_StatusLock);
                response.ServiceState = g_Status.dwCurrentState;
                response.LastError = g_Status.dwWin32ExitCode;
                ReleaseSRWLockShared(&g_StatusLock);
                (void)WriteOperatorResponse(pipe, stopEvent, response, error);
            }
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::QueryMode3Recovery))
            {
                OperatorModeRecoveryResponse response{};
                response.Size = sizeof(response);
                response.Version = c_OperatorPipeProtocolVersion;
                response.Operation = request.Operation;
                response.RequestId = request.RequestId;

                OpenSidecar::ModeOwner::RecoverySnapshot snapshot{};
                DWORD recoveryError = ERROR_SUCCESS;
                const bool recovered = coordinator &&
                    coordinator->Recover(snapshot, recoveryError);
                response.Win32Error = recovered ? ERROR_SUCCESS :
                    (recoveryError == ERROR_SUCCESS ? ERROR_INVALID_STATE : recoveryError);
                if (recovered && snapshot.Disposition ==
                        OpenSidecar::ModeOwner::RecoveryDisposition::OperatorReviewRequired)
                {
                    response.Disposition = 1;
                    response.LastPersistedState =
                        static_cast<uint32_t>(snapshot.LastPersistedState);
                    response.Sequence = snapshot.Sequence;
                    response.PreviousSequence = snapshot.PreviousSequence;
                    response.PostObservationReceiptPresent =
                        snapshot.PostObservationReceiptPresent ? 1u : 0u;
                    response.PostObservationSequence =
                        snapshot.PostObservationSequence;
                    response.InnerReplyPresent = snapshot.ReplyPresent &&
                        snapshot.OuterWin32Error == ERROR_SUCCESS ? 1u : 0u;
                    if (snapshot.LastPersistedState ==
                            OpenSidecar::ModeOwner::PersistedState::ReplyRecorded)
                    {
                        response.OuterResultCategory = snapshot.OuterWin32Error ==
                            ERROR_SUCCESS ? 1u : 2u;
                        if (response.InnerReplyPresent)
                            response.OperationResultCategory = snapshot.OperationStatus >= 0
                                ? 1u : 2u;
                    }
                    response.TransferInvokedKnown = snapshot.TransferInvokedKnown ? 1u : 0u;
                    response.TransferInvoked = snapshot.TransferInvoked ? 1u : 0u;
                    response.BytesTransferred = snapshot.BytesTransferred;
                    if (snapshot.LastPersistedState ==
                            OpenSidecar::ModeOwner::PersistedState::ReplyRecorded &&
                        snapshot.ReplyPresent &&
                        snapshot.OuterWin32Error == ERROR_SUCCESS &&
                        snapshot.TransferInvokedKnown && snapshot.TransferInvoked &&
                        snapshot.OperationStatus >= 0 && snapshot.BytesTransferred == 1)
                    {
                        response.SetMode3ResponseCategory = snapshot.Data[0] == 0 ? 1u : 2u;
                    }
                    response.GetModeTransferComplete =
                        snapshot.GetModeTransferComplete ? 1u : 0u;
                    const auto& evidence = snapshot.ArmedFromTopology;
                    response.FreshForCurrentAttachment =
                        evidence.FreshForCurrentAttachment ? 1u : 0u;
                    response.PnpInventoryComplete = evidence.PnpInventoryComplete ? 1u : 0u;
                    response.DescriptorCaptureComplete =
                        evidence.DescriptorCaptureComplete ? 1u : 0u;
                    response.SameTargetBracketed = evidence.SameTargetBracketed ? 1u : 0u;
                    response.ExactlyOneAppleTarget = evidence.ExactlyOneAppleTarget ? 1u : 0u;
                    response.ExactlyOneReadyModeFilter =
                        evidence.ExactlyOneReadyModeFilter ? 1u : 0u;
                    response.PreviousGetModeBaselineMatched =
                        evidence.PreviousGetModeBaselineMatched ? 1u : 0u;
                    response.ActiveConfiguration = evidence.ActiveConfiguration;
                    response.AdvertisedConfigurationCount =
                        evidence.AdvertisedConfigurationCount;
                    response.NcmFunctionalDescriptorCount =
                        evidence.NcmFunctionalDescriptorCount;
                    response.CdcUnionDescriptorCount = evidence.CdcUnionDescriptorCount;
                    response.UnionFunctionPdoCandidateCount =
                        evidence.UnionFunctionPdoCandidateCount;
                }
                (void)WriteOperatorResponse(pipe, stopEvent, response, error);
            }
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::CapturePostMode3Topology))
            {
                OperatorPostMode3TopologyResponse response{};
                response.Size = sizeof(response);
                response.Version = c_OperatorPipeProtocolVersion;
                response.Operation = request.Operation;
                response.RequestId = request.RequestId;

                OpenSidecar::ModeOwner::RecoverySnapshot before{};
                DWORD captureError = ERROR_SUCCESS;
                bool eligible = coordinator &&
                    coordinator->Recover(before, captureError);
                if (eligible && before.Disposition ==
                        OpenSidecar::ModeOwner::RecoveryDisposition::OperatorReviewRequired)
                {
                    response.LastPersistedState =
                        static_cast<uint32_t>(before.LastPersistedState);
                    response.Sequence = before.Sequence;
                }
                const bool attemptedState = eligible &&
                    before.Disposition ==
                        OpenSidecar::ModeOwner::RecoveryDisposition::OperatorReviewRequired &&
                    (before.LastPersistedState ==
                        OpenSidecar::ModeOwner::PersistedState::MayHaveBeenSent ||
                     before.LastPersistedState ==
                        OpenSidecar::ModeOwner::PersistedState::ReplyRecorded);
                if (!eligible)
                {
                    if (captureError == ERROR_SUCCESS) captureError = ERROR_INVALID_STATE;
                }
                else if (!attemptedState)
                    captureError = ERROR_INVALID_STATE;
                else if (before.Sequence != request.ExpectedSequence)
                    captureError = ERROR_REVISION_MISMATCH;
                else if (!topologyObserver ||
                    !g_TopologyObserverStarted.load(std::memory_order_acquire))
                    captureError = ERROR_INVALID_STATE;
                else
                {
                    OpenSidecar::ModeOwner::PostMode3TopologySummary topology{};
                    OpenSidecar::ModeOwner::PostMode3ObservationEvidence receiptEvidence{};
                    if (!topologyObserver->CapturePostMode3Topology(
                            stopEvent, topology, receiptEvidence, captureError))
                    {
                        if (captureError == ERROR_SUCCESS)
                            captureError = ERROR_GEN_FAILURE;
                    }
                    else
                    {
                        OpenSidecar::ModeOwner::RecoverySnapshot after{};
                        DWORD afterError = ERROR_SUCCESS;
                        if (!coordinator->Recover(after, afterError) ||
                            after.Sequence != before.Sequence ||
                            after.LastPersistedState != before.LastPersistedState)
                        {
                            captureError = afterError == ERROR_SUCCESS
                                ? ERROR_RETRY : afterError;
                        }
                        else if (!receiptEvidence.Valid())
                        {
                            captureError = ERROR_INVALID_DATA;
                        }
                        else if (!coordinator->RecordPostMode3ObservationReceipt(
                                before.Sequence, before.LastPersistedState,
                                std::move(receiptEvidence), captureError))
                        {
                            if (captureError == ERROR_SUCCESS)
                                captureError = ERROR_WRITE_FAULT;
                        }
                        else
                        {
                            response.LastPersistedState =
                                static_cast<uint32_t>(before.LastPersistedState);
                            response.Sequence = before.Sequence;
                            response.PnpInventoryComplete =
                                topology.PnpInventoryComplete ? 1u : 0u;
                            response.DescriptorCaptureComplete =
                                topology.DescriptorCaptureComplete ? 1u : 0u;
                            response.SameTargetBracketed =
                                topology.SameTargetBracketed ? 1u : 0u;
                            response.ExactlyOneAppleTarget =
                                topology.ExactlyOneAppleTarget ? 1u : 0u;
                            response.ActiveConfigurationConsistent =
                                topology.ActiveConfigurationConsistent ? 1u : 0u;
                            response.ConfigurationValue5Present =
                                topology.ConfigurationValue5Present ? 1u : 0u;
                            response.ActiveConfiguration = topology.ActiveConfiguration;
                            response.AdvertisedConfigurationCount =
                                topology.AdvertisedConfigurationCount;
                            response.NcmFunctionalDescriptorCount =
                                topology.NcmFunctionalDescriptorCount;
                            response.CdcUnionDescriptorCount =
                                topology.CdcUnionDescriptorCount;
                            response.Mi04PresentCount = topology.Mi04PresentCount;
                            response.Mi05PresentCount = topology.Mi05PresentCount;
                            response.Mi04Mi05ParentShapePairCount =
                                topology.Mi04Mi05ParentShapePairCount;
                            response.HealthyMi04Mi05ParentShapePairCount =
                                topology.HealthyMi04Mi05ParentShapePairCount;
                            response.BoundNcmInterfaceCount =
                                topology.BoundNcmInterfaceCount;
                            response.UsbNcmServiceDevnodeCount =
                                topology.UsbNcmServiceDevnodeCount;
                            response.UsbNcmAppleParentMatchedDevnodeCount =
                                topology.UsbNcmAppleParentMatchedDevnodeCount;
                            response.UsbNcmParentCorrelationUnknownCount =
                                topology.UsbNcmParentCorrelationUnknownCount;
                            response.UsbNcmAmbiguousParentMatchCount =
                                topology.UsbNcmAmbiguousParentMatchCount;
                            response.UsbNcmHealthyAppleParentMatchedDevnodeCount =
                                topology.UsbNcmHealthyAppleParentMatchedDevnodeCount;
                            response.UsbNcmAppleParentMatchedProblemUnknownCount =
                                topology.UsbNcmAppleParentMatchedProblemUnknownCount;
                            response.UsbNcmInventoryComplete =
                                topology.UsbNcmInventoryComplete ? 1u : 0u;
                            response.OriginalConfigurationState =
                                topology.OriginalConfigurationState;
                            response.OriginalConfigurationValue =
                                topology.OriginalConfigurationValue;
                            response.AltConfigurationState = topology.AltConfigurationState;
                            response.AltConfigurationValue = topology.AltConfigurationValue;
                            response.DeviceParametersOriginalConfigurationState =
                                topology.DeviceParametersOriginalConfigurationState;
                            response.DeviceParametersOriginalConfigurationValue =
                                topology.DeviceParametersOriginalConfigurationValue;
                            response.DeviceParametersAltConfigurationState =
                                topology.DeviceParametersAltConfigurationState;
                            response.DeviceParametersAltConfigurationValue =
                                topology.DeviceParametersAltConfigurationValue;
                            response.LowerFiltersState = topology.LowerFiltersState;
                            response.LowerFiltersApplePresentParentCount =
                                topology.LowerFiltersApplePresentParentCount;
                            response.LowerFiltersOtherEntryCount =
                                topology.LowerFiltersOtherEntryCount;
                            response.EnumeratorClassState = topology.EnumeratorClassState;
                            response.EnumeratorClassRegistryType =
                                topology.EnumeratorClassRegistryType;
                            response.EnumeratorClassApprovedValue =
                                topology.EnumeratorClassApprovedValue;
                            response.ProductionCandidateInventoryComplete =
                                topology.ProductionCandidateInventoryComplete ? 1u : 0u;
                            response.ProductionDiscoverySucceeded =
                                topology.ProductionDiscoverySucceeded ? 1u : 0u;
                            response.ProductionJoinedFunctionCount =
                                topology.ProductionJoinedFunctionCount;
                            response.ProductionDiscoveryUnique =
                                topology.ProductionDiscoveryUnique ? 1u : 0u;
                            response.ProductionFunctionCandidateCount =
                                topology.ProductionFunctionCandidateCount;
                            response.ProductionNoFunctionPathMatchCount =
                                topology.ProductionNoFunctionPathMatchCount;
                            response.ProductionIncompletePathMatchCount =
                                topology.ProductionIncompletePathMatchCount;
                            response.ProductionAmbiguousPathMatchCount =
                                topology.ProductionAmbiguousPathMatchCount;
                            response.ProductionDescriptorInterfaceOverlapCount =
                                topology.ProductionDescriptorInterfaceOverlapCount;
                            response.ProductionExactlyOnePathPerInterfaceCount =
                                topology.ProductionExactlyOnePathPerInterfaceCount;
                            // This flag is set only after the coordinator has
                            // flushed the sequence-bound receipt to the journal.
                            response.PostObservationReceiptPersisted = 1;
                        }
                    }
                }
                response.Win32Error = captureError;
                if (response.Win32Error != ERROR_SUCCESS)
                {
                    // A failed or stale observation must not return a partial
                    // topology that could be mistaken for the requested
                    // journal sequence.
                    response.PnpInventoryComplete = 0;
                    response.DescriptorCaptureComplete = 0;
                    response.SameTargetBracketed = 0;
                    response.ExactlyOneAppleTarget = 0;
                    response.ActiveConfigurationConsistent = 0;
                    response.ConfigurationValue5Present = 0;
                    response.ActiveConfiguration = 0;
                    response.AdvertisedConfigurationCount = 0;
                    response.NcmFunctionalDescriptorCount = 0;
                    response.CdcUnionDescriptorCount = 0;
                    response.Mi04PresentCount = 0;
                    response.Mi05PresentCount = 0;
                    response.Mi04Mi05ParentShapePairCount = 0;
                    response.HealthyMi04Mi05ParentShapePairCount = 0;
                    response.BoundNcmInterfaceCount = 0;
                    response.UsbNcmServiceDevnodeCount = 0;
                    response.UsbNcmAppleParentMatchedDevnodeCount = 0;
                    response.UsbNcmParentCorrelationUnknownCount = 0;
                    response.UsbNcmAmbiguousParentMatchCount = 0;
                    response.UsbNcmHealthyAppleParentMatchedDevnodeCount = 0;
                    response.UsbNcmAppleParentMatchedProblemUnknownCount = 0;
                    response.UsbNcmInventoryComplete = 0;
                    response.ProductionCandidateInventoryComplete = 0;
                    response.ProductionDiscoverySucceeded = 0;
                    response.ProductionJoinedFunctionCount = 0;
                    response.ProductionDiscoveryUnique = 0;
                    response.ProductionFunctionCandidateCount = 0;
                    response.ProductionNoFunctionPathMatchCount = 0;
                    response.ProductionIncompletePathMatchCount = 0;
                    response.ProductionAmbiguousPathMatchCount = 0;
                    response.ProductionDescriptorInterfaceOverlapCount = 0;
                    response.ProductionExactlyOnePathPerInterfaceCount = 0;
                    response.PostObservationReceiptPersisted = 0;
                    response.OriginalConfigurationState = 0;
                    response.OriginalConfigurationValue = 0;
                    response.AltConfigurationState = 0;
                    response.AltConfigurationValue = 0;
                    response.DeviceParametersOriginalConfigurationState = 0;
                    response.DeviceParametersOriginalConfigurationValue = 0;
                    response.DeviceParametersAltConfigurationState = 0;
                    response.DeviceParametersAltConfigurationValue = 0;
                    response.LowerFiltersState = 0;
                    response.LowerFiltersApplePresentParentCount = 0;
                    response.LowerFiltersOtherEntryCount = 0;
                    response.EnumeratorClassState = 0;
                    response.EnumeratorClassRegistryType = 0;
                    response.EnumeratorClassApprovedValue = 0;
                }
                (void)WriteOperatorResponse(pipe, stopEvent, response, error);
            }
            else if (request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::CaptureReadOnlyModeBaseline) ||
                request.Operation == static_cast<uint32_t>(
                    OperatorRequestKind::ArmMode3))
            {
                OperatorModeBaselineResponse response{};
                response.Size = sizeof(response);
                response.Version = c_OperatorPipeProtocolVersion;
                response.Operation = request.Operation;
                response.RequestId = request.RequestId;

                static_assert(c_OperatorBaselineFailurePointMax ==
                    OpenSidecar::ModeOwner::c_GetModeBaselineFailurePointMax);
                static_assert(c_OperatorBaselineValidatorCheckMask ==
                    OpenSidecar::ModeOwner::c_GetModeValidatorCheckMask);
                OpenSidecar::ModeOwner::CapturedGetModeBaseline baseline{};
                OpenSidecar::ModeOwner::GetModeBaselineDiagnostics diagnostics{};
                using FailurePoint = OpenSidecar::ModeOwner::GetModeBaselineFailurePoint;
                DWORD captureError = ERROR_SUCCESS;
                bool captured = false;
                if (request.Operation == static_cast<uint32_t>(
                        OperatorRequestKind::ArmMode3) && armedOperation.Valid())
                {
                    captureError = ERROR_ALREADY_EXISTS;
                    OpenSidecar::ModeOwner::SetFailurePoint(&diagnostics, FailurePoint::Arm);
                }
                else if (topologyObserver &&
                    g_TopologyObserverStarted.load(std::memory_order_acquire))
                    captured = topologyObserver->CaptureReadOnlyModeBaseline(
                        request.Confirmation, stopEvent, baseline, captureError,
                        &diagnostics);
                else
                {
                    captureError = ERROR_INVALID_STATE;
                    OpenSidecar::ModeOwner::SetFailurePoint(&diagnostics,
                        FailurePoint::ObserverState);
                }

                if (captured && request.Operation == static_cast<uint32_t>(
                        OperatorRequestKind::ArmMode3))
                {
                    if (!coordinator || !coordinator->ArmAfterExplicitOperatorReconciliation(
                            baseline, request.Confirmation, armedOperation, captureError))
                    {
                        captured = false;
                        OpenSidecar::ModeOwner::SetFailurePoint(&diagnostics, FailurePoint::Arm);
                    }
                }

                OpenSidecar::ModeOwner::FreshTopologyEvidence evidence{};
                if (captured && !baseline.CopyTopologyEvidence(evidence))
                {
                    captured = false;
                    captureError = ERROR_INVALID_DATA;
                    OpenSidecar::ModeOwner::SetFailurePoint(&diagnostics,
                        FailurePoint::EvidenceCopy);
                }
                response.Win32Error = captured ? ERROR_SUCCESS : captureError;
                // Sanitized diagnostics are reported on success and failure.
                response.FailurePoint = captured ? 0u : diagnostics.FailurePoint;
                response.FilterOperationStatus = diagnostics.FilterOperationStatus;
                response.FilterBytesTransferred = diagnostics.FilterBytesTransferred;
                response.FilterBytesReturned = diagnostics.FilterBytesReturned;
                response.ValidatorChecks = diagnostics.ValidatorChecks;
                if (captured)
                {
                    response.FreshForCurrentAttachment = evidence.FreshForCurrentAttachment;
                    response.PnpInventoryComplete = evidence.PnpInventoryComplete;
                    response.DescriptorCaptureComplete = evidence.DescriptorCaptureComplete;
                    response.SameTargetBracketed = evidence.SameTargetBracketed;
                    response.ExactlyOneAppleTarget = evidence.ExactlyOneAppleTarget;
                    response.ExactlyOneReadyModeFilter = evidence.ExactlyOneReadyModeFilter;
                    response.PreviousGetModeBaselineMatched =
                        evidence.PreviousGetModeBaselineMatched ||
                        (request.Operation == static_cast<uint32_t>(
                            OperatorRequestKind::ArmMode3) &&
                            std::wcscmp(request.Confirmation, L"REARM MODE3") == 0);
                    response.ActiveConfiguration = evidence.ActiveConfiguration;
                    response.AdvertisedConfigurationCount =
                        evidence.AdvertisedConfigurationCount;
                    response.NcmFunctionalDescriptorCount =
                        evidence.NcmFunctionalDescriptorCount;
                    response.CdcUnionDescriptorCount = evidence.CdcUnionDescriptorCount;
                    response.UnionFunctionPdoCandidateCount =
                        evidence.UnionFunctionPdoCandidateCount;
                    response.OriginalConfigurationState = evidence.OriginalConfigurationState;
                    response.OriginalConfigurationValue = evidence.OriginalConfigurationValue;
                    response.AltConfigurationState = evidence.AltConfigurationState;
                    response.AltConfigurationValue = evidence.AltConfigurationValue;
                    response.DeviceParametersOriginalConfigurationState =
                        evidence.DeviceParametersOriginalConfigurationState;
                    response.DeviceParametersOriginalConfigurationValue =
                        evidence.DeviceParametersOriginalConfigurationValue;
                    response.DeviceParametersAltConfigurationState =
                        evidence.DeviceParametersAltConfigurationState;
                    response.DeviceParametersAltConfigurationValue =
                        evidence.DeviceParametersAltConfigurationValue;
                    response.LowerFiltersState = evidence.LowerFiltersState;
                    response.LowerFiltersApplePresentParentCount =
                        evidence.LowerFiltersApplePresentParentCount;
                    response.LowerFiltersOtherEntryCount = evidence.LowerFiltersOtherEntryCount;
                    response.EnumeratorClassState = evidence.EnumeratorClassState;
                    response.EnumeratorClassRegistryType = evidence.EnumeratorClassRegistryType;
                    response.EnumeratorClassApprovedValue = evidence.EnumeratorClassApprovedValue;
                }
                (void)WriteOperatorResponse(pipe, stopEvent, response, error);
            }
            else
            {
                OperatorMode3AttemptResponse response{};
                response.Size = sizeof(response);
                response.Version = c_OperatorPipeProtocolVersion;
                response.Operation = request.Operation;
                response.RequestId = request.RequestId;

                if (!topologyObserver || !coordinator || !armedOperation.Valid())
                    response.Win32Error = ERROR_INVALID_STATE;
                else
                {
                    OpenSidecar::ModeOwner::Mode3AttemptSummary summary{};
                    DWORD attemptError = ERROR_SUCCESS;
                    (void)topologyObserver->ExecuteMode3Once(*coordinator,
                        armedOperation, stopEvent, summary, attemptError);
                    response.Win32Error = attemptError;
                    response.JournalCommitComplete = summary.JournalCommitComplete;
                    response.FilterIoctlInvoked = summary.FilterIoctlInvoked;
                    response.ReplyRecorded = summary.ReplyRecorded;
                    response.TransferInvokedKnown = summary.TransferInvokedKnown;
                    response.TransferInvoked = summary.TransferInvoked;
                    response.BytesTransferred = summary.BytesTransferred;
                    response.SetMode3ResponseCategory = summary.ResponseCategory;
                    response.OperationStatus = summary.OperationStatus;
                    response.OuterWin32Error = summary.OuterWin32Error;
                }
                (void)WriteOperatorResponse(pipe, stopEvent, response, error);
            }
            if (!DisconnectClientPipe(pipe, stopEvent, error)) break;
            if (IsStopSignaled(stopEvent)) break;
        }
        g_StatusPipeHandle.store(INVALID_HANDLE_VALUE, std::memory_order_release);
        CloseHandle(pipe);
    }

    DWORD WINAPI ServiceHandler(DWORD control, DWORD, void*, void*) noexcept
    {
        switch (control)
        {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            g_StopRequested.store(true, std::memory_order_release);
            ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000, 0);
            SignalStop();
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            AcquireSRWLockShared(&g_StatusLock);
            if (g_StatusHandle) (void)SetServiceStatus(g_StatusHandle, &g_Status);
            ReleaseSRWLockShared(&g_StatusLock);
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
        }
    }

    void WINAPI ServiceMain(DWORD, wchar_t**) noexcept
    {
        g_StatusHandle = RegisterServiceCtrlHandlerExW(
            c_ServiceName, ServiceHandler, nullptr);
        if (!g_StatusHandle) return;

        ReportStatus(SERVICE_START_PENDING, NO_ERROR, 5000, 0);
        HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stopEvent)
        {
            ReportStatus(SERVICE_STOPPED, GetLastError(), 0, 0);
            return;
        }
        AcquireSRWLockExclusive(&g_StatusLock);
        g_StopEvent = stopEvent;
        ReleaseSRWLockExclusive(&g_StatusLock);

        DWORD error = ERROR_SUCCESS;
        if (!IsUnimpersonatedLocalSystem(error))
        {
            CloseStopEvent();
            ReportStatus(SERVICE_STOPPED, error, 0, 0);
            return;
        }

        OpenSidecar::ModeOwner::ModeTopologyObserver topologyObserver;
        if (!topologyObserver.Start(error))
        {
            CloseStopEvent();
            ReportStatus(SERVICE_STOPPED, error, 0, 0);
            return;
        }
        g_TopologyObserverStarted.store(true, std::memory_order_release);

        ReportStatus(SERVICE_RUNNING, NO_ERROR, 0,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
        if (g_StopRequested.load(std::memory_order_acquire))
            SignalStop();

        OpenSidecar::ModeOwner::ModeTransitionCoordinator transitionCoordinator;
        OpenSidecar::ModeOwner::RecoverySnapshot recovery{};
        if (!transitionCoordinator.Recover(recovery, error))
        {
            g_TopologyObserverStarted.store(false, std::memory_order_release);
            topologyObserver.Stop();
            CloseStopEvent();
            ReportStatus(SERVICE_STOPPED, error, 0, 0);
            return;
        }

        std::thread pipeServer;
        try { pipeServer = std::thread(
            RunStatusPipeServer, stopEvent, &topologyObserver,
            &transitionCoordinator); }
        catch (...)
        {
            g_TopologyObserverStarted.store(false, std::memory_order_release);
            topologyObserver.Stop();
            CloseStopEvent();
            ReportStatus(SERVICE_STOPPED, ERROR_NOT_ENOUGH_MEMORY, 0, 0);
            return;
        }

        const DWORD waitResult = WaitForSingleObject(stopEvent, INFINITE);
        const DWORD waitError = waitResult == WAIT_OBJECT_0
            ? NO_ERROR : GetLastError();
        if (pipeServer.joinable())
        {
            // The read-only hub/filter DeviceIoControl calls are synchronous.
            // Keep cancelling while the worker exits. A one-shot cancel can
            // race between its stop check and issuing the next synchronous
            // request, leaving a new operation pending after the cancel.
            const HANDLE worker = pipeServer.native_handle();
            const ULONGLONG stopStarted = GetTickCount64();
            ULONGLONG nextCheckpoint = stopStarted + c_StopCheckpointIntervalMs;
            for (;;)
            {
                const DWORD workerState = WaitForSingleObject(worker, 50);
                if (workerState == WAIT_OBJECT_0) break;
                if (workerState == WAIT_FAILED)
                {
                    const DWORD waitFailure = GetLastError();
                    g_PipeServerError.store(waitFailure, std::memory_order_release);
                    (void)TerminateProcess(GetCurrentProcess(), waitFailure);
                    ExitProcess(waitFailure);
                }
                (void)CancelSynchronousIo(worker);
                const ULONGLONG now = GetTickCount64();
                if (now >= nextCheckpoint)
                {
                    ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000, 0);
                    nextCheckpoint = now + c_StopCheckpointIntervalMs;
                }
                if (now - stopStarted >= c_PipeWorkerStopTimeoutMs)
                {
                    g_PipeServerError.store(ERROR_TIMEOUT, std::memory_order_release);
                    (void)TerminateProcess(GetCurrentProcess(), ERROR_TIMEOUT);
                    ExitProcess(ERROR_TIMEOUT);
                }
            }
            pipeServer.join();
        }
        CloseOrphanedStatusPipe();
        g_TopologyObserverStarted.store(false, std::memory_order_release);
        topologyObserver.Stop();
        CloseStopEvent();
        const DWORD pipeError = g_PipeServerError.load(std::memory_order_acquire);
        ReportStatus(SERVICE_STOPPED,
            pipeError != ERROR_SUCCESS ? pipeError : waitError, 0, 0);
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    SERVICE_TABLE_ENTRYW dispatchTable[] = {
        { const_cast<LPWSTR>(c_ServiceName), ServiceMain },
        { nullptr, nullptr },
    };
    if (!StartServiceCtrlDispatcherW(dispatchTable))
        return static_cast<int>(GetLastError());
    return 0;
}
