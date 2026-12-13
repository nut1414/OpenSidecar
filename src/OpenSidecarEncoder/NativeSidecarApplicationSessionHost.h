#pragma once

#include "NativeSidecarRouteBootstrap.h"
#include "NativeSidecarDeviceHost.h"

#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct NativeSidecarApplicationSessionOptions final
    {
        std::wstring CredentialTargetPath;
        std::wstring ProfilePath;
        std::wstring SelfInfoPath;
        std::wstring CredentialFile;
        std::optional<NativeSidecarRouteRequest> RouteRequest;
    };

    inline bool IsValidNativeSidecarApplicationSessionOptions(
        const NativeSidecarApplicationSessionOptions& options) noexcept
    {
        if (options.CredentialTargetPath.empty() || options.ProfilePath.empty() ||
            options.SelfInfoPath.empty() || options.CredentialFile.empty() ||
            !options.RouteRequest)
            return false;

        const auto& route = *options.RouteRequest;
        if (route.StreamId.empty() || route.StreamId.size() > 128 ||
            std::any_of(route.StreamId.begin(), route.StreamId.end(),
                [](unsigned char value) { return value < 0x20 || value == 0x7f; }) ||
            (route.ServiceType && (route.ServiceType->empty() ||
                route.ServiceType->size() > 256 ||
                std::any_of(route.ServiceType->begin(), route.ServiceType->end(),
                    [](unsigned char value) { return value < 0x20 || value == 0x7f; }))))
            return false;
        return true;
    }

    enum class NativeSidecarApplicationSessionState
    {
        WaitingForAttachment,
        Preflighting,
        RouteReady,
        AwaitingSenderIdentityEvidence,
        RelayOpenSent,
        DisplayServicePending,
        DisplayServiceAccepted,
        Pumping,
        Cancelled,
        Failed,
        Stopped
    };

    enum class NativeSidecarApplicationSessionGate
    {
        None,
        RelaySenderIdentityNotObserved,
        DisplayInitInputsNotObserved
    };

    inline const wchar_t* NativeSidecarApplicationSessionGateName(
        NativeSidecarApplicationSessionGate gate) noexcept
    {
        switch (gate)
        {
        case NativeSidecarApplicationSessionGate::RelaySenderIdentityNotObserved:
            return L"relay_sender_identity_not_observed";
        case NativeSidecarApplicationSessionGate::DisplayInitInputsNotObserved:
            return L"display_init_inputs_not_observed";
        case NativeSidecarApplicationSessionGate::None:
        default:
            return L"none";
        }
    }

    struct NativeSidecarApplicationSessionSnapshot final
    {
        NativeSidecarApplicationSessionState State = NativeSidecarApplicationSessionState::WaitingForAttachment;
        uint64_t AttachmentGeneration = 0;
        DWORD Win32Error = ERROR_SUCCESS;
        const wchar_t* NcmOpenFailureStage = L"";
        DWORD NcmRestoreError = ERROR_SUCCESS;
        bool NcmDeviceStateMayHaveChanged = false;
        bool NcmRestoreResultKnown = false;
        bool NcmDeviceStateObservationValid = false;
        bool NcmFunctionValidatedThisGeneration = false;
        uint8_t NcmConfigurationValue = 0;
        uint8_t NcmControlInterfaceNumber = 0;
        uint8_t NcmDataInterfaceNumber = 0;
        uint16_t NcmVersionBcd = 0;
        uint8_t NcmCapabilities = 0;
        uint16_t NcmMaxSegmentSize = 0;
        // Last worker report sampled at orchestration boundaries; not a live
        // sub-operation stage or a claim that the channel remains open.
        const wchar_t* WorkerCurrentStage = L"NotStarted";
        const wchar_t* WorkerLastStage = L"NotStarted";
        DWORD WorkerError = ERROR_SUCCESS;
        NativeSidecarRouteBootstrapStep RouteBootstrapStep =
            NativeSidecarRouteBootstrapStep::None;
        bool RouteBootstrapStepInProgress = false;
        bool RouteBootstrapStepSucceeded = false;
        DWORD RouteBootstrapStepError = ERROR_SUCCESS;
        bool RouteReady = false;
        bool RelayOpenRequestSent = false;
        bool DisplayServiceAccepted = false;
        NativeSidecarApplicationSessionGate NextGate =
            NativeSidecarApplicationSessionGate::None;
        bool SidecarAdmitted = false;
        bool MediaReady = false;
    };

    inline bool IsCurrentNativeSidecarApplicationSessionAttachment(
        const NativeSidecarApplicationSessionSnapshot& session,
        bool completePairPresent, uint64_t activeGeneration) noexcept
    {
        return completePairPresent && activeGeneration != 0 &&
            session.AttachmentGeneration != 0 &&
            session.AttachmentGeneration == activeGeneration;
    }

    struct NativeSidecarRelayTransportResult final
    {
        bool TransportUsable = false;
        bool RequestSent = false;
        DWORD Win32Error = ERROR_SUCCESS;
    };

    // Protocol-independent orchestration seam. Ops owns all transport state for
    // the duration of this call; production binds it to NativeSidecarDeviceWorker,
    // while deterministic tests inject a fake. This path deliberately stops
    // before Relay open while the sender-identity mapping is unobserved; the
    // separate NativeProbe diagnostic commands remain explicitly opt-in.
    template<class Ops, class Publish>
    inline DWORD RunNativeSidecarApplicationSessionAttachment(
        Ops& ops, const WinUsbNcmInterfacePair& pair,
        const NativeSidecarApplicationSessionOptions& options,
        NativeSidecarApplicationSessionSnapshot snapshot,
        Publish&& publish, HANDLE cancelEvent = nullptr) noexcept
    {
        auto update = [&](NativeSidecarApplicationSessionState state, DWORD error = ERROR_SUCCESS)
        {
            snapshot.State = state;
            snapshot.Win32Error = error;
            snapshot.SidecarAdmitted = false;
            snapshot.MediaReady = false;
            try { publish(snapshot); }
            catch (...) {}
        };
        auto cancelled = [&]() noexcept
        { return IsNativeSidecarCancellationRequested(cancelEvent); };
        auto finishCancellation = [&]() noexcept -> DWORD
        {
            update(NativeSidecarApplicationSessionState::Cancelled, ERROR_CANCELLED);
            return ERROR_CANCELLED;
        };
        auto fail = [&](DWORD error) noexcept -> DWORD
        {
            if (cancelled()) return finishCancellation();
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            update(NativeSidecarApplicationSessionState::Failed, error);
            return error;
        };

        if (!IsValidNativeSidecarApplicationSessionOptions(options))
            return fail(ERROR_INVALID_PARAMETER);
        if (cancelled()) return finishCancellation();

        update(NativeSidecarApplicationSessionState::Preflighting);
        DWORD error = ERROR_SUCCESS;
        const bool preflightSucceeded = ops.Preflight(pair, options, cancelEvent, error);
        if (ops.CopyWorkerProgress(snapshot))
            update(snapshot.State, snapshot.Win32Error);
        if (!preflightSucceeded) return fail(error);
        if (cancelled()) return finishCancellation();

        auto routeProgress = [&](const NativeSidecarRouteBootstrapProgress& progress)
        {
            snapshot.RouteBootstrapStep = progress.Step;
            snapshot.RouteBootstrapStepInProgress = progress.InProgress;
            snapshot.RouteBootstrapStepSucceeded = progress.Succeeded;
            snapshot.RouteBootstrapStepError = progress.Win32Error;
            (void)ops.CopyWorkerProgress(snapshot);
            update(snapshot.State, snapshot.Win32Error);
        };
        const auto route = ops.EstablishRoute(*options.RouteRequest,
            cancelEvent, error, routeProgress);
        if (ops.CopyWorkerProgress(snapshot))
            update(snapshot.State, snapshot.Win32Error);
        if (!route || cancelled())
            return cancelled() ? finishCancellation() : fail(error);
        snapshot.RouteReady = true;
        update(NativeSidecarApplicationSessionState::RouteReady);
        if (cancelled()) return finishCancellation();
        snapshot.NextGate =
            NativeSidecarApplicationSessionGate::RelaySenderIdentityNotObserved;
        update(NativeSidecarApplicationSessionState::AwaitingSenderIdentityEvidence,
            ERROR_NOT_READY);
        return ERROR_NOT_READY;
    }

    class NativeSidecarApplicationSessionHost final
    {
    public:
        struct Status final
        {
            bool Running = false;
            DWORD LastScanError = ERROR_SUCCESS;
            bool RegisteredNcmGuidPathInventoryComplete = false;
            uint32_t RegisteredNcmGuidAppleParentCount = 0;
            uint32_t CandidateInventoryAttemptedParentCount = 0;
            uint32_t CandidateInventoryCompleteParentCount = 0;
            uint32_t CandidateInventoryIncompleteParentCount = 0;
            std::vector<WinUsbNcmFunctionCandidateStatus> CandidateFunctions;
            std::vector<NativeSidecarApplicationSessionSnapshot> Sessions;
        };

        NativeSidecarApplicationSessionHost() = default;
        ~NativeSidecarApplicationSessionHost() { Stop(); }
        NativeSidecarApplicationSessionHost(const NativeSidecarApplicationSessionHost&) = delete;
        NativeSidecarApplicationSessionHost& operator=(const NativeSidecarApplicationSessionHost&) = delete;

        HRESULT Start(NativeSidecarApplicationSessionOptions options) noexcept
        {
            if (!IsValidNativeSidecarApplicationSessionOptions(options))
                return HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER);
            std::lock_guard<std::mutex> lifecycle(m_LifecycleMutex);
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                if (m_Running) return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
                m_Options = std::move(options);
                m_Sessions.clear();
                m_Running = true;
            }
            HRESULT result = E_FAIL;
            try
            {
                NativeSidecarDeviceHost::Worker worker =
                    [this](const WinUsbNcmInterfacePair& pair, uint64_t generation,
                        HANDLE cancelEvent)
                    { return RunAttachment(pair, generation, cancelEvent); };
                result = m_Host.Start(std::move(worker));
            }
            catch (...)
            {
                result = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
            }
            if (FAILED(result))
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                m_Running = false;
            }
            return result;
        }

        void Stop() noexcept
        {
            std::lock_guard<std::mutex> lifecycle(m_LifecycleMutex);
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                if (!m_Running) return;
                m_Running = false;
            }
            m_Host.Stop();
        }

        void Query(Status& output) const
        {
            output = {};
            NativeSidecarDeviceHost::Status deviceStatus{};
            m_Host.Query(deviceStatus);
            output.Running = deviceStatus.Running;
            output.LastScanError = deviceStatus.LastScanError;
            output.RegisteredNcmGuidPathInventoryComplete =
                deviceStatus.RegisteredNcmGuidPathInventoryComplete;
            output.RegisteredNcmGuidAppleParentCount = static_cast<uint32_t>(
                deviceStatus.Devices.size());
            for (const auto& device : deviceStatus.Devices)
            {
                if (!device.second.DiscoveryAttempted) continue;
                ++output.CandidateInventoryAttemptedParentCount;
                if (!device.second.CandidateInventory.Complete)
                {
                    ++output.CandidateInventoryIncompleteParentCount;
                    continue;
                }
                ++output.CandidateInventoryCompleteParentCount;
                output.CandidateFunctions.insert(output.CandidateFunctions.end(),
                    device.second.CandidateInventory.Functions.begin(),
                    device.second.CandidateInventory.Functions.end());
            }
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                for (const auto& session : m_Sessions)
                {
                    // A cancelled worker remains in the private history map
                    // after detach. Do not expose that snapshot as a current
                    // attachment unless the device host still reports the
                    // same complete-pair generation.
                    const auto device = deviceStatus.Devices.find(session.first);
                    if (device == deviceStatus.Devices.end() ||
                        !IsCurrentNativeSidecarApplicationSessionAttachment(
                            session.second, device->second.CompletePairPresent,
                            device->second.GenerationNumber))
                        continue;
                    output.Sessions.push_back(session.second);
                }
            }
        }

    private:
        class DeviceOps final
        {
        public:
            explicit DeviceOps(NativeSidecarDeviceWorker& worker) noexcept : m_Worker(worker) {}

            bool Preflight(const WinUsbNcmInterfacePair& pair,
                const NativeSidecarApplicationSessionOptions& options, HANDLE cancelEvent,
                DWORD& error) noexcept
            {
                const auto& result = m_Worker.RunPreflight(pair,
                    options.CredentialTargetPath, options.ProfilePath,
                    options.SelfInfoPath, options.CredentialFile, true, cancelEvent);
                error = result.Win32Error;
                return result.Succeeded;
            }

            bool CopyWorkerProgress(
                NativeSidecarApplicationSessionSnapshot& snapshot) const noexcept
            {
                const auto& report = m_Worker.CurrentReport();
                snapshot.WorkerCurrentStage = NativeSidecarDeviceWorker::StageName(
                    report.CurrentStage);
                snapshot.WorkerLastStage = NativeSidecarDeviceWorker::StageName(
                    report.LastStage);
                snapshot.WorkerError = report.Win32Error;
                snapshot.NcmFunctionValidatedThisGeneration =
                    report.NcmFunctionValidatedThisGeneration;
                snapshot.NcmConfigurationValue = report.NcmConfigurationValue;
                snapshot.NcmControlInterfaceNumber = report.NcmControlInterfaceNumber;
                snapshot.NcmDataInterfaceNumber = report.NcmDataInterfaceNumber;
                snapshot.NcmVersionBcd = report.NcmVersionBcd;
                snapshot.NcmCapabilities = report.NcmCapabilities;
                snapshot.NcmMaxSegmentSize = report.NcmMaxSegmentSize;
                return true;
            }

            template<class ProgressCallback>
            bool EstablishRoute(const NativeSidecarRouteRequest& request,
                HANDLE cancelEvent, DWORD& error,
                ProgressCallback&& progressCallback) noexcept
            {
                try
                {
                    const auto result = RunNativeSidecarRouteBootstrapWithProgress(
                        m_Worker, request, cancelEvent,
                        std::forward<ProgressCallback>(progressCallback));
                    error = result.SetupError != ERROR_SUCCESS ? result.SetupError
                        : m_Worker.CurrentReport().Win32Error;
                    return result.RouteReady;
                }
                catch (...)
                {
                    error = ERROR_NOT_ENOUGH_MEMORY;
                    return false;
                }
            }

        private:
            NativeSidecarDeviceWorker& m_Worker;
        };

        DWORD RunAttachment(const WinUsbNcmInterfacePair& pair, uint64_t generation,
            HANDLE cancelEvent) noexcept
        {
            NativeSidecarApplicationSessionSnapshot snapshot{};
            std::wstring deviceKey;
            try
            {
                deviceKey = pair.DeviceInstanceId;
                std::lock_guard<std::mutex> lock(m_Mutex);
                if (generation == 0) return ERROR_INVALID_STATE;
                snapshot.AttachmentGeneration = generation;
                m_Sessions[deviceKey] = snapshot;
            }
            catch (...) { return ERROR_NOT_ENOUGH_MEMORY; }
            auto publish = [this, &deviceKey](const NativeSidecarApplicationSessionSnapshot& update)
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                const auto found = m_Sessions.find(deviceKey);
                if (found != m_Sessions.end() &&
                    found->second.AttachmentGeneration == update.AttachmentGeneration)
                    found->second = update;
            };

            const HRESULT apartment = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            if (FAILED(apartment))
            {
                snapshot.State = NativeSidecarApplicationSessionState::Failed;
                snapshot.Win32Error = apartment == RPC_E_CHANGED_MODE
                    ? ERROR_INVALID_STATE : HRESULT_CODE(apartment);
                publish(snapshot);
                return snapshot.Win32Error;
            }
            struct CoUninitializeOnExit final { ~CoUninitializeOnExit() { CoUninitialize(); } } uninitialize;

            NativeSidecarDeviceWorker worker;
            DeviceOps ops(worker);
            NativeSidecarApplicationSessionOptions options;
            try
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                options = m_Options;
            }
            catch (...)
            {
                snapshot.State = NativeSidecarApplicationSessionState::Failed;
                snapshot.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
                publish(snapshot);
                return snapshot.Win32Error;
            }
            const DWORD result = RunNativeSidecarApplicationSessionAttachment(
                ops, pair, options, snapshot, publish, cancelEvent);
            const auto& workerReport = worker.CurrentReport();
            const wchar_t* ncmFailureStage = workerReport.NcmOpenFailureStage;
            if ((ncmFailureStage && *ncmFailureStage) ||
                workerReport.NcmRestoreError != ERROR_SUCCESS ||
                workerReport.NcmDeviceStateMayHaveChanged ||
                workerReport.NcmRestoreResultKnown ||
                workerReport.NcmDeviceStateObservationValid ||
                workerReport.NcmFunctionValidatedThisGeneration)
            {
                NativeSidecarApplicationSessionSnapshot current{};
                bool hasCurrent = false;
                {
                    std::lock_guard<std::mutex> lock(m_Mutex);
                    const auto found = m_Sessions.find(deviceKey);
                    if (found != m_Sessions.end() &&
                        found->second.AttachmentGeneration == generation)
                    {
                        current = found->second;
                        hasCurrent = true;
                    }
                }
                if (hasCurrent)
                {
                    current.NcmOpenFailureStage = ncmFailureStage;
                    current.NcmRestoreError = workerReport.NcmRestoreError;
                    current.NcmDeviceStateMayHaveChanged =
                        workerReport.NcmDeviceStateMayHaveChanged;
                    current.NcmRestoreResultKnown = workerReport.NcmRestoreResultKnown;
                    current.NcmDeviceStateObservationValid =
                        workerReport.NcmDeviceStateObservationValid;
                    current.NcmFunctionValidatedThisGeneration =
                        workerReport.NcmFunctionValidatedThisGeneration;
                    current.NcmConfigurationValue = workerReport.NcmConfigurationValue;
                    current.NcmControlInterfaceNumber = workerReport.NcmControlInterfaceNumber;
                    current.NcmDataInterfaceNumber = workerReport.NcmDataInterfaceNumber;
                    current.NcmVersionBcd = workerReport.NcmVersionBcd;
                    current.NcmCapabilities = workerReport.NcmCapabilities;
                    current.NcmMaxSegmentSize = workerReport.NcmMaxSegmentSize;
                    current.WorkerCurrentStage = NativeSidecarDeviceWorker::StageName(
                        workerReport.CurrentStage);
                    current.WorkerLastStage = NativeSidecarDeviceWorker::StageName(
                        workerReport.LastStage);
                    current.WorkerError = workerReport.Win32Error;
                    publish(current);
                }
            }
            return result;
        }

        NativeSidecarDeviceHost m_Host;
        std::mutex m_LifecycleMutex;
        mutable std::mutex m_Mutex;
        NativeSidecarApplicationSessionOptions m_Options{};
        std::map<std::wstring, NativeSidecarApplicationSessionSnapshot,
            NativeSidecarDeviceHost::CaseInsensitiveLess> m_Sessions;
        bool m_Running = false;
    };
}
