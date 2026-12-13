#pragma once

#include "NativeSidecarAttachmentSupervisor.h"
#include "NativeSidecarDeviceMonitor.h"

#include <setupapi.h>

#include <algorithm>
#include <functional>
#include <map>
#include <limits>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#pragma comment(lib, "setupapi.lib")

namespace OpenSidecar
{
    // Long-lived coordinator for already-WinUSB-bound Apple NCM interfaces.
    // It never opens the interfaces itself: the worker receives the exact pair
    // returned by scoped discovery and owns its session lifetime.
    class NativeSidecarDeviceHost final
    {
    public:
        // One invocation owns one complete attachment generation. Implementors
        // should keep their session loop alive until cancelEvent is signaled,
        // retry transient transport errors with bounded backoff, and return
        // promptly after cancellation. A terminal return is reported in Query;
        // the manager does not spin-restart a still-present device. Workers
        // must not call this host's Start or Stop methods from the callback.
        using Generation = NativeSidecarAttachmentSupervisor::Generation;
        using Worker = std::function<DWORD(const WinUsbNcmInterfacePair&,
            Generation generation, HANDLE cancelEvent)>;

        struct CaseInsensitiveLess final
        {
            bool operator()(const std::wstring& left, const std::wstring& right) const noexcept
            {
                return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_LESS_THAN;
            }
        };

        struct DeviceStatus final
        {
            Generation GenerationNumber = 0;
            bool CompletePairPresent = false;
            // Status-only observations of paths registered for the product's
            // WinUSB NCM interface GUID. These are MI-shape candidates only;
            // they do not prove descriptor membership, Union pairing, or that
            // a path is safe to open.
            bool Mi02GuidPathPresent = false;
            bool Mi03GuidPathPresent = false;
            bool Mi04GuidPathPresent = false;
            bool Mi05GuidPathPresent = false;
            bool DiscoveryAttempted = false;
            // Sanitized descriptor-derived inventory for this reconciliation.
            // It contains only numeric function/interface metadata and fixed
            // join labels; it has no paths, device IDs, container IDs, or peer
            // identity. SelectionAttempted remains false by construction.
            WinUsbNcmCandidateInventoryStatus CandidateInventory{};
            bool WorkerRunning = false;
            bool WorkerCompleted = false;
            DWORD WorkerExitCode = ERROR_SUCCESS;
            DWORD DiscoveryError = ERROR_SUCCESS;
            DWORD WorkerStartError = ERROR_SUCCESS;
            DWORD ParentNotificationError = ERROR_SUCCESS;
        };

        struct Status final
        {
            bool Running = false;
            // True means the two SetupAPI passes used by reconciliation both
            // completed. This snapshot is non-atomic and covers only paths
            // registered for WinUsbNcmDeviceInterfaceGuid; it says nothing
            // about unregistered PDOs or interfaces that may exist in another mode.
            bool RegisteredNcmGuidPathInventoryComplete = false;
            DWORD LastScanError = ERROR_SUCCESS;
            std::map<std::wstring, DeviceStatus, CaseInsensitiveLess> Devices;
        };

        // One-shot, strictly read-only projection for diagnostics. It enumerates
        // registered NCM interface paths, reads parent-hub descriptors, and
        // brackets that read with SetupAPI snapshots. It never opens an NCM
        // interface path or starts a worker. All returned function rows are
        // sanitized numeric metadata; attachment and peer identifiers remain
        // private to discovery.
        struct ReadOnlyCandidateInventory final
        {
            bool NcmGuidPathInventoryComplete = false;
            bool DescriptorInventoryAttempted = false;
            bool DescriptorInventoryComplete = false;
            uint32_t RegisteredNcmAppleParentCount = 0;
            bool ParentMappingAmbiguous = false;
            uint32_t DescriptorInventoryFailureCount = 0;
            DWORD LastDescriptorError = ERROR_SUCCESS;
            std::vector<WinUsbNcmFunctionCandidateStatus> Functions;
        };

        static HRESULT QueryReadOnlyCandidateInventory(
            ReadOnlyCandidateInventory& output) noexcept
        {
            output = {};
            try
            {
                std::vector<std::wstring> presentLinks;
                HRESULT result = NativeSidecarDeviceMonitor::EnumeratePresentInterfaces(
                    presentLinks);
                if (FAILED(result)) return result;

                std::set<std::wstring, CaseInsensitiveLess> presentLinkSet;
                for (const auto& link : presentLinks) presentLinkSet.insert(link);

                std::map<std::wstring, ParentCandidate, CaseInsensitiveLess> parents;
                DWORD error = ERROR_SUCCESS;
                result = EnumerateAppleParents(presentLinkSet, parents, error);
                if (FAILED(result))
                    return HRESULT_FROM_WIN32(error ? error : ERROR_GEN_FAILURE);

                output.NcmGuidPathInventoryComplete = true;
                output.RegisteredNcmAppleParentCount =
                    static_cast<uint32_t>(parents.size());
                if (parents.size() > 1)
                {
                    output.ParentMappingAmbiguous = true;
                    return HRESULT_FROM_WIN32(ERROR_DUP_NAME);
                }

                if (parents.empty())
                {
                    // An empty registered-GUID path set says nothing about
                    // descriptors when the interface has another/no binding.
                    return S_OK;
                }

                std::vector<WinUsbNcmJoinedFunctionCandidate> joined;
                WinUsbNcmCandidateInventoryStatus inventory{};
                error = ERROR_SUCCESS;
                output.DescriptorInventoryAttempted = true;
                if (!WinUsbNcmInterfaceDiscovery::DiscoverJoinedCandidatesForDevice(
                        parents.begin()->first, joined, error, &inventory) ||
                    !inventory.Complete || inventory.SelectionAttempted)
                {
                    output.DescriptorInventoryFailureCount = 1;
                    output.LastDescriptorError = error ? error : ERROR_INVALID_DATA;
                    return HRESULT_FROM_WIN32(output.LastDescriptorError);
                }
                output.Functions = std::move(inventory.Functions);
                output.DescriptorInventoryComplete = true;
                return S_OK;
            }
            catch (...)
            {
                output = {};
                return E_OUTOFMEMORY;
            }
        }

        // Small hardware-free seams for deterministic manager tests.
        static bool IsNcm4PairComplete(bool hasMi04Control, bool hasMi05Data) noexcept
        {
            return hasMi04Control && hasMi05Data;
        }

        static bool HasMi02AndMi03GuidPathCandidates(bool hasMi02, bool hasMi03) noexcept
        {
            return hasMi02 && hasMi03;
        }

        static bool IsPairDiscovered(DWORD discoveryError) noexcept
        {
            return discoveryError == ERROR_SUCCESS;
        }

        static bool NeedsPeriodicReconcileRetry(const DeviceStatus& device) noexcept
        {
            // A nonzero generation means a worker did start. Even if it later
            // exits, the manager must not turn a terminal result into an
            // automatic restart loop.
            return device.CompletePairPresent && device.GenerationNumber == 0 &&
                (device.DiscoveryError != ERROR_SUCCESS ||
                    device.WorkerStartError != ERROR_SUCCESS);
        }

        static bool NeedsPeriodicReconcileRetry(const Status& status) noexcept
        {
            if (status.LastScanError != ERROR_SUCCESS) return true;
            return std::any_of(status.Devices.begin(), status.Devices.end(),
                [](const auto& item) { return NeedsPeriodicReconcileRetry(item.second); });
        }

        static DWORD NextReconcileRetryDelayMs(DWORD currentDelayMs) noexcept
        {
            constexpr DWORD MinimumDelayMs = 500;
            constexpr DWORD MaximumDelayMs = 8000;
            if (currentDelayMs < MinimumDelayMs) return MinimumDelayMs;
            if (currentDelayMs >= MaximumDelayMs / 2) return MaximumDelayMs;
            return currentDelayMs * 2;
        }

        static bool TryAdvanceGeneration(Generation current, Generation& next) noexcept
        {
            if (current == (std::numeric_limits<Generation>::max)()) return false;
            next = current + 1;
            return next != 0;
        }

        NativeSidecarDeviceHost() = default;
        ~NativeSidecarDeviceHost() { Stop(); }
        NativeSidecarDeviceHost(const NativeSidecarDeviceHost&) = delete;
        NativeSidecarDeviceHost& operator=(const NativeSidecarDeviceHost&) = delete;

        HRESULT Start(Worker worker) noexcept
        {
            if (!worker) return HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER);
            std::lock_guard<std::mutex> lifecycle(m_LifecycleMutex);
            if (m_Started) return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);

            m_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_StopEvent) return HRESULT_FROM_WIN32(GetLastError());
            HRESULT result = m_Monitor.Start();
            if (FAILED(result))
            {
                CloseHandle(m_StopEvent);
                m_StopEvent = nullptr;
                return result;
            }

            // Required register-then-enumerate ordering closes the startup
            // arrival window. The first manager pass reconciles this snapshot;
            // notifications queued during that pass trigger another scan.
            std::vector<std::wstring> initialInterfaces;
            result = NativeSidecarDeviceMonitor::EnumeratePresentInterfaces(initialInterfaces);
            if (FAILED(result))
            {
                m_Monitor.Stop();
                CloseHandle(m_StopEvent);
                m_StopEvent = nullptr;
                return result;
            }

            m_Worker = std::move(worker);
            {
                std::lock_guard<std::mutex> statusLock(m_StatusMutex);
                m_LastScanError = ERROR_SUCCESS;
                m_RegisteredNcmGuidPathInventoryComplete = false;
                m_DeviceStatus.clear();
            }
            m_Started = true;
            try
            {
                m_ManagerThread = std::thread([this, links = std::move(initialInterfaces)]() mutable
                {
                    try { (void)Reconcile(links, true); }
                    catch (...) { SetScanError(ERROR_NOT_ENOUGH_MEMORY); }
                    ManagerLoop();
                });
            }
            catch (...)
            {
                m_Started = false;
                m_Worker = {};
                m_Monitor.Stop();
                CloseHandle(m_StopEvent);
                m_StopEvent = nullptr;
                return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
            }
            return S_OK;
        }

        // Stop ordering is intentional: wake and join the manager before
        // unregistering callbacks or stopping workers. No manager operation
        // can then race monitor-handle destruction or supervisor teardown.
        void Stop() noexcept
        {
            std::lock_guard<std::mutex> lifecycle(m_LifecycleMutex);
            if (m_StopEvent) SetEvent(m_StopEvent);
            if (m_ManagerThread.joinable()) m_ManagerThread.join();
            m_Monitor.Stop();
            m_Supervisor.StopAll();
            m_Active.clear();
            m_Worker = {};
            if (m_StopEvent)
            {
                CloseHandle(m_StopEvent);
                m_StopEvent = nullptr;
            }
            m_Started = false;
            std::lock_guard<std::mutex> statusLock(m_StatusMutex);
            m_StatusRunning = false;
            // A stopped host has no authoritative present-device snapshot.
            // Retaining the last scan here makes Query() report stale
            // attachments after all workers have been joined (and can make a
            // subsequent observer mistake a stopped worker for a live one).
            m_LastScanError = ERROR_SUCCESS;
            m_RegisteredNcmGuidPathInventoryComplete = false;
            m_DeviceStatus.clear();
        }

        void Query(Status& output) const
        {
            output = {};
            std::lock_guard<std::mutex> lock(m_StatusMutex);
            output.Running = m_StatusRunning;
            output.RegisteredNcmGuidPathInventoryComplete =
                m_RegisteredNcmGuidPathInventoryComplete;
            output.LastScanError = m_LastScanError;
            output.Devices = m_DeviceStatus;
            for (auto& item : output.Devices)
            {
                if (item.second.GenerationNumber == 0) continue;
                NativeSidecarAttachmentSupervisor::AttachmentStatus workerStatus{};
                if (m_Supervisor.Query(item.first, workerStatus))
                {
                    item.second.WorkerRunning = workerStatus.Running;
                    item.second.WorkerCompleted = workerStatus.Completed;
                    item.second.WorkerExitCode = workerStatus.ExitCode;
                }
            }
        }

    private:
        struct ParentCandidate final
        {
            bool HasControl = false;
            bool HasData = false;
            bool HasMi02 = false;
            bool HasMi03 = false;
        };

        struct ActiveWorker final
        {
            Generation GenerationNumber = 0;
            WinUsbNcmInterfacePair Pair;
        };

        static bool GetDeviceInstanceId(HDEVINFO devices, SP_DEVINFO_DATA& info,
            std::wstring& output, DWORD& error)
        {
            DWORD chars = 0;
            SetLastError(ERROR_SUCCESS);
            (void)SetupDiGetDeviceInstanceIdW(devices, &info, nullptr, 0, &chars);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || chars < 2)
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<wchar_t> buffer;
            try { buffer.resize(chars); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (!SetupDiGetDeviceInstanceIdW(devices, &info, buffer.data(), chars, nullptr))
            {
                error = GetLastError();
                return false;
            }
            try { output.assign(buffer.data()); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            return true;
        }

        static bool GetAppleParentId(HDEVINFO devices, SP_DEVINFO_DATA& info,
            std::wstring& output, DWORD& error)
        {
            // DEVPKEY_Device_Parent. The NCM discovery path independently
            // validates this same property on both members before opening.
            const DEVPROPKEY parentKey = {
                { 0x4340A6C5, 0x93FA, 0x4706,
                    { 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7 } }, 8 };
            wchar_t buffer[512]{};
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            if (!SetupDiGetDevicePropertyW(devices, &info, &parentKey, &type,
                    reinterpret_cast<PBYTE>(buffer), sizeof(buffer), &bytes, 0))
            {
                error = GetLastError();
                return false;
            }
            if (type != DEVPROP_TYPE_STRING || bytes < 2 * sizeof(wchar_t) ||
                bytes > sizeof(buffer) || bytes % sizeof(wchar_t) != 0 ||
                buffer[bytes / sizeof(wchar_t) - 1] != L'\0' ||
                !IsAppleNcmParentInstanceId(buffer))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            try { output.assign(buffer); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            return true;
        }

        static HRESULT EnumerateAppleParents(
            const std::set<std::wstring, CaseInsensitiveLess>& presentLinks,
            std::map<std::wstring, ParentCandidate, CaseInsensitiveLess>& parents,
            DWORD& error) noexcept
        {
            parents.clear();
            error = ERROR_SUCCESS;
            HDEVINFO devices = SetupDiGetClassDevsW(&WinUsbNcmDeviceInterfaceGuid,
                nullptr, nullptr, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
            if (devices == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return HRESULT_FROM_WIN32(error);
            }

            DWORD failure = ERROR_SUCCESS;
            for (DWORD index = 0;; ++index)
            {
                SP_DEVICE_INTERFACE_DATA interfaceData{};
                interfaceData.cbSize = sizeof(interfaceData);
                if (!SetupDiEnumDeviceInterfaces(devices, nullptr,
                        &WinUsbNcmDeviceInterfaceGuid, index, &interfaceData))
                {
                    const DWORD last = GetLastError();
                    if (last != ERROR_NO_MORE_ITEMS) failure = last;
                    break;
                }
                DWORD required = 0;
                SetLastError(ERROR_SUCCESS);
                (void)SetupDiGetDeviceInterfaceDetailW(devices, &interfaceData,
                    nullptr, 0, &required, nullptr);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required <
                        sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
                {
                    failure = GetLastError();
                    if (failure == ERROR_SUCCESS) failure = ERROR_INVALID_DATA;
                    break;
                }
                std::vector<BYTE> bytes;
                try { bytes.resize(required); }
                catch (...) { failure = ERROR_NOT_ENOUGH_MEMORY; break; }
                auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(bytes.data());
                detail->cbSize = sizeof(*detail);
                SP_DEVINFO_DATA info{};
                info.cbSize = sizeof(info);
                if (!SetupDiGetDeviceInterfaceDetailW(devices, &interfaceData,
                        detail, required, nullptr, &info))
                {
                    failure = GetLastError();
                    break;
                }
                if (presentLinks.find(detail->DevicePath) == presentLinks.end()) continue;
                std::wstring instanceId;
                if (!GetDeviceInstanceId(devices, info, instanceId, failure)) break;
                UCHAR interfaceNumber = 0;
                if (!TryGetAppleNcmInterfaceNumber(instanceId, interfaceNumber))
                    continue;

                std::wstring parent;
                if (!GetAppleParentId(devices, info, parent, failure)) break;
                try
                {
                    auto& candidate = parents[parent];
                    candidate.HasMi02 = candidate.HasMi02 || interfaceNumber == 2;
                    candidate.HasMi03 = candidate.HasMi03 || interfaceNumber == 3;
                    candidate.HasControl = candidate.HasControl || interfaceNumber == 4;
                    candidate.HasData = candidate.HasData || interfaceNumber == 5;
                }
                catch (...) { failure = ERROR_NOT_ENOUGH_MEMORY; break; }
            }
            SetupDiDestroyDeviceInfoList(devices);
            if (failure != ERROR_SUCCESS)
            {
                parents.clear();
                error = failure;
                return HRESULT_FROM_WIN32(failure);
            }
            return S_OK;
        }

        void ManagerLoop() noexcept
        {
            DWORD retryDelayMs = 500;
            ULONGLONG nextRetryAt = 0;
            {
                std::lock_guard<std::mutex> lock(m_StatusMutex);
                m_StatusRunning = true;
            }
            for (;;)
            {
                NativeSidecarDeviceMonitor::Event event{};
                const HRESULT waited = m_Monitor.WaitNext(m_StopEvent, 500, event);
                if (waited == HRESULT_FROM_WIN32(ERROR_CANCELLED)) break;
                if (FAILED(waited))
                {
                    SetScanError(HRESULT_CODE(waited));
                    if (WaitForSingleObject(m_StopEvent, 1000) == WAIT_OBJECT_0) break;
                    continue;
                }
                if (waited == S_FALSE)
                {
                    RefreshWorkerStatuses();
                    if (NeedsPeriodicReconcileRetryCurrent())
                    {
                        const ULONGLONG now = GetTickCount64();
                        if (now >= nextRetryAt)
                        {
                            try { (void)Reconcile({}, false); }
                            catch (...) { SetScanError(ERROR_NOT_ENOUGH_MEMORY); }
                            if (NeedsPeriodicReconcileRetryCurrent())
                            {
                                nextRetryAt = GetTickCount64() + retryDelayMs;
                                retryDelayMs = NextReconcileRetryDelayMs(retryDelayMs);
                            }
                            else
                            {
                                retryDelayMs = 500;
                                nextRetryAt = 0;
                            }
                        }
                    }
                    else { retryDelayMs = 500; nextRetryAt = 0; }
                    continue;
                }
                // A fresh present scan remains authoritative for topology.
                // However, a matching removal invalidates the old worker even
                // if the same symbolic path has already reappeared: path reuse
                // cannot prove the old attachment generation is still current.
                retryDelayMs = 500;
                nextRetryAt = 0;
                const std::wstring_view removedPath =
                    event.Kind == NativeSidecarDeviceMonitor::Action::Removal
                    ? std::wstring_view(event.SymbolicLink) : std::wstring_view{};
                const std::wstring_view removedParent =
                    event.Kind == NativeSidecarDeviceMonitor::Action::ParentRemoval
                    ? std::wstring_view(event.ParentInstanceId) : std::wstring_view{};
                const bool notificationHistoryLost =
                    event.Kind == NativeSidecarDeviceMonitor::Action::RescanRequired;
                try { (void)Reconcile({}, false, removedPath, removedParent,
                    notificationHistoryLost); }
                catch (...) { SetScanError(ERROR_NOT_ENOUGH_MEMORY); }
            }
            std::lock_guard<std::mutex> lock(m_StatusMutex);
            m_StatusRunning = false;
        }

        void RefreshWorkerStatuses() noexcept
        {
            try
            {
                std::lock_guard<std::mutex> lock(m_StatusMutex);
                for (auto& item : m_DeviceStatus)
                {
                    if (item.second.GenerationNumber == 0) continue;
                    NativeSidecarAttachmentSupervisor::AttachmentStatus workerStatus{};
                    if (!m_Supervisor.Query(item.first, workerStatus)) continue;
                    item.second.WorkerRunning = workerStatus.Running;
                    item.second.WorkerCompleted = workerStatus.Completed;
                    item.second.WorkerExitCode = workerStatus.ExitCode;
                }
            }
            catch (...) { SetScanError(ERROR_GEN_FAILURE); }
        }

        HRESULT Reconcile(const std::vector<std::wstring>& initialSnapshot,
            bool useInitialSnapshot, std::wstring_view removedPath = {},
            std::wstring_view removedParent = {},
            bool notificationHistoryLost = false)
        {
            // Keep event-driven reconciliation and all worker transitions
            // serialized on this sole manager thread.
            std::vector<std::wstring> presentLinks;
            if (useInitialSnapshot) presentLinks = initialSnapshot;
            else
            {
                const HRESULT snapshotResult = NativeSidecarDeviceMonitor::EnumeratePresentInterfaces(presentLinks);
                if (FAILED(snapshotResult))
                {
                    SetScanError(HRESULT_CODE(snapshotResult));
                    return snapshotResult;
                }
            }

            std::set<std::wstring, CaseInsensitiveLess> presentLinkSet;
            for (const auto& link : presentLinks) presentLinkSet.insert(link);
            std::map<std::wstring, ParentCandidate, CaseInsensitiveLess> parents;
            DWORD error = ERROR_SUCCESS;
            HRESULT result = EnumerateAppleParents(presentLinkSet, parents, error);
            if (FAILED(result))
            {
                SetScanError(error);
                return result;
            }

            std::map<std::wstring, DWORD, CaseInsensitiveLess> parentNotificationErrors;
            for (const auto& parent : parents)
            {
                const HRESULT watched = m_Monitor.WatchDeviceInstance(parent.first);
                if (FAILED(watched))
                    parentNotificationErrors.emplace(parent.first, HRESULT_CODE(watched));
            }
            m_Monitor.UnwatchDeviceInstancesNotIn(parents);

            struct FoundPair final
            {
                WinUsbNcmInterfacePair Pair;
                bool DiscoveryAttempted = false;
                DWORD Error = ERROR_SUCCESS;
                DWORD WorkerStartError = ERROR_SUCCESS;
                WinUsbNcmCandidateInventoryStatus CandidateInventory{};
            };
            std::map<std::wstring, FoundPair, CaseInsensitiveLess> found;
            for (const auto& item : parents)
            {
                FoundPair candidate{};
                candidate.DiscoveryAttempted = true;
                std::vector<WinUsbNcmJoinedFunctionCandidate> joined;
                if (WinUsbNcmInterfaceDiscovery::DiscoverJoinedCandidatesForDevice(
                        item.first, joined, candidate.Error,
                        &candidate.CandidateInventory))
                {
                    // No current evidence selects one of several NCM functions
                    // for the Sidecar route. Keep the worker closed unless the
                    // complete descriptor/PnP join yields exactly one.
                    if (joined.size() == 1)
                        candidate.Pair = std::move(joined.front().Pair);
                    else if (joined.empty())
                        candidate.Error = candidate.CandidateInventory.Functions.empty()
                            ? ERROR_NOT_FOUND : ERROR_NOT_READY;
                    else
                        candidate.Error = ERROR_DUP_NAME;
                }
                found.emplace(item.first, std::move(candidate));
            }

            DWORD transitionError = ERROR_SUCCESS;
            for (auto it = m_Active.begin(); it != m_Active.end();)
            {
                const auto current = found.find(it->first);
                const bool removedActivePath = !removedPath.empty() &&
                    (SamePath(it->second.Pair.ControlPath, removedPath) ||
                        SamePath(it->second.Pair.DataPath, removedPath));
                const bool removedActiveParent = !removedParent.empty() &&
                    SamePath(it->first, removedParent);
                const bool parentNotificationReady =
                    m_Monitor.IsWatchingDeviceInstance(it->first);
                const bool samePair = parentNotificationReady &&
                    !notificationHistoryLost && !removedActivePath &&
                    !removedActiveParent &&
                    current != found.end() &&
                    current->second.DiscoveryAttempted &&
                    current->second.Error == ERROR_SUCCESS &&
                    current->second.Pair.ControlPath == it->second.Pair.ControlPath &&
                    current->second.Pair.DataPath == it->second.Pair.DataPath &&
                    current->second.Pair.DescriptorMetadata.configurationValue ==
                        it->second.Pair.DescriptorMetadata.configurationValue &&
                    current->second.Pair.DescriptorMetadata.controlInterfaceNumber ==
                        it->second.Pair.DescriptorMetadata.controlInterfaceNumber &&
                    current->second.Pair.DescriptorMetadata.dataInterfaceNumber ==
                        it->second.Pair.DescriptorMetadata.dataInterfaceNumber &&
                    current->second.Pair.DescriptorMetadata.ncmCapabilities ==
                        it->second.Pair.DescriptorMetadata.ncmCapabilities &&
                    current->second.Pair.DescriptorMetadata.ncmVersion ==
                        it->second.Pair.DescriptorMetadata.ncmVersion &&
                    current->second.Pair.DescriptorMetadata.ethernetMaxSegment ==
                        it->second.Pair.DescriptorMetadata.ethernetMaxSegment;
                if (samePair) { ++it; continue; }
                const HRESULT stopped = m_Supervisor.OnRemoval(it->first, it->second.GenerationNumber);
                if (FAILED(stopped)) transitionError = HRESULT_CODE(stopped);
                it = m_Active.erase(it);
            }

            for (auto& item : found)
            {
                if (!item.second.DiscoveryAttempted ||
                    item.second.Error != ERROR_SUCCESS) continue;
                if (parentNotificationErrors.find(item.first) !=
                    parentNotificationErrors.end())
                {
                    item.second.WorkerStartError =
                        parentNotificationErrors.find(item.first)->second;
                    continue;
                }
                if (m_Active.find(item.first) != m_Active.end()) continue;
                Generation& generation = m_NextGeneration[item.first];
                Generation nextGeneration = 0;
                if (!TryAdvanceGeneration(generation, nextGeneration))
                {
                    item.second.WorkerStartError = ERROR_ARITHMETIC_OVERFLOW;
                    continue;
                }
                generation = nextGeneration;
                const Generation currentGeneration = generation;
                WinUsbNcmInterfacePair pair = item.second.Pair;
                const HRESULT started = m_Supervisor.OnArrival(item.first, currentGeneration,
                    [worker = m_Worker, pair](Generation generation, HANDLE cancelEvent) mutable
                    { return worker(pair, generation, cancelEvent); });
                if (FAILED(started))
                {
                    item.second.WorkerStartError = HRESULT_CODE(started);
                    continue;
                }
                try
                {
                    const auto inserted = m_Active.emplace(item.first,
                        ActiveWorker{ currentGeneration, std::move(pair) });
                    if (!inserted.second)
                    {
                        (void)m_Supervisor.OnRemoval(item.first, currentGeneration);
                        item.second.WorkerStartError = ERROR_ALREADY_EXISTS;
                    }
                }
                catch (...)
                {
                    // Do not leave a live supervisor worker without a manager
                    // record that can cancel it on removal or shutdown.
                    (void)m_Supervisor.OnRemoval(item.first, currentGeneration);
                    item.second.WorkerStartError = ERROR_NOT_ENOUGH_MEMORY;
                }
            }

            {
                std::lock_guard<std::mutex> lock(m_StatusMutex);
                m_LastScanError = transitionError;
                m_DeviceStatus.clear();
                for (const auto& parent : parents)
                {
                    DeviceStatus state{};
                    state.Mi02GuidPathPresent = parent.second.HasMi02;
                    state.Mi03GuidPathPresent = parent.second.HasMi03;
                    state.Mi04GuidPathPresent = parent.second.HasControl;
                    state.Mi05GuidPathPresent = parent.second.HasData;
                    const auto notificationError =
                        parentNotificationErrors.find(parent.first);
                    if (notificationError != parentNotificationErrors.end())
                        state.ParentNotificationError = notificationError->second;
                    const auto pair = found.find(parent.first);
                    state.CompletePairPresent = pair != found.end() &&
                        pair->second.DiscoveryAttempted &&
                        pair->second.Error == ERROR_SUCCESS;
                    if (pair != found.end())
                    {
                        state.DiscoveryAttempted = pair->second.DiscoveryAttempted;
                        state.CandidateInventory = pair->second.CandidateInventory;
                        if (pair->second.DiscoveryAttempted)
                            state.DiscoveryError = pair->second.Error;
                        state.WorkerStartError = pair->second.WorkerStartError;
                    }
                    const auto active = m_Active.find(parent.first);
                    if (active != m_Active.end())
                    {
                        state.GenerationNumber = active->second.GenerationNumber;
                        NativeSidecarAttachmentSupervisor::AttachmentStatus workerStatus{};
                        (void)m_Supervisor.Query(parent.first, workerStatus);
                        state.WorkerRunning = workerStatus.Running;
                        state.WorkerCompleted = workerStatus.Completed;
                        state.WorkerExitCode = workerStatus.ExitCode;
                    }
                    m_DeviceStatus.emplace(parent.first, state);
                }
                m_RegisteredNcmGuidPathInventoryComplete = true;
            }
            return S_OK;
        }

        static bool SamePath(const std::wstring& path,
            std::wstring_view candidate) noexcept
        {
            return !path.empty() && !candidate.empty() &&
                CompareStringOrdinal(path.c_str(), static_cast<int>(path.size()),
                    candidate.data(), static_cast<int>(candidate.size()), TRUE) == CSTR_EQUAL;
        }

        void SetScanError(DWORD error) noexcept
        {
            std::lock_guard<std::mutex> lock(m_StatusMutex);
            m_LastScanError = error;
            m_RegisteredNcmGuidPathInventoryComplete = false;
        }

        DWORD LastScanError() const noexcept
        {
            std::lock_guard<std::mutex> lock(m_StatusMutex);
            return m_LastScanError;
        }

        bool NeedsPeriodicReconcileRetryCurrent() const noexcept
        {
            std::lock_guard<std::mutex> lock(m_StatusMutex);
            if (m_LastScanError != ERROR_SUCCESS) return true;
            return std::any_of(m_DeviceStatus.begin(), m_DeviceStatus.end(),
                [](const auto& item) { return NeedsPeriodicReconcileRetry(item.second); });
        }

        mutable std::mutex m_LifecycleMutex;
        mutable std::mutex m_StatusMutex;
        NativeSidecarDeviceMonitor m_Monitor;
        NativeSidecarAttachmentSupervisor m_Supervisor;
        Worker m_Worker;
        HANDLE m_StopEvent = nullptr;
        std::thread m_ManagerThread;
        bool m_Started = false;
        bool m_StatusRunning = false;
        bool m_RegisteredNcmGuidPathInventoryComplete = false;
        DWORD m_LastScanError = ERROR_SUCCESS;
        std::map<std::wstring, DeviceStatus, CaseInsensitiveLess> m_DeviceStatus;
        std::map<std::wstring, ActiveWorker, CaseInsensitiveLess> m_Active;
        std::map<std::wstring, Generation, CaseInsensitiveLess> m_NextGeneration;
    };
}
