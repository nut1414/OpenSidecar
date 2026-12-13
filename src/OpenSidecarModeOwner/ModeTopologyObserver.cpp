#include "ModeTopologyObserver.h"

#include "ModeFilterClient.h"
#include "../OpenSidecarEncoder/WinUsbNcmBulkChannel.h"
#include "../OpenSidecarEncoder/NativeSidecarPnpReadiness.h"

#include <SetupAPI.h>
#include <cfgmgr32.h>
#include <devpropdef.h>

#include <array>
#include <cwchar>
#include <limits>
#include <new>
#include <string>
#include <vector>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")

namespace OpenSidecar::ModeOwner
{
    struct ModeTopologyObserver::NotificationState final
    {
        std::atomic<uint64_t> Generation{ 1 };
        std::atomic<bool> Faulted{ false };
    };

    namespace
    {
        constexpr wchar_t c_AppleParentPrefix[] = L"USB\\VID_05AC&PID_12AB\\";
        constexpr wchar_t c_AppleUsbInstancePrefix[] = L"USB\\VID_05AC&PID_12AB";

        class DeviceInfoSet final
        {
        public:
            explicit DeviceInfoSet(HDEVINFO value = INVALID_HANDLE_VALUE) noexcept
                : m_Value(value) {}
            ~DeviceInfoSet()
            {
                if (m_Value != INVALID_HANDLE_VALUE && m_Value != nullptr)
                    SetupDiDestroyDeviceInfoList(m_Value);
            }
            DeviceInfoSet(const DeviceInfoSet&) = delete;
            DeviceInfoSet& operator=(const DeviceInfoSet&) = delete;
            HDEVINFO Get() const noexcept { return m_Value; }

        private:
            HDEVINFO m_Value;
        };

        bool IsCancellationRequested(HANDLE cancellationEvent,
            DWORD& error) noexcept;

        bool ReadInstanceId(HDEVINFO devices, SP_DEVINFO_DATA& info,
            std::wstring& output, DWORD& error)
        {
            DWORD chars = 0;
            SetLastError(ERROR_SUCCESS);
            (void)SetupDiGetDeviceInstanceIdW(devices, &info, nullptr, 0, &chars);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || chars < 2 || chars > 32768)
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<wchar_t> buffer;
            try { buffer.resize(chars); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (!SetupDiGetDeviceInstanceIdW(devices, &info,
                    buffer.data(), chars, nullptr))
            {
                error = GetLastError();
                return false;
            }
            try { output.assign(buffer.data()); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            return true;
        }

        bool ReadStringProperty(HDEVINFO devices, SP_DEVINFO_DATA& info,
            const DEVPROPKEY& key, std::wstring& output, DWORD& error)
        {
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            const BOOL sizingCallSucceeded = SetupDiGetDevicePropertyW(
                devices, &info, &key, &type,
                nullptr, 0, &bytes, 0);
            const DWORD sizingError = sizingCallSucceeded ? ERROR_SUCCESS : GetLastError();
            if (sizingCallSucceeded || sizingError != ERROR_INSUFFICIENT_BUFFER)
            {
                error = sizingError;
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            if (bytes < sizeof(wchar_t) * 2 || bytes > 65536 ||
                bytes % sizeof(wchar_t) != 0)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<wchar_t> buffer;
            try { buffer.resize(bytes / sizeof(wchar_t)); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            SetLastError(ERROR_SUCCESS);
            if (!SetupDiGetDevicePropertyW(devices, &info, &key, &type,
                    reinterpret_cast<PBYTE>(buffer.data()), bytes, &bytes, 0))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            if (type != DEVPROP_TYPE_STRING || buffer.back() != L'\0' ||
                buffer.front() == L'\0')
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            try { output.assign(buffer.data()); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            return true;
        }

        bool ReadContainerId(HDEVINFO devices, SP_DEVINFO_DATA& info,
            GUID& output, DWORD& error)
        {
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            if (!SetupDiGetDevicePropertyW(devices, &info,
                    &DEVPKEY_Device_ContainerId, &type,
                    reinterpret_cast<PBYTE>(&output), sizeof(output), &bytes, 0))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            if (type != DEVPROP_TYPE_GUID || bytes != sizeof(output) ||
                IsEqualGUID(output, GUID{}))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            return true;
        }

        bool ReadPort(HDEVINFO devices, SP_DEVINFO_DATA& info,
            DWORD& output, DWORD& error)
        {
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            if (!SetupDiGetDevicePropertyW(devices, &info,
                    &DEVPKEY_Device_Address, &type,
                    reinterpret_cast<PBYTE>(&output), sizeof(output), &bytes, 0))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            if ((type != DEVPROP_TYPE_UINT32 && type != DEVPROP_TYPE_INT32) ||
                bytes != sizeof(output) ||
                (type == DEVPROP_TYPE_INT32 && static_cast<LONG>(output) < 0) ||
                output == 0 || output > 255)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            return true;
        }

        bool IsAppleParentId(std::wstring_view value) noexcept
        {
            constexpr size_t prefixLength = std::size(c_AppleParentPrefix) - 1;
            if (value.size() <= prefixLength ||
                _wcsnicmp(value.data(), c_AppleParentPrefix, prefixLength) != 0)
                return false;
            const std::wstring_view suffix = value.substr(prefixLength);
            return suffix.find(L'&') == std::wstring_view::npos &&
                suffix.find(L'\\') == std::wstring_view::npos;
        }

        template<class Snapshot>
        bool CaptureUniqueTarget(Snapshot& output, DWORD& error,
            HANDLE cancellationEvent)
        {
            output = {};
            if (IsCancellationRequested(cancellationEvent, error)) return false;
            DeviceInfoSet devices(SetupDiGetClassDevsW(nullptr, L"USB", nullptr,
                DIGCF_ALLCLASSES | DIGCF_PRESENT));
            if (devices.Get() == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return false;
            }

            const DEVPROPKEY parentKey = {
                { 0x4340A6C5, 0x93FA, 0x4706,
                    { 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7 } }, 8 };
            ULONG appleCount = 0;
            Snapshot selected{};
            for (DWORD index = 0;; ++index)
            {
                if (IsCancellationRequested(cancellationEvent, error)) return false;
                SP_DEVINFO_DATA info{};
                info.cbSize = sizeof(info);
                if (!SetupDiEnumDeviceInfo(devices.Get(), index, &info))
                {
                    const DWORD enumerationError = GetLastError();
                    if (enumerationError != ERROR_NO_MORE_ITEMS)
                    {
                        error = enumerationError;
                        return false;
                    }
                    break;
                }

                std::wstring instanceId;
                if (!ReadInstanceId(devices.Get(), info, instanceId, error)) return false;
                if (!IsAppleParentId(instanceId)) continue;
                if (++appleCount != 1)
                {
                    error = ERROR_DUP_NAME;
                    return false;
                }
                selected.InstanceId = std::move(instanceId);
                if (!ReadStringProperty(devices.Get(), info, parentKey,
                        selected.ParentInstanceId, error) ||
                    !ReadContainerId(devices.Get(), info, selected.ContainerId, error) ||
                    !ReadPort(devices.Get(), info, selected.Port, error))
                    return false;
            }
            if (appleCount != 1)
            {
                error = ERROR_NOT_FOUND;
                return false;
            }
            output = std::move(selected);
            error = ERROR_SUCCESS;
            return true;
        }

        template<class Snapshot>
        bool SameTarget(const Snapshot& left, const Snapshot& right) noexcept
        {
            const auto sameText = [](const std::wstring& a,
                const std::wstring& b) noexcept
            {
                return CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
                    b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
            };
            return sameText(left.InstanceId, right.InstanceId) &&
                sameText(left.ParentInstanceId, right.ParentInstanceId) &&
                IsEqualGUID(left.ContainerId, right.ContainerId) &&
                left.Port == right.Port;
        }

        bool SameTopologyEvidence(const FreshTopologyEvidence& left,
            const FreshTopologyEvidence& right) noexcept
        {
            return left.FreshForCurrentAttachment == right.FreshForCurrentAttachment &&
                left.PnpInventoryComplete == right.PnpInventoryComplete &&
                left.DescriptorCaptureComplete == right.DescriptorCaptureComplete &&
                left.SameTargetBracketed == right.SameTargetBracketed &&
                left.ExactlyOneAppleTarget == right.ExactlyOneAppleTarget &&
                left.ExactlyOneReadyModeFilter == right.ExactlyOneReadyModeFilter &&
                left.PreviousGetModeBaselineMatched ==
                    right.PreviousGetModeBaselineMatched &&
                left.ActiveConfiguration == right.ActiveConfiguration &&
                left.AdvertisedConfigurationCount == right.AdvertisedConfigurationCount &&
                left.NcmFunctionalDescriptorCount == right.NcmFunctionalDescriptorCount &&
                left.CdcUnionDescriptorCount == right.CdcUnionDescriptorCount &&
                left.UnionFunctionPdoCandidateCount == right.UnionFunctionPdoCandidateCount &&
                left.OriginalConfigurationState == right.OriginalConfigurationState &&
                left.OriginalConfigurationValue == right.OriginalConfigurationValue &&
                left.AltConfigurationState == right.AltConfigurationState &&
                left.AltConfigurationValue == right.AltConfigurationValue &&
                left.DeviceParametersOriginalConfigurationState ==
                    right.DeviceParametersOriginalConfigurationState &&
                left.DeviceParametersOriginalConfigurationValue ==
                    right.DeviceParametersOriginalConfigurationValue &&
                left.DeviceParametersAltConfigurationState ==
                    right.DeviceParametersAltConfigurationState &&
                left.DeviceParametersAltConfigurationValue ==
                    right.DeviceParametersAltConfigurationValue &&
                left.LowerFiltersState == right.LowerFiltersState &&
                left.LowerFiltersApplePresentParentCount ==
                    right.LowerFiltersApplePresentParentCount &&
                left.LowerFiltersOtherEntryCount ==
                    right.LowerFiltersOtherEntryCount &&
                left.EnumeratorClassState == right.EnumeratorClassState &&
                left.EnumeratorClassRegistryType == right.EnumeratorClassRegistryType &&
                left.EnumeratorClassApprovedValue == right.EnumeratorClassApprovedValue;
        }

        bool IsCancellationRequested(HANDLE cancellationEvent,
            DWORD& error) noexcept
        {
            if (!cancellationEvent) return false;
            const DWORD result = WaitForSingleObject(cancellationEvent, 0);
            if (result == WAIT_TIMEOUT) return false;
            error = result == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return true;
        }
    }

    ModeTopologyObserver::~ModeTopologyObserver()
    {
        Stop();
    }

    bool ModeTopologyObserver::Start(DWORD& error) noexcept
    {
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        if (m_Started)
        {
            error = ERROR_ALREADY_INITIALIZED;
            return false;
        }
        auto* state = new (std::nothrow) NotificationState{};
        if (!state)
        {
            error = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }

        CM_NOTIFY_FILTER filter{};
        filter.cbSize = sizeof(filter);
        filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE;
        filter.Flags = CM_NOTIFY_FILTER_FLAG_ALL_DEVICE_INSTANCES;
        const CONFIGRET result = CM_Register_Notification(&filter, state,
            &ModeTopologyObserver::OnNotification, &m_Notification);
        if (result != CR_SUCCESS)
        {
            m_Notification = nullptr;
            delete state;
            error = CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE);
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return false;
        }
        m_State = state;
        m_Started = true;
        error = ERROR_SUCCESS;
        return true;
    }

    void ModeTopologyObserver::Stop() noexcept
    {
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        HCMNOTIFICATION notification = m_Notification;
        m_Notification = nullptr;
        m_Started = false;
        NotificationState* state = m_State;
        m_State = nullptr;
        if (!notification)
        {
            // Successful registrations may still have a callback in flight
            // while unregister returns. Keep the small callback context alive
            // for process lifetime rather than guessing at callback quiescence.
            return;
        }
        const CONFIGRET result = CM_Unregister_Notification(notification);
        if (state)
        {
            state->Faulted.store(true, std::memory_order_release);
        }
        (void)result; // The context remains valid even if unregister failed.
    }

    DWORD CALLBACK ModeTopologyObserver::OnNotification(
        HCMNOTIFICATION, PVOID context, CM_NOTIFY_ACTION action,
        PCM_NOTIFY_EVENT_DATA eventData, DWORD eventDataSize) noexcept
    {
        auto* state = static_cast<NotificationState*>(context);
        if (!state) return ERROR_INVALID_PARAMETER;
        switch (action)
        {
        case CM_NOTIFY_ACTION_DEVICEINSTANCEENUMERATED:
        case CM_NOTIFY_ACTION_DEVICEINSTANCESTARTED:
        case CM_NOTIFY_ACTION_DEVICEINSTANCEREMOVED:
            break;
        default:
            state->Faulted.store(true, std::memory_order_release);
            InvalidateGeneration(state);
            return ERROR_INVALID_DATA;
        }
        if (!eventData || eventData->FilterType != CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE)
        {
            state->Faulted.store(true, std::memory_order_release);
            InvalidateGeneration(state);
            return ERROR_INVALID_DATA;
        }
        constexpr size_t instanceOffset = offsetof(CM_NOTIFY_EVENT_DATA,
            u.DeviceInstance.InstanceId);
        if (eventDataSize < instanceOffset + sizeof(wchar_t))
        {
            state->Faulted.store(true, std::memory_order_release);
            InvalidateGeneration(state);
            return ERROR_INVALID_DATA;
        }
        const size_t availableChars =
            (eventDataSize - instanceOffset) / sizeof(wchar_t);
        if (availableChars == 0 || availableChars > MAX_DEVICE_ID_LEN)
        {
            state->Faulted.store(true, std::memory_order_release);
            InvalidateGeneration(state);
            return ERROR_INVALID_DATA;
        }
        const wchar_t* const instance = eventData->u.DeviceInstance.InstanceId;
        const wchar_t* const end = std::find(instance, instance + availableChars, L'\0');
        if (end == instance + availableChars)
        {
            state->Faulted.store(true, std::memory_order_release);
            InvalidateGeneration(state);
            return ERROR_INVALID_DATA;
        }
        const size_t prefixLength = std::size(c_AppleUsbInstancePrefix) - 1;
        if (static_cast<size_t>(end - instance) >= prefixLength &&
            _wcsnicmp(instance, c_AppleUsbInstancePrefix, prefixLength) == 0)
            InvalidateGeneration(state);
        return ERROR_SUCCESS;
    }

    void ModeTopologyObserver::InvalidateGeneration(NotificationState* state) noexcept
    {
        if (!state) return;
        uint64_t current = state->Generation.load(std::memory_order_acquire);
        while (current != (std::numeric_limits<uint64_t>::max)())
        {
            if (state->Generation.compare_exchange_weak(current, current + 1,
                    std::memory_order_acq_rel, std::memory_order_acquire))
                return;
        }
        state->Faulted.store(true, std::memory_order_release);
    }

    bool ModeTopologyObserver::CapturePreTransitionTopology(
        BracketedPreTransitionTopology& output, DWORD& error) noexcept
    {
        output = {};
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        return CapturePreTransitionTopologyLocked(output, nullptr, nullptr, error);
    }

    bool ModeTopologyObserver::CapturePreTransitionTopologyLocked(
        BracketedPreTransitionTopology& output,
        TargetSnapshot* targetSnapshot, HANDLE cancellationEvent,
        DWORD& error, PreTopologyDiagnostics* diagnostics) noexcept
    {
        output = {};
        if (diagnostics) *diagnostics = PreTopologyDiagnostics{};
        const auto stop = [&](PreTopologyStep step) noexcept
        {
            if (diagnostics)
            {
                diagnostics->Step = static_cast<uint32_t>(step);
                diagnostics->Win32Error = error;
            }
            return false;
        };
        if (!m_Started || !m_Notification || !m_State ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_INVALID_STATE;
            return stop(PreTopologyStep::ObserverState);
        }
        const uint64_t generationBefore =
            m_State->Generation.load(std::memory_order_acquire);
        TargetSnapshot before{}, after{};
        if (!CaptureUniqueTarget(before, error, cancellationEvent))
            return stop(PreTopologyStep::UniqueTargetBefore);

        WinUsbUsbDescriptorTopologySummary topology{};
        WinUsbNcmParentHubDescriptorReader::TopologyFailure descriptorFailure{};
        if (!WinUsbNcmParentHubDescriptorReader::ReadDescriptorTopology(
                before.InstanceId, before.ContainerId, topology, error,
                cancellationEvent, &descriptorFailure))
        {
            if (diagnostics)
            {
                diagnostics->DescriptorStep = descriptorFailure.Step;
                diagnostics->DescriptorOrdinal = descriptorFailure.Ordinal;
                diagnostics->DescriptorExpected = descriptorFailure.Expected;
                diagnostics->DescriptorActual = descriptorFailure.Actual;
            }
            return stop(PreTopologyStep::DescriptorTopology);
        }
        if (diagnostics)
        {
            diagnostics->ActiveConfiguration = topology.ActiveConfiguration;
            diagnostics->AdvertisedConfigurationCount = topology.AdvertisedConfigurationCount;
            diagnostics->NcmFunctionalDescriptorCount = topology.CdcNcmFunctionalDescriptorCount;
            diagnostics->CdcUnionDescriptorCount = topology.CdcUnionDescriptorCount;
        }

        // Capture the root device-key values separately from the optional
        // Device Parameters subkey. The PnP snapshot preserves each registry
        // value's presence/type state; neither key scope is called effective
        // policy here, and these values are observation only.
        OpenSidecar::NativeSidecarPnpReadinessSnapshot pnp{};
        const HRESULT pnpResult = OpenSidecar::QueryNativeSidecarPnpReadiness(
            pnp, cancellationEvent, before.InstanceId);
        if (diagnostics)
        {
            diagnostics->PnpInventoryComplete = pnp.PnpInventoryComplete ? 1u : 0u;
            diagnostics->PnpAppleCount = pnp.AppleUsbDeviceCount;
            diagnostics->PnpExpectedParentPresent = pnp.ExpectedAppleParentPresent ? 1u : 0u;
        }
        if (FAILED(pnpResult))
        {
            error = HRESULT_CODE(pnpResult);
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return stop(PreTopologyStep::PnpQuery);
        }
        if (!pnp.PnpInventoryComplete || pnp.AppleUsbDeviceCount != 1 ||
            !pnp.ExpectedAppleParentPresent)
        {
            error = ERROR_RETRY;
            return stop(PreTopologyStep::PnpIncomplete);
        }
        if (!CaptureUniqueTarget(after, error, cancellationEvent))
            return stop(PreTopologyStep::UniqueTargetAfter);
        const uint64_t generationAfter =
            m_State->Generation.load(std::memory_order_acquire);
        if (!SameTarget(before, after) || generationBefore != generationAfter ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_RETRY;
            return stop(PreTopologyStep::BracketChanged);
        }

        // This token qualifies only the measured config-1 baseline used to
        // arm a future, explicitly authorized transition. It never certifies
        // the post-transition NCM route or Union-PDO ownership.
        if (topology.ActiveConfiguration != 1 ||
            topology.AdvertisedConfigurationCount != 4 ||
            topology.CdcNcmFunctionalDescriptorCount != 0 ||
            topology.CdcUnionDescriptorCount != 0)
        {
            error = ERROR_NOT_SUPPORTED;
            return stop(PreTopologyStep::BaselineShape);
        }

        output.m_Topology.FreshForCurrentAttachment = true;
        output.m_Topology.PnpInventoryComplete = pnp.PnpInventoryComplete;
        output.m_Topology.DescriptorCaptureComplete = true;
        output.m_Topology.SameTargetBracketed = true;
        output.m_Topology.ExactlyOneAppleTarget = true;
        output.m_Topology.ExactlyOneReadyModeFilter = false;
        output.m_Topology.PreviousGetModeBaselineMatched = false;
        output.m_Topology.ActiveConfiguration = topology.ActiveConfiguration;
        output.m_Topology.AdvertisedConfigurationCount =
            topology.AdvertisedConfigurationCount;
        output.m_Topology.NcmFunctionalDescriptorCount =
            topology.CdcNcmFunctionalDescriptorCount;
        output.m_Topology.CdcUnionDescriptorCount = topology.CdcUnionDescriptorCount;
        // With no CDC Union descriptors there is no descriptor-backed Union
        // function to join to a child PDO in this pre-transition snapshot.
        output.m_Topology.UnionFunctionPdoCandidateCount = 0;
        using RegistryState =
            OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState;
        output.m_Topology.OriginalConfigurationState =
            static_cast<uint32_t>(pnp.OriginalConfigurationState);
        output.m_Topology.OriginalConfigurationValue =
            pnp.OriginalConfigurationState == RegistryState::Present
                ? pnp.OriginalConfigurationValue : 0;
        output.m_Topology.AltConfigurationState =
            static_cast<uint32_t>(pnp.AltConfigurationState);
        output.m_Topology.AltConfigurationValue =
            pnp.AltConfigurationState == RegistryState::Present
                ? pnp.AltConfigurationValue : 0;
        output.m_Topology.DeviceParametersOriginalConfigurationState =
            static_cast<uint32_t>(pnp.DeviceParametersOriginalConfigurationState);
        output.m_Topology.DeviceParametersOriginalConfigurationValue =
            pnp.DeviceParametersOriginalConfigurationState == RegistryState::Present
                ? pnp.DeviceParametersOriginalConfigurationValue : 0;
        output.m_Topology.DeviceParametersAltConfigurationState =
            static_cast<uint32_t>(pnp.DeviceParametersAltConfigurationState);
        output.m_Topology.DeviceParametersAltConfigurationValue =
            pnp.DeviceParametersAltConfigurationState == RegistryState::Present
                ? pnp.DeviceParametersAltConfigurationValue : 0;
        output.m_Topology.LowerFiltersState =
            static_cast<uint32_t>(pnp.LowerFiltersState);
        output.m_Topology.LowerFiltersApplePresentParentCount =
            pnp.LowerFiltersApplePresentParentCount;
        output.m_Topology.LowerFiltersOtherEntryCount =
            pnp.LowerFiltersOtherEntryCount;
        output.m_Topology.EnumeratorClassState =
            static_cast<uint32_t>(pnp.EnumeratorClassState);
        output.m_Topology.EnumeratorClassRegistryType =
            pnp.EnumeratorClassRegistryType;
        output.m_Topology.EnumeratorClassApprovedValue =
            pnp.EnumeratorClassApprovedValue ? 1u : 0u;
        output.m_AttachmentGeneration = generationAfter;
        output.m_Valid = true;
        if (targetSnapshot)
        {
            try { *targetSnapshot = before; }
            catch (...)
            {
                output = {};
                error = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeTopologyObserver::DiagnosePreTransitionTopology(
        HANDLE cancellationEvent, PreTopologyDiagnostics& output) noexcept
    {
        output = PreTopologyDiagnostics{};
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        BracketedPreTransitionTopology discarded{};
        DWORD error = ERROR_SUCCESS;
        const bool captured = CapturePreTransitionTopologyLocked(discarded, nullptr,
            cancellationEvent, error, &output);
        output.Win32Error = captured ? ERROR_SUCCESS : error;
        return captured;
    }

    bool ModeTopologyObserver::CaptureReadOnlyModeBaseline(
        const wchar_t* operatorConfirmation,
        HANDLE cancellationEvent, CapturedGetModeBaseline& output,
        DWORD& error, GetModeBaselineDiagnostics* diagnostics) noexcept
    {
        output.Reset();
        if (diagnostics) *diagnostics = GetModeBaselineDiagnostics{};
        using Point = GetModeBaselineFailurePoint;
        if (!operatorConfirmation ||
            (std::wcscmp(operatorConfirmation, L"ARM MODE3") != 0 &&
                std::wcscmp(operatorConfirmation, L"REARM MODE3") != 0))
        {
            SetFailurePoint(diagnostics, Point::Confirmation);
            error = ERROR_ACCESS_DENIED;
            return false;
        }
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        if (IsCancellationRequested(cancellationEvent, error))
        {
            SetFailurePoint(diagnostics, Point::Cancelled);
            return false;
        }
        if (!m_Started || !m_Notification || !m_State ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            SetFailurePoint(diagnostics, Point::ObserverState);
            error = ERROR_INVALID_STATE;
            return false;
        }

        BracketedPreTransitionTopology before{}, after{};
        TargetSnapshot beforeTarget{}, afterTarget{};
        if (!CapturePreTransitionTopologyLocked(before, &beforeTarget,
                cancellationEvent, error))
        {
            SetFailurePoint(diagnostics, Point::PreTopology);
            return false;
        }
        const uint64_t generationBefore = before.m_AttachmentGeneration;
        if (generationBefore == 0 ||
            m_State->Generation.load(std::memory_order_acquire) != generationBefore ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            SetFailurePoint(diagnostics, Point::PreGeneration);
            error = ERROR_RETRY;
            return false;
        }

        CapturedGetModeFilterReply reply{};
        GetModeBaselineDiagnostics queryDiagnostics{};
        const bool querySucceeded = ModeFilterClient::CaptureGetModeReply(
            before, cancellationEvent, reply, error, &queryDiagnostics);
        const DWORD queryError = error;
        if (diagnostics)
        {
            diagnostics->FilterOperationStatus = queryDiagnostics.FilterOperationStatus;
            diagnostics->FilterBytesTransferred = queryDiagnostics.FilterBytesTransferred;
            diagnostics->FilterBytesReturned = queryDiagnostics.FilterBytesReturned;
        }
        if (IsCancellationRequested(cancellationEvent, error))
        {
            SetFailurePoint(diagnostics, Point::Cancelled);
            return false;
        }
        if (!CapturePreTransitionTopologyLocked(after, &afterTarget,
                cancellationEvent, error))
        {
            SetFailurePoint(diagnostics, Point::PostTopology);
            return false;
        }

        const uint64_t generationAfter =
            m_State->Generation.load(std::memory_order_acquire);
        if (!SameTarget(beforeTarget, afterTarget) ||
            !SameTopologyEvidence(before.m_Topology, after.m_Topology) ||
            generationBefore != after.m_AttachmentGeneration ||
            generationBefore != generationAfter ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            SetFailurePoint(diagnostics, Point::BracketChanged);
            error = ERROR_RETRY;
            return false;
        }
        if (!querySucceeded)
        {
            // The client's own point (open, IOCTL, reply shape, ...) wins.
            if (diagnostics)
                diagnostics->FailurePoint = queryDiagnostics.FailurePoint != 0
                    ? queryDiagnostics.FailurePoint
                    : static_cast<uint32_t>(Point::FilterQuery);
            error = queryError;
            return false;
        }

        uint32_t failedChecks = 0;
        if (!GetModeReplyValidator::CaptureObservedBaseline(
                before, reply, output, error, &failedChecks))
        {
            if (diagnostics)
            {
                diagnostics->FailurePoint = static_cast<uint32_t>(Point::Validator);
                diagnostics->ValidatorChecks = failedChecks;
            }
            return false;
        }
        if (m_State->Generation.load(std::memory_order_acquire) != generationAfter ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            output.Reset();
            SetFailurePoint(diagnostics, Point::PostGeneration);
            error = ERROR_RETRY;
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeTopologyObserver::ExecuteMode3Once(
        ModeTransitionCoordinator& coordinator, ArmedOperation& operation,
        HANDLE cancellationEvent, Mode3AttemptSummary& output,
        DWORD& error) noexcept
    {
        output = {};
        error = ERROR_SUCCESS;
        if (!operation.Valid())
        {
            error = ERROR_INVALID_STATE;
            return false;
        }

        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        if (IsCancellationRequested(cancellationEvent, error)) return false;
        if (!m_Started || !m_Notification || !m_State ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_INVALID_STATE;
            return false;
        }

        BracketedPreTransitionTopology current{};
        if (!CapturePreTransitionTopologyLocked(current, nullptr,
                cancellationEvent, error))
            return false;
        const uint64_t capturedGeneration = current.m_AttachmentGeneration;
        if (capturedGeneration == 0 ||
            m_State->Generation.load(std::memory_order_acquire) != capturedGeneration ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_RETRY;
            return false;
        }

        // Open the control endpoint before the durable may-have-been-sent
        // commit. Opening this private control device does not issue a USB
        // request; any open failure leaves the journal in Armed.
        HANDLE rawDevice = INVALID_HANDLE_VALUE;
        if (!ModeFilterClient::OpenSetMode3Device(rawDevice, error)) return false;
        struct DeviceHandle final
        {
            HANDLE Value;
            ~DeviceHandle()
            {
                if (Value != INVALID_HANDLE_VALUE && Value != nullptr)
                    CloseHandle(Value);
            }
        } device{ rawDevice };

        if (IsCancellationRequested(cancellationEvent, error)) return false;
        SetMode3SendPermit permit{};
        if (!coordinator.CommitMayHaveBeenSent(std::move(operation), current,
                permit, error))
            return false;
        output.JournalCommitComplete = true;

        // From this point through journaling, do not abandon the operation on
        // service-stop cancellation. The durable record forbids retries.
        if (m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_INVALID_STATE;
            output.OuterWin32Error = error;
            return false;
        }
        SetMode3Reply reply{};
        if (!ModeFilterClient::SendSetMode3(device.Value, permit,
                m_State->Generation, reply, error))
        {
            output.OuterWin32Error = error;
            SecureZeroMemory(reply.Data, sizeof(reply.Data));
            SecureZeroMemory(reply.ModeBeforeRequest,
                sizeof(reply.ModeBeforeRequest));
            SecureZeroMemory(reply.AttachmentToken,
                sizeof(reply.AttachmentToken));
            return false;
        }

        output.FilterIoctlInvoked = true;
        output.OuterWin32Error = reply.OuterWin32Error;
        output.TransferInvokedKnown = reply.TransferInvokedKnown;
        output.TransferInvoked = reply.TransferInvokedKnown && reply.TransferInvoked;
        output.BytesTransferred = reply.BytesTransferred;
        output.OperationStatus = reply.ReplyValid ? reply.OperationStatus : 0;

        DWORD recordError = ERROR_SUCCESS;
        output.ReplyRecorded = coordinator.RecordSetMode3Reply(
            std::move(permit), reply, recordError);
        if (output.ReplyRecorded && reply.ReplyValid && reply.TransferInvoked &&
            reply.OperationStatus >= 0 && reply.BytesTransferred == 1)
        {
            output.ResponseCategory = reply.Data[0] == 0 ? 1u : 2u;
        }
        SecureZeroMemory(reply.Data, sizeof(reply.Data));
        SecureZeroMemory(reply.ModeBeforeRequest, sizeof(reply.ModeBeforeRequest));
        SecureZeroMemory(reply.AttachmentToken, sizeof(reply.AttachmentToken));
        if (!output.ReplyRecorded)
        {
            error = recordError == ERROR_SUCCESS ? ERROR_INVALID_DATA : recordError;
            return false;
        }
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeTopologyObserver::CapturePostMode3Topology(
        HANDLE cancellationEvent, PostMode3TopologySummary& output,
        PostMode3ObservationEvidence& receiptEvidence, DWORD& error) noexcept
    {
        output = {};
        receiptEvidence = PostMode3ObservationEvidence{};
        error = ERROR_SUCCESS;
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        if (!m_Started || !m_Notification || !m_State ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_INVALID_STATE;
            return false;
        }
        if (IsCancellationRequested(cancellationEvent, error)) return false;

        // The expected disconnect/re-enumeration may have advanced the
        // notification generation after SET_MODE3. Start a new bracket here;
        // only changes during this observation invalidate it.
        const uint64_t generationBefore =
            m_State->Generation.load(std::memory_order_acquire);
        if (generationBefore == 0)
        {
            error = ERROR_INVALID_STATE;
            return false;
        }

        TargetSnapshot before{}, after{};
        if (!CaptureUniqueTarget(before, error, cancellationEvent)) return false;

        WinUsbUsbDescriptorTopologySummary descriptors{};
        if (!WinUsbNcmParentHubDescriptorReader::ReadDescriptorTopology(
                before.InstanceId, before.ContainerId, descriptors, error,
                cancellationEvent))
            return false;

        // Consult the exact descriptor/CDC-Union-to-PDO discovery routine
        // used by the production host. This is read-only: it inventories
        // registered interface paths and reads parent-hub descriptors, but
        // does not open a WinUSB function path or send NCM class/vendor
        // requests. Keep its availability distinct from the aggregate MI
        // shape counters below.
        std::vector<OpenSidecar::WinUsbNcmJoinedFunctionCandidate> joinedFunctions;
        OpenSidecar::WinUsbNcmCandidateInventoryStatus candidateInventory{};
        DWORD discoveryError = ERROR_SUCCESS;
        const bool productionDiscoverySucceeded =
            OpenSidecar::WinUsbNcmInterfaceDiscovery::DiscoverJoinedCandidatesForDevice(
                before.InstanceId, joinedFunctions, discoveryError, &candidateInventory);

        OpenSidecar::NativeSidecarPnpReadinessSnapshot pnp{};
        const HRESULT pnpResult = OpenSidecar::QueryNativeSidecarPnpReadiness(
            pnp, cancellationEvent, before.InstanceId);
        if (FAILED(pnpResult))
        {
            error = HRESULT_CODE(pnpResult);
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return false;
        }
        if (IsCancellationRequested(cancellationEvent, error)) return false;
        if (!CaptureUniqueTarget(after, error, cancellationEvent)) return false;

        const uint64_t generationAfter =
            m_State->Generation.load(std::memory_order_acquire);
        if (!SameTarget(before, after) || generationBefore != generationAfter ||
            m_State->Faulted.load(std::memory_order_acquire))
        {
            error = ERROR_RETRY;
            return false;
        }

        output.PnpInventoryComplete = pnp.PnpInventoryComplete;
        output.DescriptorCaptureComplete = true;
        output.SameTargetBracketed = true;
        output.ExactlyOneAppleTarget = pnp.AppleUsbDeviceCount == 1 &&
            pnp.ExpectedAppleParentPresent;
        output.ActiveConfiguration = descriptors.ActiveConfiguration;
        output.AdvertisedConfigurationCount =
            descriptors.AdvertisedConfigurationCount;
        output.NcmFunctionalDescriptorCount =
            descriptors.CdcNcmFunctionalDescriptorCount;
        output.CdcUnionDescriptorCount = descriptors.CdcUnionDescriptorCount;
        output.Mi04PresentCount = pnp.Mi04PresentCount;
        output.Mi05PresentCount = pnp.Mi05PresentCount;
        output.Mi04Mi05ParentShapePairCount = pnp.NcmParentPairCount;
        output.HealthyMi04Mi05ParentShapePairCount = pnp.HealthyNcmParentPairCount;
        output.BoundNcmInterfaceCount = pnp.BoundNcmInterfaceCount;
        output.UsbNcmServiceDevnodeCount = pnp.UsbNcmServiceDevnodeCount;
        output.UsbNcmAppleParentMatchedDevnodeCount =
            pnp.UsbNcmAppleParentMatchedDevnodeCount;
        output.UsbNcmParentCorrelationUnknownCount =
            pnp.UsbNcmParentCorrelationUnknownCount;
        output.UsbNcmAmbiguousParentMatchCount =
            pnp.UsbNcmAmbiguousParentMatchCount;
        output.UsbNcmHealthyAppleParentMatchedDevnodeCount =
            pnp.UsbNcmHealthyAppleParentMatchedDevnodeCount;
        output.UsbNcmAppleParentMatchedProblemUnknownCount =
            pnp.UsbNcmAppleParentMatchedProblemUnknownCount;
        output.UsbNcmInventoryComplete = pnp.UsbNcmInventoryComplete;
        output.OriginalConfigurationState =
            static_cast<ULONG>(pnp.OriginalConfigurationState);
        output.OriginalConfigurationValue =
            pnp.OriginalConfigurationState ==
                OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present
                ? pnp.OriginalConfigurationValue : 0;
        output.AltConfigurationState =
            static_cast<ULONG>(pnp.AltConfigurationState);
        output.AltConfigurationValue =
            pnp.AltConfigurationState ==
                OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present
                ? pnp.AltConfigurationValue : 0;
        output.DeviceParametersOriginalConfigurationState =
            static_cast<ULONG>(pnp.DeviceParametersOriginalConfigurationState);
        output.DeviceParametersOriginalConfigurationValue =
            pnp.DeviceParametersOriginalConfigurationState ==
                OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present
                ? pnp.DeviceParametersOriginalConfigurationValue : 0;
        output.DeviceParametersAltConfigurationState =
            static_cast<ULONG>(pnp.DeviceParametersAltConfigurationState);
        output.DeviceParametersAltConfigurationValue =
            pnp.DeviceParametersAltConfigurationState ==
                OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present
                ? pnp.DeviceParametersAltConfigurationValue : 0;
        output.LowerFiltersState =
            static_cast<ULONG>(pnp.LowerFiltersState);
        output.LowerFiltersApplePresentParentCount =
            pnp.LowerFiltersApplePresentParentCount;
        output.LowerFiltersOtherEntryCount =
            pnp.LowerFiltersOtherEntryCount;
        output.EnumeratorClassState =
            static_cast<ULONG>(pnp.EnumeratorClassState);
        output.EnumeratorClassRegistryType =
            pnp.EnumeratorClassRegistryType;
        output.EnumeratorClassApprovedValue =
            pnp.EnumeratorClassApprovedValue ? 1u : 0u;
        output.ProductionCandidateInventoryComplete = candidateInventory.Complete;
        output.ProductionDiscoverySucceeded = productionDiscoverySucceeded;
        output.ProductionJoinedFunctionCount = productionDiscoverySucceeded
            ? static_cast<ULONG>(joinedFunctions.size()) : 0;
        output.ProductionDiscoveryUnique = productionDiscoverySucceeded &&
            joinedFunctions.size() == 1;
        if (candidateInventory.Complete)
        {
            output.ProductionFunctionCandidateCount =
                static_cast<ULONG>(candidateInventory.Functions.size());
            for (const auto& candidate : candidateInventory.Functions)
            {
                using CandidateJoinStatus =
                    OpenSidecar::WinUsbNcmCandidateJoinStatus;
                switch (candidate.JoinStatus)
                {
                case CandidateJoinStatus::NoFunctionPathMatch:
                    ++output.ProductionNoFunctionPathMatchCount;
                    break;
                case CandidateJoinStatus::IncompletePathMatch:
                    ++output.ProductionIncompletePathMatchCount;
                    break;
                case CandidateJoinStatus::AmbiguousPathMatch:
                    ++output.ProductionAmbiguousPathMatchCount;
                    break;
                case CandidateJoinStatus::DescriptorInterfaceOverlap:
                    ++output.ProductionDescriptorInterfaceOverlapCount;
                    break;
                case CandidateJoinStatus::ExactlyOnePathPerInterface:
                    ++output.ProductionExactlyOnePathPerInterfaceCount;
                    break;
                default:
                    error = ERROR_INVALID_DATA;
                    output = {};
                    return false;
                }
            }
        }
        output.ActiveConfigurationConsistent =
            pnp.ActiveConfigurationState ==
                OpenSidecar::NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present &&
            pnp.ActiveConfigurationValue == descriptors.ActiveConfiguration;
        output.ConfigurationValue5Present = descriptors.ConfigurationValue5Present;
        // The receipt proves only that this complete host-local snapshot was
        // stable inside its own before/after bracket. It does not identify a
        // physical device across the mode-change re-enumeration.
        receiptEvidence.m_Valid = output.PnpInventoryComplete &&
            output.DescriptorCaptureComplete && output.SameTargetBracketed &&
            output.ExactlyOneAppleTarget && output.ActiveConfigurationConsistent;
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeTopologyObserver::HasUnchangedNotificationEpoch(
        const BracketedPreTransitionTopology& topology) const noexcept
    {
        std::lock_guard<std::mutex> guard(m_CaptureMutex);
        return m_Started && m_State && topology.Valid() &&
            !m_State->Faulted.load(std::memory_order_acquire) &&
            topology.m_AttachmentGeneration != 0 &&
            topology.m_AttachmentGeneration ==
                m_State->Generation.load(std::memory_order_acquire);
    }
}
