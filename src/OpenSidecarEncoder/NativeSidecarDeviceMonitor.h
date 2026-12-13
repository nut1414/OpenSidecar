#pragma once

#include "WinUsbNcmBulkChannel.h"

#include <cfgmgr32.h>

#include <algorithm>
#include <cstddef>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#pragma comment(lib, "cfgmgr32.lib")

namespace OpenSidecar
{
    // Interactive-user notification source for the already-registered WinUSB
    // NCM interface class. The callback only copies event data into a bounded
    // queue; enumeration, worker transitions, and USB I/O belong to the caller.
    class NativeSidecarDeviceMonitor final
    {
    public:
        enum class Action { Arrival, Removal, ParentRemoval, RescanRequired };

        struct Event final
        {
            Action Kind = Action::RescanRequired;
            std::wstring SymbolicLink;
            std::wstring ParentInstanceId;
        };

        NativeSidecarDeviceMonitor() = default;
        ~NativeSidecarDeviceMonitor() { Stop(); }
        NativeSidecarDeviceMonitor(const NativeSidecarDeviceMonitor&) = delete;
        NativeSidecarDeviceMonitor& operator=(const NativeSidecarDeviceMonitor&) = delete;

        HRESULT Start() noexcept
        {
            if (m_Notification) return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
            m_QueueEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_QueueEvent) return HRESULT_FROM_WIN32(GetLastError());

            CM_NOTIFY_FILTER filter{};
            filter.cbSize = sizeof(filter);
            filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
            filter.u.DeviceInterface.ClassGuid = WinUsbNcmDeviceInterfaceGuid;
            const CONFIGRET result = CM_Register_Notification(&filter, this,
                &OnNotification, &m_Notification);
            if (result != CR_SUCCESS)
            {
                const DWORD error = CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE);
                CloseHandle(m_QueueEvent);
                m_QueueEvent = nullptr;
                return HRESULT_FROM_WIN32(error ? error : ERROR_GEN_FAILURE);
            }
            return S_OK;
        }

        // Call after Start(). CM_GET_DEVICE_INTERFACE_LIST_PRESENT returns a
        // double-NUL-terminated MULTI_SZ; notifications received during this
        // snapshot remain queued and must be deduplicated by the consumer.
        static HRESULT EnumeratePresentInterfaces(std::vector<std::wstring>& output,
            HANDLE cancellationEvent = nullptr) noexcept
        {
            output.clear();
            const auto cancelled = [cancellationEvent]() noexcept
            {
                if (!cancellationEvent) return false;
                const DWORD wait = WaitForSingleObject(cancellationEvent, 0);
                return wait != WAIT_TIMEOUT;
            };
            GUID interfaceGuid = WinUsbNcmDeviceInterfaceGuid;
            for (unsigned attempt = 0; attempt != 3; ++attempt)
            {
                if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                ULONG chars = 0;
                CONFIGRET result = CM_Get_Device_Interface_List_SizeW(&chars,
                    &interfaceGuid, nullptr, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
                if (result != CR_SUCCESS)
                    return HRESULT_FROM_WIN32(CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE));
                if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                if (chars == 0 || chars > 1024u * 1024u)
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                std::vector<wchar_t> buffer;
                try { buffer.resize(chars); }
                catch (...) { return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY); }
                result = CM_Get_Device_Interface_ListW(&interfaceGuid, nullptr,
                    buffer.data(), chars, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
                if (result == CR_BUFFER_SMALL) continue;
                if (result != CR_SUCCESS)
                    return HRESULT_FROM_WIN32(CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE));
                if (cancelled()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                const wchar_t* cursor = buffer.data();
                const wchar_t* const limit = buffer.data() + buffer.size();
                try
                {
                    while (cursor < limit && *cursor)
                    {
                        if (cancelled())
                        {
                            output.clear();
                            return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                        }
                        const wchar_t* end = std::find(cursor, limit, L'\0');
                        if (end == limit) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                        output.emplace_back(cursor, end);
                        cursor = end + 1;
                    }
                }
                catch (...) { output.clear(); return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY); }
                return S_OK;
            }
            return HRESULT_FROM_WIN32(ERROR_RETRY);
        }

        // Watch only an already-observed Apple composite parent. The existing
        // interface watcher remains registered first, covering the gap between
        // the initial interface snapshot and this per-parent registration.
        HRESULT WatchDeviceInstance(std::wstring_view instanceId) noexcept
        {
            if (!m_Notification || !m_QueueEvent ||
                !IsAppleNcmParentInstanceId(instanceId) ||
                instanceId.size() >= MAX_DEVICE_ID_LEN)
                return HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER);
            const auto current = std::find_if(m_ParentNotifications.begin(),
                m_ParentNotifications.end(), [&](const auto& item)
                { return SameInstance(item.first, instanceId); });
            if (current != m_ParentNotifications.end()) return S_OK;

            CM_NOTIFY_FILTER filter{};
            filter.cbSize = sizeof(filter);
            filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE;
            std::copy(instanceId.begin(), instanceId.end(),
                filter.u.DeviceInstance.InstanceId);
            filter.u.DeviceInstance.InstanceId[instanceId.size()] = L'\0';
            HCMNOTIFICATION notification = nullptr;
            const CONFIGRET result = CM_Register_Notification(&filter, this,
                &OnNotification, &notification);
            if (result != CR_SUCCESS)
            {
                const DWORD error = CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE);
                return HRESULT_FROM_WIN32(error ? error : ERROR_GEN_FAILURE);
            }
            try
            {
                m_ParentNotifications.emplace(std::wstring(instanceId), notification);
            }
            catch (...)
            {
                (void)CM_Unregister_Notification(notification);
                return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
            }
            return S_OK;
        }

        bool IsWatchingDeviceInstance(std::wstring_view instanceId) const noexcept
        {
            return std::find_if(m_ParentNotifications.begin(),
                m_ParentNotifications.end(), [&](const auto& item)
                { return SameInstance(item.first, instanceId); }) !=
                m_ParentNotifications.end();
        }

        template<class ParentMap>
        void UnwatchDeviceInstancesNotIn(const ParentMap& presentParents) noexcept
        {
            for (auto it = m_ParentNotifications.begin();
                it != m_ParentNotifications.end();)
            {
                const bool present = presentParents.find(it->first) != presentParents.end();
                if (present) { ++it; continue; }
                const CONFIGRET result = CM_Unregister_Notification(it->second);
                if (result != CR_SUCCESS) { ++it; continue; }
                it = m_ParentNotifications.erase(it);
            }
        }

        // Callers should register first, then enumerate present pairs, then
        // drain this queue. That order closes the startup-arrival race.
        HRESULT WaitNext(HANDLE stopEvent, DWORD timeoutMs, Event& output) noexcept
        {
            output = {};
            if (!m_Notification || !m_QueueEvent)
                return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);

            HANDLE handles[2] = { stopEvent, m_QueueEvent };
            const DWORD count = stopEvent ? 2u : 1u;
            if (!stopEvent) handles[0] = m_QueueEvent;
            const DWORD wait = WaitForMultipleObjects(count, handles, FALSE, timeoutMs);
            if (stopEvent && wait == WAIT_OBJECT_0)
                return HRESULT_FROM_WIN32(ERROR_CANCELLED);
            const DWORD queueIndex = stopEvent ? WAIT_OBJECT_0 + 1 : WAIT_OBJECT_0;
            if (wait == WAIT_TIMEOUT) return S_FALSE;
            if (wait == WAIT_FAILED) return HRESULT_FROM_WIN32(GetLastError());
            if (wait != queueIndex) return HRESULT_FROM_WIN32(ERROR_GEN_FAILURE);

            std::lock_guard<std::mutex> lock(m_Mutex);
            if (m_RescanRequired)
            {
                output.Kind = Action::RescanRequired;
                m_RescanRequired = false;
                if (m_Queue.empty()) ResetEvent(m_QueueEvent);
                return S_OK;
            }
            if (m_Queue.empty())
            {
                ResetEvent(m_QueueEvent);
                return S_FALSE;
            }
            output = std::move(m_Queue.front());
            m_Queue.pop_front();
            if (m_Queue.empty()) ResetEvent(m_QueueEvent);
            return S_OK;
        }

        void Stop() noexcept
        {
            for (auto& item : m_ParentNotifications)
                (void)CM_Unregister_Notification(item.second);
            m_ParentNotifications.clear();
            HCMNOTIFICATION notification = m_Notification;
            m_Notification = nullptr;
            if (notification) (void)CM_Unregister_Notification(notification);
            if (m_QueueEvent)
            {
                SetEvent(m_QueueEvent);
                CloseHandle(m_QueueEvent);
                m_QueueEvent = nullptr;
            }
            std::lock_guard<std::mutex> lock(m_Mutex);
            m_Queue.clear();
            m_RescanRequired = false;
        }

        static HRESULT DecodeNotification(CM_NOTIFY_ACTION action,
            PCM_NOTIFY_EVENT_DATA data, DWORD eventDataSize, Event& output)
        {
            output = {};
            if (!data) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            if (data->FilterType == CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE)
            {
                if (action != CM_NOTIFY_ACTION_DEVICEINSTANCEREMOVED)
                    return S_FALSE;
                constexpr size_t instanceOffset = offsetof(CM_NOTIFY_EVENT_DATA,
                    u.DeviceInstance.InstanceId);
                if (eventDataSize < instanceOffset + sizeof(wchar_t))
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                const size_t maximumChars =
                    (eventDataSize - instanceOffset) / sizeof(wchar_t);
                if (maximumChars == 0 || maximumChars > MAX_DEVICE_ID_LEN)
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                const wchar_t* const begin = data->u.DeviceInstance.InstanceId;
                const wchar_t* const end = std::find(begin, begin + maximumChars, L'\0');
                if (end == begin || end == begin + maximumChars)
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                const std::wstring_view instance(begin,
                    static_cast<size_t>(end - begin));
                if (!IsAppleNcmParentInstanceId(instance)) return S_FALSE;
                output.Kind = Action::ParentRemoval;
                try { output.ParentInstanceId.assign(instance); }
                catch (...) { return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY); }
                return S_OK;
            }
            if (data->FilterType != CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE)
                return S_FALSE;
            if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL)
                output.Kind = Action::Arrival;
            else if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL)
                output.Kind = Action::Removal;
            else
                return S_FALSE;

            constexpr size_t linkOffset = offsetof(CM_NOTIFY_EVENT_DATA,
                u.DeviceInterface.SymbolicLink);
            if (eventDataSize < linkOffset + sizeof(wchar_t))
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const size_t linkBytes = eventDataSize - linkOffset;
            if (data->FilterType != CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE ||
                linkBytes % sizeof(wchar_t) != 0)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const size_t maximumChars = linkBytes / sizeof(wchar_t);
            if (maximumChars == 0 || maximumChars > 32768)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const wchar_t* const begin = data->u.DeviceInterface.SymbolicLink;
            const wchar_t* const end = std::find(begin, begin + maximumChars, L'\0');
            if (end == begin || end == begin + maximumChars)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            try { output.SymbolicLink.assign(begin, end); }
            catch (...) { return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY); }
            return S_OK;
        }

    private:
        static bool SameInstance(const std::wstring& left,
            std::wstring_view right) noexcept
        {
            return !left.empty() && !right.empty() &&
                CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()),
                    right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
        }

        static DWORD CALLBACK OnNotification(HCMNOTIFICATION, PVOID context,
            CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD eventDataSize) noexcept
        {
            auto* self = static_cast<NativeSidecarDeviceMonitor*>(context);
            if (!self) return ERROR_INVALID_PARAMETER;
            Event event{};
            const HRESULT decoded = DecodeNotification(action, data, eventDataSize, event);
            if (decoded == S_FALSE) return ERROR_SUCCESS;
            if (FAILED(decoded)) return HRESULT_CODE(decoded);

            try
            {
                std::lock_guard<std::mutex> lock(self->m_Mutex);
                if (!self->m_QueueEvent) return ERROR_OPERATION_ABORTED;
                if (self->m_Queue.size() >= MaximumQueuedEvents)
                {
                    self->m_Queue.clear();
                    self->m_RescanRequired = true;
                }
                else if (!self->m_RescanRequired)
                {
                    try { self->m_Queue.push_back(std::move(event)); }
                    catch (...) { self->m_Queue.clear(); self->m_RescanRequired = true; }
                }
                SetEvent(self->m_QueueEvent);
            }
            catch (...) { return ERROR_NOT_ENOUGH_MEMORY; }
            return ERROR_SUCCESS;
        }

        static constexpr size_t MaximumQueuedEvents = 256;
        std::mutex m_Mutex;
        std::deque<Event> m_Queue;
        bool m_RescanRequired = false;
        HANDLE m_QueueEvent = nullptr;
        HCMNOTIFICATION m_Notification = nullptr;
        struct CaseInsensitiveLess final
        {
            bool operator()(const std::wstring& left,
                const std::wstring& right) const noexcept
            {
                return CompareStringOrdinal(left.c_str(), -1,
                    right.c_str(), -1, TRUE) == CSTR_LESS_THAN;
            }
        };
        std::map<std::wstring, HCMNOTIFICATION, CaseInsensitiveLess>
            m_ParentNotifications;
    };
}
