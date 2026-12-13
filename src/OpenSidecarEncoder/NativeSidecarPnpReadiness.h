#pragma once

#include "NativeSidecarDeviceMonitor.h"

#include <setupapi.h>
#include <devpkey.h>
#include <winioctl.h>
#pragma push_macro("LowSpeed")
#undef LowSpeed
#include <usbioctl.h>
#pragma pop_macro("LowSpeed")

#include <cstddef>
#include <cwchar>
#include <map>
#include <string>
#include <string_view>
#include <vector>
#include <windows.h>

#pragma comment(lib, "setupapi.lib")

namespace OpenSidecar
{
    // Read-only Windows PnP view of Apple USB/NCM readiness. Instance IDs are
    // used transiently to join MI_02/MI_03 and MI_04/MI_05 to their composite
    // parent and are never copied into the public snapshot or printed by the CLI.
    struct NativeSidecarPnpReadinessSnapshot final
    {
        enum class RegistryValueState : DWORD
        {
            Unknown = 0, Present = 1, Absent = 2, WrongTypeOrMalformed = 3,
            ReadError = 4, Ambiguous = 5
        };

        HRESULT EnumerationResult = S_OK;
        HRESULT BoundInterfaceResult = S_OK;
        DWORD DeviceInstanceReadFailureCount = 0;
        DWORD AppleParentReadFailureCount = 0;
        DWORD AppleUsbDeviceCount = 0;
        DWORD Mi00PresentCount = 0;
        DWORD Mi01PresentCount = 0;
        DWORD Mi02PresentCount = 0;
        DWORD Mi03PresentCount = 0;
        DWORD Mi04PresentCount = 0;
        DWORD Mi05PresentCount = 0;
        DWORD Mi02ProblemFreeCount = 0;
        DWORD Mi03ProblemFreeCount = 0;
        DWORD Mi02ProblemUnknownCount = 0;
        DWORD Mi03ProblemUnknownCount = 0;
        DWORD Mi04ProblemFreeCount = 0;
        DWORD Mi05ProblemFreeCount = 0;
        DWORD Mi04ProblemUnknownCount = 0;
        DWORD Mi05ProblemUnknownCount = 0;
        DWORD Ncm02ParentPairCount = 0;
        DWORD HealthyNcm02ParentPairCount = 0;
        DWORD NcmParentCorrelationUnknownCount = 0;
        DWORD NcmParentPairCount = 0;
        DWORD HealthyNcmParentPairCount = 0;
        DWORD BoundNcmInterfaceCount = 0;
        // Inbox UsbNcm service devnodes are counted separately from private
        // WinUSB NCM interface paths. Instance IDs are transient and never
        // leave this PnP snapshot's collection routine.
        // UsbNcmInventoryComplete means the service-filtered ID list was
        // fully enumerated and every returned node was classified. It does
        // not make the list atomic or prove physical continuity.
        DWORD UsbNcmServiceDevnodeCount = 0;
        DWORD UsbNcmAppleParentMatchedDevnodeCount = 0;
        DWORD UsbNcmParentCorrelationUnknownCount = 0;
        DWORD UsbNcmAmbiguousParentMatchCount = 0;
        DWORD UsbNcmHealthyAppleParentMatchedDevnodeCount = 0;
        DWORD UsbNcmAppleParentMatchedProblemUnknownCount = 0;
        bool UsbNcmInventoryComplete = false;
        DWORD LowerFiltersApplePresentParentCount = 0;
        DWORD LowerFiltersOtherEntryCount = 0;
        RegistryValueState LowerFiltersState = RegistryValueState::Unknown;
        DWORD UsbccgpParentCount = 0;
        DWORD EnumeratorClassRegistryType = 0;
        RegistryValueState EnumeratorClassState = RegistryValueState::Unknown;
        bool EnumeratorClassApprovedValue = false;
        DWORD OriginalConfigurationValue = 0;
        RegistryValueState OriginalConfigurationState = RegistryValueState::Unknown;
        DWORD AltConfigurationValue = 0;
        RegistryValueState AltConfigurationState = RegistryValueState::Unknown;
        // Keep the optional Device Parameters subkey separate from the
        // device hardware key above. The two scopes must not be conflated:
        // their effective meaning for usbccgp is determined elsewhere.
        DWORD DeviceParametersOriginalConfigurationValue = 0;
        RegistryValueState DeviceParametersOriginalConfigurationState = RegistryValueState::Unknown;
        DWORD DeviceParametersAltConfigurationValue = 0;
        RegistryValueState DeviceParametersAltConfigurationState = RegistryValueState::Unknown;
        // Sanitized selected-driver metadata. The INF path is reduced to a
        // published basename before it reaches the snapshot; no devnode ID
        // or full path is retained or emitted.
        std::string DriverInfBasename;
        RegistryValueState DriverInfBasenameState = RegistryValueState::Unknown;
        std::string DriverInfSection;
        RegistryValueState DriverInfSectionState = RegistryValueState::Unknown;
        std::string DriverInfSectionExt;
        RegistryValueState DriverInfSectionExtState = RegistryValueState::Unknown;
        std::string DriverProvider;
        RegistryValueState DriverProviderState = RegistryValueState::Unknown;
        std::string DriverVersion;
        RegistryValueState DriverVersionState = RegistryValueState::Unknown;
        DWORD ActiveConfigurationValue = 0;
        DWORD ActiveConfigurationError = ERROR_SUCCESS;
        const char* ActiveConfigurationStage = "not_attempted";
        RegistryValueState ActiveConfigurationState = RegistryValueState::Unknown;
        bool ExpectedAppleParentPresent = false;
        bool PnpInventoryComplete = false;
    };

    namespace NativeSidecarPnpReadinessDetails
    {
        struct KeyGuard final
        {
            HKEY Value = nullptr;
            ~KeyGuard() { if (Value) RegCloseKey(Value); }
        };

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadDword(
            HKEY key, const wchar_t* name, DWORD& value) noexcept
        {
            value = 0;
            DWORD type = 0, bytes = sizeof(value);
            const LSTATUS status = RegQueryValueExW(key, name, nullptr, &type,
                reinterpret_cast<BYTE*>(&value), &bytes);
            if (status == ERROR_FILE_NOT_FOUND)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
            if (status != ERROR_SUCCESS)
            {
                value = 0;
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            }
            if (type != REG_DWORD || bytes != sizeof(value))
            {
                value = 0;
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            }
            return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present;
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadLowerFilters(
            HKEY key, NativeSidecarPnpReadinessSnapshot& snapshot) noexcept
        {
            DWORD type = 0, bytes = 0;
            LSTATUS status = RegQueryValueExW(key, L"LowerFilters", nullptr,
                &type, nullptr, &bytes);
            if (status == ERROR_FILE_NOT_FOUND)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
            if (status != ERROR_SUCCESS)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            if (type != REG_MULTI_SZ || bytes < 2 * sizeof(wchar_t) ||
                bytes > 4096 || bytes % sizeof(wchar_t) != 0)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            std::vector<wchar_t> data;
            try { data.resize(bytes / sizeof(wchar_t)); }
            catch (...) { return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError; }
            status = RegQueryValueExW(key, L"LowerFilters", nullptr, &type,
                reinterpret_cast<BYTE*>(data.data()), &bytes);
            if (status != ERROR_SUCCESS)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            if (type != REG_MULTI_SZ ||
                bytes < 2 * sizeof(wchar_t) || bytes % sizeof(wchar_t) != 0 ||
                bytes > data.size() * sizeof(wchar_t))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            data.resize(bytes / sizeof(wchar_t));
            if (data[data.size() - 1] != L'\0' || data[data.size() - 2] != L'\0')
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            bool applePresent = false;
            DWORD otherCount = 0;
            for (const wchar_t* cursor = data.data(); cursor < data.data() + data.size() - 1 && *cursor;)
            {
                const size_t remaining = static_cast<size_t>(data.data() + data.size() - cursor);
                const size_t length = wcsnlen_s(cursor, remaining);
                if (length == remaining)
                    return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
                if (_wcsicmp(cursor, L"AppleLowerFilter") == 0) applePresent = true;
                else ++otherCount;
                cursor += length + 1;
            }
            if (applePresent) ++snapshot.LowerFiltersApplePresentParentCount;
            snapshot.LowerFiltersOtherEntryCount += otherCount;
            return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present;
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadDeviceStringProperty(
            HDEVINFO devices, SP_DEVINFO_DATA& info, const DEVPROPKEY& key,
            std::wstring& value) noexcept
        {
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            if (SetupDiGetDevicePropertyW(devices, &info, &key, &type, nullptr,
                    0, &bytes, 0))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            DWORD error = GetLastError();
            if (error == ERROR_NOT_FOUND)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
            if (error != ERROR_INSUFFICIENT_BUFFER || bytes < sizeof(wchar_t) ||
                bytes > 4096 || bytes % sizeof(wchar_t) != 0)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            std::vector<wchar_t> data;
            try { data.resize(bytes / sizeof(wchar_t)); }
            catch (...) { return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError; }
            if (!SetupDiGetDevicePropertyW(devices, &info, &key, &type,
                    reinterpret_cast<PBYTE>(data.data()), bytes, &bytes, 0) ||
                type != DEVPROP_TYPE_STRING || bytes < sizeof(wchar_t) ||
                bytes % sizeof(wchar_t) != 0 || bytes > data.size() * sizeof(wchar_t))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            const size_t chars = bytes / sizeof(wchar_t);
            if (data[chars - 1] != L'\0' ||
                std::wmemchr(data.data(), L'\0', chars - 1) != nullptr)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            try { value.assign(data.data(), chars - 1); }
            catch (...) { return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError; }
            return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present;
        }

        inline bool IsSafeDiagnosticAscii(const std::wstring& value,
            bool allowEmpty, bool allowSpaceAndComma = false) noexcept
        {
            if (value.empty()) return allowEmpty;
            for (const wchar_t ch : value)
            {
                const bool alphanumeric = (ch >= L'A' && ch <= L'Z') ||
                    (ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9');
                if (alphanumeric || ch == L'.' || ch == L'_' || ch == L'-' ||
                    (allowSpaceAndComma && (ch == L' ' || ch == L',')))
                    continue;
                return false;
            }
            return true;
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadSanitizedDriverString(
            HDEVINFO devices, SP_DEVINFO_DATA& info, const DEVPROPKEY& key,
            std::string& value, bool allowEmpty, bool allowSpaceAndComma = false) noexcept
        {
            using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
            std::wstring wide;
            const State state = ReadDeviceStringProperty(devices, info, key, wide);
            if (state != State::Present) return state;
            if (!IsSafeDiagnosticAscii(wide, allowEmpty, allowSpaceAndComma))
                return State::WrongTypeOrMalformed;
            try
            {
                value.clear();
                value.reserve(wide.size());
                for (const wchar_t ch : wide) value.push_back(static_cast<char>(ch));
            }
            catch (...) { value.clear(); return State::ReadError; }
            return State::Present;
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadSanitizedInfBasename(
            HDEVINFO devices, SP_DEVINFO_DATA& info, std::string& value) noexcept
        {
            using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
            std::wstring wide;
            const State state = ReadDeviceStringProperty(
                devices, info, DEVPKEY_Device_DriverInfPath, wide);
            if (state != State::Present) return state;
            const size_t slash = wide.find_last_of(L"\\/");
            const std::wstring_view basename = slash == std::wstring::npos
                ? std::wstring_view(wide) : std::wstring_view(wide).substr(slash + 1);
            if (basename.size() < 8 || basename.size() > 32 ||
                _wcsnicmp(basename.data(), L"oem", 3) != 0 ||
                _wcsicmp(basename.data() + basename.size() - 4, L".inf") != 0)
                return State::WrongTypeOrMalformed;
            for (size_t i = 3; i < basename.size() - 4; ++i)
                if (basename[i] < L'0' || basename[i] > L'9')
                    return State::WrongTypeOrMalformed;
            try
            {
                value.clear();
                value.reserve(basename.size());
                for (const wchar_t ch : basename)
                    value.push_back(static_cast<char>(ch >= L'A' && ch <= L'Z'
                        ? ch - L'A' + L'a' : ch));
            }
            catch (...) { value.clear(); return State::ReadError; }
            return State::Present;
        }

        inline void MergeSanitizedDriverProperty(
            NativeSidecarPnpReadinessSnapshot::RegistryValueState candidateState,
            const std::string& candidate,
            NativeSidecarPnpReadinessSnapshot::RegistryValueState& state,
            std::string& value) noexcept
        {
            using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
            if (state == State::Ambiguous) return;
            if (state == State::Unknown)
            {
                state = candidateState;
                if (candidateState == State::Present)
                {
                    try { value = candidate; }
                    catch (...) { value.clear(); state = State::ReadError; }
                }
                return;
            }
            if (state != candidateState ||
                (state == State::Present && value != candidate))
            {
                state = State::Ambiguous;
                value.clear();
            }
        }

        inline void ReadDriverMetadata(HDEVINFO devices, SP_DEVINFO_DATA& info,
            NativeSidecarPnpReadinessSnapshot& snapshot) noexcept
        {
            using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
            std::string value;
            State state = ReadSanitizedInfBasename(devices, info, value);
            MergeSanitizedDriverProperty(state, value,
                snapshot.DriverInfBasenameState, snapshot.DriverInfBasename);

            value.clear();
            state = ReadSanitizedDriverString(devices, info,
                DEVPKEY_Device_DriverInfSection, value, false);
            MergeSanitizedDriverProperty(state, value,
                snapshot.DriverInfSectionState, snapshot.DriverInfSection);

            value.clear();
            state = ReadSanitizedDriverString(devices, info,
                DEVPKEY_Device_DriverInfSectionExt, value, true);
            MergeSanitizedDriverProperty(state, value,
                snapshot.DriverInfSectionExtState, snapshot.DriverInfSectionExt);

            value.clear();
            state = ReadSanitizedDriverString(devices, info,
                DEVPKEY_Device_DriverProvider, value, false, true);
            MergeSanitizedDriverProperty(state, value,
                snapshot.DriverProviderState, snapshot.DriverProvider);

            value.clear();
            state = ReadSanitizedDriverString(devices, info,
                DEVPKEY_Device_DriverVersion, value, false);
            MergeSanitizedDriverProperty(state, value,
                snapshot.DriverVersionState, snapshot.DriverVersion);
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadDeviceDwordProperty(
            HDEVINFO devices, SP_DEVINFO_DATA& info, const DEVPROPKEY& key,
            DWORD& value) noexcept
        {
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            if (SetupDiGetDevicePropertyW(devices, &info, &key, &type, nullptr,
                    0, &bytes, 0))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            DWORD error = GetLastError();
            if (error == ERROR_NOT_FOUND)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
            if (error != ERROR_INSUFFICIENT_BUFFER || bytes != sizeof(DWORD))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            DWORD result = 0;
            if (!SetupDiGetDevicePropertyW(devices, &info, &key, &type,
                    reinterpret_cast<PBYTE>(&result), sizeof(result), &bytes, 0) ||
                (type != DEVPROP_TYPE_UINT32 && type != DEVPROP_TYPE_INT32) ||
                bytes != sizeof(result) ||
                (type == DEVPROP_TYPE_INT32 && static_cast<LONG>(result) < 0))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            value = result;
            return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present;
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadActiveConfiguration(
            HDEVINFO devices, SP_DEVINFO_DATA& info, DWORD& configuration,
            DWORD& win32Error, const char*& stage) noexcept
        {
            using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
            stage = "resolve_hub_port";
            // For USB, DEVPKEY_Device_Address is the USB bus port number
            // (DEVICE_CAPABILITIES.Address semantics), which is the hub
            // ConnectionIndex. It is distinct from the USB-assigned
            // DeviceAddress member returned in this connection structure.
            DWORD port = 0;
            const auto portState = ReadDeviceDwordProperty(
                devices, info, DEVPKEY_Device_Address, port);
            if (portState != State::Present)
            {
                win32Error = portState == State::Absent ? ERROR_NOT_FOUND : ERROR_INVALID_DATA;
                return portState;
            }

            DEVINST hubDevInst = 0;
            CONFIGRET cr = CM_Get_Parent(&hubDevInst, info.DevInst, 0);
            if (cr != CR_SUCCESS)
            {
                win32Error = CM_MapCrToWin32Err(cr, ERROR_GEN_FAILURE);
                return State::ReadError;
            }
            ULONG hubIdChars = 0;
            cr = CM_Get_Device_ID_Size(&hubIdChars, hubDevInst, 0);
            if (cr != CR_SUCCESS || hubIdChars == 0 || hubIdChars >= 32767)
            {
                win32Error = cr == CR_SUCCESS ? ERROR_INVALID_DATA
                    : CM_MapCrToWin32Err(cr, ERROR_GEN_FAILURE);
                return State::ReadError;
            }
            std::vector<wchar_t> hubId;
            try { hubId.resize(static_cast<size_t>(hubIdChars) + 1); }
            catch (...) { win32Error = ERROR_NOT_ENOUGH_MEMORY; return State::ReadError; }
            cr = CM_Get_Device_IDW(hubDevInst, hubId.data(),
                static_cast<ULONG>(hubId.size()), 0);
            if (cr != CR_SUCCESS)
            {
                win32Error = CM_MapCrToWin32Err(cr, ERROR_GEN_FAILURE);
                return State::ReadError;
            }

            // GUID_DEVINTERFACE_USB_HUB. Keep the identifier transient and
            // never place it in the public preflight snapshot.
            GUID hubGuid{ 0xf18a0e88, 0xc30c, 0x11d0,
                { 0x88, 0x15, 0x00, 0xa0, 0xc9, 0x06, 0xbe, 0xd8 } };
            ULONG pathChars = 0;
            cr = CM_Get_Device_Interface_List_SizeW(&pathChars, &hubGuid,
                hubId.data(), CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
            if (cr != CR_SUCCESS || pathChars < 2 || pathChars > 32768)
            {
                win32Error = cr == CR_SUCCESS ? ERROR_INVALID_DATA
                    : CM_MapCrToWin32Err(cr, ERROR_GEN_FAILURE);
                return State::ReadError;
            }
            std::vector<wchar_t> paths;
            try { paths.resize(pathChars); }
            catch (...) { win32Error = ERROR_NOT_ENOUGH_MEMORY; return State::ReadError; }
            cr = CM_Get_Device_Interface_ListW(&hubGuid, hubId.data(),
                paths.data(), pathChars, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
            if (cr == CR_BUFFER_SMALL)
            {
                win32Error = ERROR_RETRY;
                return State::ReadError;
            }
            if (cr != CR_SUCCESS)
            {
                win32Error = CM_MapCrToWin32Err(cr, ERROR_GEN_FAILURE);
                return State::ReadError;
            }

            const wchar_t* const end = paths.data() + paths.size();
            const wchar_t* cursor = paths.data();
            std::wstring hubPath;
            DWORD hubPathCount = 0;
            while (cursor < end && *cursor)
            {
                const wchar_t* pathEnd = std::find(cursor, end, L'\0');
                if (pathEnd == end)
                {
                    win32Error = ERROR_INVALID_DATA;
                    return State::ReadError;
                }
                ++hubPathCount;
                if (hubPathCount == 1)
                {
                    try { hubPath.assign(cursor, pathEnd); }
                    catch (...) { win32Error = ERROR_NOT_ENOUGH_MEMORY; return State::ReadError; }
                }
                cursor = pathEnd + 1;
            }
            if (hubPathCount == 0)
            {
                win32Error = ERROR_NOT_FOUND;
                return State::Absent;
            }
            if (hubPathCount != 1)
            {
                win32Error = ERROR_DUP_NAME;
                return State::Ambiguous;
            }

            stage = "open_hub";
            HANDLE hub = CreateFileW(hubPath.c_str(), 0,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hub == INVALID_HANDLE_VALUE)
            {
                win32Error = GetLastError();
                return State::ReadError;
            }
            alignas(ULONG) BYTE connectionBytes[sizeof(USB_NODE_CONNECTION_INFORMATION_EX)]{};
            auto* const connection = reinterpret_cast<PUSB_NODE_CONNECTION_INFORMATION_EX>(
                connectionBytes);
            connection->ConnectionIndex = port;
            DWORD returned = 0;
            stage = "query_hub_connection";
            const BOOL queried = DeviceIoControl(hub,
                IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
                connectionBytes, sizeof(connectionBytes),
                connectionBytes, sizeof(connectionBytes),
                &returned, nullptr);
            const DWORD queryError = queried ? ERROR_SUCCESS : GetLastError();
            CloseHandle(hub);
            if (!queried)
            {
                win32Error = queryError;
                return State::ReadError;
            }
            stage = "validate_hub_connection";
            constexpr size_t requiredBytes =
                offsetof(USB_NODE_CONNECTION_INFORMATION_EX, ConnectionStatus) +
                sizeof(USB_CONNECTION_STATUS);
            if (returned < requiredBytes)
            {
                win32Error = ERROR_INVALID_DATA;
                return State::ReadError;
            }
            if (connection->ConnectionStatus != DeviceConnected ||
                connection->DeviceDescriptor.idVendor != 0x05AC ||
                connection->DeviceDescriptor.idProduct != 0x12AB)
            {
                win32Error = ERROR_DEVICE_NOT_CONNECTED;
                return State::ReadError;
            }
            configuration = connection->CurrentConfigurationValue;
            win32Error = ERROR_SUCCESS;
            stage = "complete";
            return State::Present;
        }

        inline NativeSidecarPnpReadinessSnapshot::RegistryValueState ReadLowerFiltersProperty(
            HDEVINFO devices, SP_DEVINFO_DATA& info,
            NativeSidecarPnpReadinessSnapshot& snapshot) noexcept
        {
            const DEVPROPKEY key = DEVPKEY_Device_LowerFilters;
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            if (SetupDiGetDevicePropertyW(devices, &info, &key, &type, nullptr,
                    0, &bytes, 0))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            DWORD error = GetLastError();
            if (error == ERROR_NOT_FOUND)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
            if (error != ERROR_INSUFFICIENT_BUFFER || bytes < 2 * sizeof(wchar_t) ||
                bytes > 4096 || bytes % sizeof(wchar_t) != 0)
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            std::vector<wchar_t> data;
            try { data.resize(bytes / sizeof(wchar_t)); }
            catch (...) { return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError; }
            if (!SetupDiGetDevicePropertyW(devices, &info, &key, &type,
                    reinterpret_cast<PBYTE>(data.data()), bytes, &bytes, 0) ||
                type != DEVPROP_TYPE_STRING_LIST || bytes < 2 * sizeof(wchar_t) ||
                bytes % sizeof(wchar_t) != 0 || bytes > data.size() * sizeof(wchar_t))
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            data.resize(bytes / sizeof(wchar_t));
            if (data[data.size() - 1] != L'\0' || data[data.size() - 2] != L'\0')
                return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
            bool applePresent = false;
            DWORD otherCount = 0;
            for (const wchar_t* cursor = data.data();
                cursor < data.data() + data.size() - 1 && *cursor;)
            {
                const size_t remaining = static_cast<size_t>(data.data() + data.size() - cursor);
                const size_t length = wcsnlen_s(cursor, remaining);
                if (length == 0 || length == remaining)
                    return NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
                if (_wcsicmp(cursor, L"AppleLowerFilter") == 0) applePresent = true;
                else ++otherCount;
                cursor += length + 1;
            }
            if (applePresent) ++snapshot.LowerFiltersApplePresentParentCount;
            snapshot.LowerFiltersOtherEntryCount += otherCount;
            return NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present;
        }

        inline void ReadParentRegistry(SP_DEVINFO_DATA& info, HDEVINFO devices,
            NativeSidecarPnpReadinessSnapshot& snapshot) noexcept
        {
            ReadDriverMetadata(devices, info, snapshot);
            KeyGuard deviceKey{};
            deviceKey.Value = SetupDiOpenDevRegKey(devices, &info, DICS_FLAG_GLOBAL,
                0, DIREG_DEV, KEY_QUERY_VALUE);
            if (deviceKey.Value == INVALID_HANDLE_VALUE)
            {
                deviceKey.Value = nullptr;
                ++snapshot.AppleParentReadFailureCount;
                return;
            }
            auto lowerState = ReadLowerFiltersProperty(devices, info, snapshot);
            snapshot.OriginalConfigurationState = ReadDword(deviceKey.Value, L"OriginalConfigurationValue",
                snapshot.OriginalConfigurationValue);
            snapshot.AltConfigurationState = ReadDword(deviceKey.Value, L"AltConfigurationValue",
                snapshot.AltConfigurationValue);
            KeyGuard params{};
            const LSTATUS paramsStatus = RegOpenKeyExW(deviceKey.Value, L"Device Parameters", 0,
                KEY_QUERY_VALUE, &params.Value);
            if (paramsStatus == ERROR_SUCCESS)
            {
                snapshot.DeviceParametersOriginalConfigurationState = ReadDword(params.Value,
                    L"OriginalConfigurationValue", snapshot.DeviceParametersOriginalConfigurationValue);
                snapshot.DeviceParametersAltConfigurationState = ReadDword(params.Value,
                    L"AltConfigurationValue", snapshot.DeviceParametersAltConfigurationValue);
            }
            else if (paramsStatus == ERROR_FILE_NOT_FOUND)
            {
                snapshot.DeviceParametersOriginalConfigurationState =
                    NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
                snapshot.DeviceParametersAltConfigurationState =
                    NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
            }
            else
            {
                snapshot.DeviceParametersOriginalConfigurationState =
                    NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
                snapshot.DeviceParametersAltConfigurationState =
                    NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
            }
            snapshot.LowerFiltersState = lowerState;
            using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
            if (lowerState == State::ReadError ||
                snapshot.OriginalConfigurationState == State::ReadError ||
                snapshot.AltConfigurationState == State::ReadError ||
                snapshot.DeviceParametersOriginalConfigurationState == State::ReadError ||
                snapshot.DeviceParametersAltConfigurationState == State::ReadError)
                ++snapshot.AppleParentReadFailureCount;

            std::wstring service;
            if (ReadDeviceStringProperty(devices, info, DEVPKEY_Device_Service,
                    service) != State::Present)
            {
                snapshot.EnumeratorClassState = State::ReadError;
                ++snapshot.AppleParentReadFailureCount;
                return;
            }
            if (_wcsicmp(service.c_str(), L"usbccgp") != 0) return;
            ++snapshot.UsbccgpParentCount;

            KeyGuard driverKey{};
            driverKey.Value = SetupDiOpenDevRegKey(devices, &info, DICS_FLAG_GLOBAL,
                0, DIREG_DRV, KEY_QUERY_VALUE);
            if (driverKey.Value == INVALID_HANDLE_VALUE)
            {
                driverKey.Value = nullptr;
                snapshot.EnumeratorClassState = State::ReadError;
                ++snapshot.AppleParentReadFailureCount;
                return;
            }
            DWORD type = 0, bytes = 0;
            LSTATUS status = RegQueryValueExW(driverKey.Value, L"EnumeratorClass",
                nullptr, &type, nullptr, &bytes);
            if (status == ERROR_FILE_NOT_FOUND)
            {
                snapshot.EnumeratorClassState = NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
                return;
            }
            if (status != ERROR_SUCCESS)
            {
                snapshot.EnumeratorClassState = NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
                ++snapshot.AppleParentReadFailureCount;
                return;
            }
            snapshot.EnumeratorClassRegistryType = type;
            if (type != REG_BINARY || bytes != 3)
            {
                snapshot.EnumeratorClassState = NativeSidecarPnpReadinessSnapshot::RegistryValueState::WrongTypeOrMalformed;
                return;
            }
            BYTE value[3]{};
            status = RegQueryValueExW(driverKey.Value, L"EnumeratorClass", nullptr,
                &type, value, &bytes);
            if (status != ERROR_SUCCESS || type != REG_BINARY || bytes != 3)
            {
                snapshot.EnumeratorClassState = NativeSidecarPnpReadinessSnapshot::RegistryValueState::ReadError;
                ++snapshot.AppleParentReadFailureCount;
                return;
            }
            snapshot.EnumeratorClassApprovedValue = value[0] == 0x02 &&
                value[1] == 0x00 && value[2] == 0x00;
            snapshot.EnumeratorClassState = NativeSidecarPnpReadinessSnapshot::RegistryValueState::Present;
        }

        enum class AppleParentRelation
        {
            NotMatched,
            Matched,
            Ambiguous,
            Unknown,
        };

        inline AppleParentRelation FindAppleParentInAncestry(DEVINST device,
            const std::vector<std::wstring>& appleParentInstanceIds,
            std::wstring_view expectedAppleParentInstanceId) noexcept
        {
            constexpr ULONG MaximumParentDepth = 32;
            DWORD matchingParents = 0;
            DEVINST current = device;
            try
            {
                for (ULONG depth = 0; depth < MaximumParentDepth; ++depth)
                {
                    ULONG requiredChars = 0;
                    if (CM_Get_Device_ID_Size(&requiredChars, current, 0) != CR_SUCCESS ||
                        requiredChars == 0 || requiredChars >= MAX_DEVICE_ID_LEN)
                        return AppleParentRelation::Unknown;

                    std::vector<wchar_t> id(static_cast<size_t>(requiredChars) + 1, L'\0');
                    if (CM_Get_Device_IDW(current, id.data(),
                            static_cast<ULONG>(id.size()), 0) != CR_SUCCESS ||
                        id[requiredChars] != L'\0' ||
                        wcsnlen_s(id.data(), id.size()) != requiredChars)
                        return AppleParentRelation::Unknown;

                    if (!expectedAppleParentInstanceId.empty())
                    {
                        const size_t idLength = wcsnlen_s(id.data(), id.size());
                        if (idLength == expectedAppleParentInstanceId.size() &&
                            _wcsnicmp(id.data(), expectedAppleParentInstanceId.data(),
                                idLength) == 0)
                            ++matchingParents;
                    }
                    else
                    {
                        for (const auto& appleParentId : appleParentInstanceIds)
                        {
                            if (_wcsicmp(id.data(), appleParentId.c_str()) == 0)
                            {
                                ++matchingParents;
                                break;
                            }
                        }
                    }
                    if (matchingParents > 1)
                        return AppleParentRelation::Ambiguous;

                    DEVINST parent = 0;
                    const CONFIGRET parentResult = CM_Get_Parent(&parent, current, 0);
                    if (parentResult == CR_SUCCESS)
                    {
                        current = parent;
                        continue;
                    }
                    if (parentResult == CR_NO_SUCH_DEVNODE)
                    {
                        // Revalidate the root at the end of the walk. The
                        // service list was present-only and CM_LOCATE_DEVNODE_NORMAL
                        // excludes phantom-only nodes; a failed status lookup
                        // means the snapshot raced with removal.
                        ULONG nodeStatus = 0;
                        ULONG problemCode = 0;
                        if (CM_Get_DevNode_Status(&nodeStatus, &problemCode,
                                current, 0) != CR_SUCCESS)
                            return AppleParentRelation::Unknown;
                        return matchingParents == 1
                            ? AppleParentRelation::Matched
                            : AppleParentRelation::NotMatched;
                    }
                    return AppleParentRelation::Unknown;
                }
            }
            catch (...)
            {
                return AppleParentRelation::Unknown;
            }
            return AppleParentRelation::Unknown;
        }

        inline void CaptureUsbNcmServiceInventory(
            const std::vector<std::wstring>& appleParentInstanceIds,
            std::wstring_view expectedAppleParentInstanceId,
            NativeSidecarPnpReadinessSnapshot& snapshot,
            HANDLE cancellationEvent) noexcept
        {
            constexpr ULONG MaximumListChars = 1024 * 1024;
            constexpr DWORD MaximumServiceDevnodes = 4096;
            constexpr ULONG ServiceFilter = CM_GETIDLIST_FILTER_SERVICE |
                CM_GETIDLIST_FILTER_PRESENT | CM_GETIDLIST_DONOTGENERATE;
            ULONG requiredChars = 0;
            if (CM_Get_Device_ID_List_SizeW(&requiredChars, L"UsbNcm",
                    ServiceFilter) != CR_SUCCESS)
                return;
            if (requiredChars == 0)
            {
                snapshot.UsbNcmInventoryComplete = true;
                return;
            }
            if (requiredChars > MaximumListChars)
                return;

            try
            {
                std::vector<wchar_t> ids(requiredChars, L'\0');
                if (CM_Get_Device_ID_ListW(L"UsbNcm", ids.data(), requiredChars,
                        ServiceFilter) != CR_SUCCESS)
                    return;

                const auto cancelled = [cancellationEvent]() noexcept
                {
                    return cancellationEvent &&
                        WaitForSingleObject(cancellationEvent, 0) != WAIT_TIMEOUT;
                };
                size_t offset = 0;
                bool complete = true;
                while (offset < ids.size() && ids[offset] != L'\0')
                {
                    if (cancelled())
                    {
                        complete = false;
                        break;
                    }
                    const size_t remaining = ids.size() - offset;
                    const size_t length = wcsnlen_s(ids.data() + offset, remaining);
                    if (length == 0 || length == remaining || length >= MAX_DEVICE_ID_LEN ||
                        snapshot.UsbNcmServiceDevnodeCount >= MaximumServiceDevnodes)
                    {
                        complete = false;
                        break;
                    }
                    ++snapshot.UsbNcmServiceDevnodeCount;

                    DEVINST devInst = 0;
                    const CONFIGRET locateResult = CM_Locate_DevNodeW(&devInst,
                        ids.data() + offset, CM_LOCATE_DEVNODE_NORMAL);
                    if (locateResult != CR_SUCCESS)
                    {
                        ++snapshot.UsbNcmParentCorrelationUnknownCount;
                        complete = false;
                    }
                    else
                    {
                        switch (FindAppleParentInAncestry(devInst,
                            appleParentInstanceIds, expectedAppleParentInstanceId))
                        {
                        case AppleParentRelation::Matched:
                        {
                            ++snapshot.UsbNcmAppleParentMatchedDevnodeCount;
                            ULONG nodeStatus = 0;
                            ULONG problemCode = 0;
                            if (CM_Get_DevNode_Status(&nodeStatus, &problemCode,
                                    devInst, 0) != CR_SUCCESS)
                                ++snapshot.UsbNcmAppleParentMatchedProblemUnknownCount;
                            else if (problemCode == 0)
                                ++snapshot.UsbNcmHealthyAppleParentMatchedDevnodeCount;
                            break;
                        }
                        case AppleParentRelation::Ambiguous:
                            ++snapshot.UsbNcmAmbiguousParentMatchCount;
                            complete = false;
                            break;
                        case AppleParentRelation::Unknown:
                            ++snapshot.UsbNcmParentCorrelationUnknownCount;
                            complete = false;
                            break;
                        case AppleParentRelation::NotMatched:
                            break;
                        }
                    }
                    offset += length + 1;
                }
                bool zeroFilledTail = offset < ids.size() && ids[offset] == L'\0';
                for (size_t i = offset; zeroFilledTail && i < ids.size(); ++i)
                    zeroFilledTail = ids[i] == L'\0';
                if (complete && zeroFilledTail &&
                    snapshot.UsbNcmParentCorrelationUnknownCount == 0 &&
                    snapshot.UsbNcmAmbiguousParentMatchCount == 0)
                    snapshot.UsbNcmInventoryComplete = true;
            }
            catch (...)
            {
                snapshot.UsbNcmInventoryComplete = false;
            }
        }
    }

    inline HRESULT QueryNativeSidecarPnpReadiness(
        NativeSidecarPnpReadinessSnapshot& snapshot,
        HANDLE cancellationEvent = nullptr,
        std::wstring_view expectedAppleParentInstanceId = {}) noexcept
    {
        snapshot = {};
        const auto cancelled = [cancellationEvent]() noexcept
        {
            if (!cancellationEvent) return false;
            const DWORD wait = WaitForSingleObject(cancellationEvent, 0);
            return wait != WAIT_TIMEOUT;
        };
        struct ParentFunctions final
        {
            bool Mi02 = false;
            bool Mi03 = false;
            bool Mi02ProblemFree = false;
            bool Mi03ProblemFree = false;
            bool Mi04 = false;
            bool Mi05 = false;
            bool Mi04ProblemFree = false;
            bool Mi05ProblemFree = false;
        };

        if (cancelled())
        {
            snapshot.EnumerationResult = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            return snapshot.EnumerationResult;
        }
        HDEVINFO devices = SetupDiGetClassDevsW(nullptr, L"USB", nullptr,
            DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (devices == INVALID_HANDLE_VALUE)
        {
            snapshot.EnumerationResult = HRESULT_FROM_WIN32(GetLastError());
            return snapshot.EnumerationResult;
        }

        HRESULT result = S_OK;
        std::map<std::wstring, ParentFunctions, std::less<>> parentFunctions;
        std::vector<SP_DEVINFO_DATA> appleParents;
        std::vector<std::wstring> appleParentInstanceIds;
        constexpr wchar_t AppleParentPrefix[] = L"USB\\VID_05AC&PID_12AB\\";
        constexpr wchar_t Mi04Prefix[] = L"USB\\VID_05AC&PID_12AB&MI_04\\";
        constexpr wchar_t Mi05Prefix[] = L"USB\\VID_05AC&PID_12AB&MI_05\\";
        const DEVPROPKEY parentKey = {
            { 0x4340A6C5, 0x93FA, 0x4706,
                { 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7 } }, 8 };

        try
        {
            for (DWORD index = 0;; ++index)
            {
                if (cancelled())
                {
                    result = HRESULT_FROM_WIN32(ERROR_CANCELLED);
                    break;
                }
                SP_DEVINFO_DATA info{};
                info.cbSize = sizeof(info);
                if (!SetupDiEnumDeviceInfo(devices, index, &info))
                {
                    const DWORD error = GetLastError();
                    if (error != ERROR_NO_MORE_ITEMS) result = HRESULT_FROM_WIN32(error);
                    break;
                }

                DWORD requiredChars = 0;
                SetLastError(ERROR_SUCCESS);
                (void)SetupDiGetDeviceInstanceIdW(devices, &info, nullptr, 0,
                    &requiredChars);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
                    requiredChars == 0 || requiredChars > 32768)
                {
                    ++snapshot.DeviceInstanceReadFailureCount;
                    continue;
                }
                std::vector<wchar_t> instanceId(requiredChars);
                if (!SetupDiGetDeviceInstanceIdW(devices, &info,
                        instanceId.data(), requiredChars, nullptr))
                {
                    ++snapshot.DeviceInstanceReadFailureCount;
                    continue;
                }

                const auto hasPrefix = [&](const wchar_t* prefix)
                {
                    return _wcsnicmp(instanceId.data(), prefix,
                        std::wcslen(prefix)) == 0;
                };
                if (hasPrefix(AppleParentPrefix))
                {
                    ++snapshot.AppleUsbDeviceCount;
                    appleParents.push_back(info);
                    appleParentInstanceIds.emplace_back(instanceId.data());
                    if (!expectedAppleParentInstanceId.empty())
                    {
                        const size_t instanceLength =
                            wcsnlen_s(instanceId.data(), instanceId.size());
                        if (instanceLength == expectedAppleParentInstanceId.size() &&
                            _wcsnicmp(instanceId.data(),
                                expectedAppleParentInstanceId.data(),
                                instanceLength) == 0)
                            snapshot.ExpectedAppleParentPresent = true;
                    }
                    NativeSidecarPnpReadinessDetails::ReadParentRegistry(
                        info, devices, snapshot);
                    if (cancelled())
                    {
                        result = HRESULT_FROM_WIN32(ERROR_CANCELLED);
                        break;
                    }
                    continue;
                }

                constexpr wchar_t Mi00Prefix[] = L"USB\\VID_05AC&PID_12AB&MI_00\\";
                constexpr wchar_t Mi01Prefix[] = L"USB\\VID_05AC&PID_12AB&MI_01\\";
                constexpr wchar_t Mi02Prefix[] = L"USB\\VID_05AC&PID_12AB&MI_02\\";
                constexpr wchar_t Mi03Prefix[] = L"USB\\VID_05AC&PID_12AB&MI_03\\";
                if (hasPrefix(Mi00Prefix)) ++snapshot.Mi00PresentCount;
                if (hasPrefix(Mi01Prefix)) ++snapshot.Mi01PresentCount;
                if (hasPrefix(Mi02Prefix)) ++snapshot.Mi02PresentCount;
                if (hasPrefix(Mi03Prefix)) ++snapshot.Mi03PresentCount;
                const bool isMi04 = hasPrefix(Mi04Prefix);
                const bool isMi05 = hasPrefix(Mi05Prefix);
                const bool isMi02 = hasPrefix(Mi02Prefix);
                const bool isMi03 = hasPrefix(Mi03Prefix);
                if (!isMi02 && !isMi03 && !isMi04 && !isMi05) continue;
                if (isMi04) ++snapshot.Mi04PresentCount;
                if (isMi05) ++snapshot.Mi05PresentCount;

                ULONG nodeStatus = 0;
                ULONG problemCode = 0;
                const bool problemKnown = CM_Get_DevNode_Status(&nodeStatus,
                    &problemCode, info.DevInst, 0) == CR_SUCCESS;
                const bool problemFree = problemKnown && problemCode == 0;
                if (isMi02)
                {
                    if (problemFree) ++snapshot.Mi02ProblemFreeCount;
                    if (!problemKnown) ++snapshot.Mi02ProblemUnknownCount;
                }
                if (isMi03)
                {
                    if (problemFree) ++snapshot.Mi03ProblemFreeCount;
                    if (!problemKnown) ++snapshot.Mi03ProblemUnknownCount;
                }
                if (isMi04)
                {
                    if (problemFree) ++snapshot.Mi04ProblemFreeCount;
                    if (!problemKnown) ++snapshot.Mi04ProblemUnknownCount;
                }
                if (isMi05)
                {
                    if (problemFree) ++snapshot.Mi05ProblemFreeCount;
                    if (!problemKnown) ++snapshot.Mi05ProblemUnknownCount;
                }

                wchar_t parentId[1024]{};
                DEVPROPTYPE propertyType = 0;
                DWORD propertyBytes = 0;
                if (!SetupDiGetDevicePropertyW(devices, &info, &parentKey,
                        &propertyType, reinterpret_cast<PBYTE>(parentId),
                        sizeof(parentId), &propertyBytes, 0) ||
                    propertyType != DEVPROP_TYPE_STRING ||
                    propertyBytes < sizeof(wchar_t) ||
                    propertyBytes > sizeof(parentId) ||
                    propertyBytes % sizeof(wchar_t) != 0 ||
                    parentId[propertyBytes / sizeof(wchar_t) - 1] != L'\0' ||
                    _wcsnicmp(parentId, AppleParentPrefix,
                        std::wcslen(AppleParentPrefix)) != 0)
                {
                    ++snapshot.NcmParentCorrelationUnknownCount;
                    continue;
                }

                auto& parent = parentFunctions[std::wstring(parentId)];
                if (isMi02)
                {
                    parent.Mi02ProblemFree = parent.Mi02
                        ? parent.Mi02ProblemFree && problemFree : problemFree;
                    parent.Mi02 = true;
                }
                if (isMi03)
                {
                    parent.Mi03ProblemFree = parent.Mi03
                        ? parent.Mi03ProblemFree && problemFree : problemFree;
                    parent.Mi03 = true;
                }
                if (isMi04)
                {
                    // A parent can be observed with more than one devnode for
                    // the same function. Keep the pair healthy only if every
                    // observed MI_04 devnode is problem-free; enumeration
                    // order must not let a later healthy duplicate erase an
                    // earlier problem.
                    parent.Mi04ProblemFree = parent.Mi04
                        ? parent.Mi04ProblemFree && problemFree : problemFree;
                    parent.Mi04 = true;
                }
                if (isMi05)
                {
                    // Apply the same conservative aggregation to MI_05.
                    parent.Mi05ProblemFree = parent.Mi05
                        ? parent.Mi05ProblemFree && problemFree : problemFree;
                    parent.Mi05 = true;
                }
            }

            if (SUCCEEDED(result))
            {
                if (expectedAppleParentInstanceId.empty() ||
                    snapshot.ExpectedAppleParentPresent)
                    NativeSidecarPnpReadinessDetails::CaptureUsbNcmServiceInventory(
                        appleParentInstanceIds, expectedAppleParentInstanceId,
                        snapshot, cancellationEvent);
                if (cancelled()) result = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            }

            if (cancelled()) result = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            if (SUCCEEDED(result) && appleParents.size() == 1)
            {
                snapshot.ActiveConfigurationState =
                    NativeSidecarPnpReadinessDetails::ReadActiveConfiguration(
                        devices, appleParents.front(), snapshot.ActiveConfigurationValue,
                        snapshot.ActiveConfigurationError, snapshot.ActiveConfigurationStage);
            }
            else if (SUCCEEDED(result) && appleParents.empty())
            {
                snapshot.ActiveConfigurationState =
                    NativeSidecarPnpReadinessSnapshot::RegistryValueState::Absent;
                snapshot.ActiveConfigurationError = ERROR_NOT_FOUND;
            }
            else if (SUCCEEDED(result))
            {
                snapshot.ActiveConfigurationState =
                    NativeSidecarPnpReadinessSnapshot::RegistryValueState::Ambiguous;
                snapshot.ActiveConfigurationError = ERROR_DUP_NAME;
            }

            for (const auto& entry : parentFunctions)
            {
                if (cancelled())
                {
                    result = HRESULT_FROM_WIN32(ERROR_CANCELLED);
                    break;
                }
                const auto& parent = entry.second;
                if (parent.Mi02 && parent.Mi03)
                {
                    ++snapshot.Ncm02ParentPairCount;
                    if (parent.Mi02ProblemFree && parent.Mi03ProblemFree)
                        ++snapshot.HealthyNcm02ParentPairCount;
                }
                if (parent.Mi04 && parent.Mi05)
                {
                    ++snapshot.NcmParentPairCount;
                    if (parent.Mi04ProblemFree && parent.Mi05ProblemFree)
                        ++snapshot.HealthyNcmParentPairCount;
                }
            }
            if (SUCCEEDED(result) && snapshot.AppleUsbDeviceCount > 1)
            {
                using State = NativeSidecarPnpReadinessSnapshot::RegistryValueState;
                snapshot.LowerFiltersState = State::Ambiguous;
                snapshot.EnumeratorClassState = State::Ambiguous;
                snapshot.EnumeratorClassRegistryType = 0;
                snapshot.EnumeratorClassApprovedValue = false;
                snapshot.OriginalConfigurationState = State::Ambiguous;
                snapshot.OriginalConfigurationValue = 0;
                snapshot.AltConfigurationState = State::Ambiguous;
                snapshot.AltConfigurationValue = 0;
                snapshot.DeviceParametersOriginalConfigurationState = State::Ambiguous;
                snapshot.DeviceParametersOriginalConfigurationValue = 0;
                snapshot.DeviceParametersAltConfigurationState = State::Ambiguous;
                snapshot.DeviceParametersAltConfigurationValue = 0;
                snapshot.DriverInfBasenameState = State::Ambiguous;
                snapshot.DriverInfBasename.clear();
                snapshot.DriverInfSectionState = State::Ambiguous;
                snapshot.DriverInfSection.clear();
                snapshot.DriverInfSectionExtState = State::Ambiguous;
                snapshot.DriverInfSectionExt.clear();
                snapshot.DriverProviderState = State::Ambiguous;
                snapshot.DriverProvider.clear();
                snapshot.DriverVersionState = State::Ambiguous;
                snapshot.DriverVersion.clear();
            }
        }
        catch (...)
        {
            result = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
        }

        SetupDiDestroyDeviceInfoList(devices);
        snapshot.EnumerationResult = result;
        if (FAILED(result)) return result;

        if (cancelled())
        {
            snapshot.BoundInterfaceResult = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            return snapshot.BoundInterfaceResult;
        }

        std::vector<std::wstring> boundInterfaces;
        snapshot.BoundInterfaceResult =
            NativeSidecarDeviceMonitor::EnumeratePresentInterfaces(
                boundInterfaces, cancellationEvent);
        if (SUCCEEDED(snapshot.BoundInterfaceResult))
            snapshot.BoundNcmInterfaceCount = static_cast<DWORD>(boundInterfaces.size());
        snapshot.PnpInventoryComplete = SUCCEEDED(snapshot.EnumerationResult) &&
            SUCCEEDED(snapshot.BoundInterfaceResult) &&
            snapshot.DeviceInstanceReadFailureCount == 0 &&
            snapshot.NcmParentCorrelationUnknownCount == 0 &&
            snapshot.AppleParentReadFailureCount == 0;
        return S_OK;
    }
}
