#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <iphlpapi.h>
#include <cfgmgr32.h>
#include <wbemidl.h>
#include <wrl/client.h>
#include <string>
#include <utility>
#include <vector>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "oleaut32.lib")

namespace OpenSidecar
{
    inline DWORD ReadUniqueNativeUsbNcmAppleParent(std::wstring& output)
    {
        output.clear();
        constexpr ULONG flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
        ULONG chars = 0;
        if (CM_Get_Device_ID_List_SizeW(&chars, L"USB", flags) != CR_SUCCESS)
            return ERROR_NOT_READY;
        if (!chars || chars > 1024 * 1024) return ERROR_INVALID_DATA;
        std::vector<wchar_t> ids(chars, L'\0');
        if (CM_Get_Device_ID_ListW(L"USB", ids.data(), chars, flags) != CR_SUCCESS)
            return ERROR_NOT_READY;
        const std::wstring prefix = L"USB\\VID_05AC&PID_12AB\\";
        std::wstring selected;
        size_t offset = 0;
        while (offset < ids.size() && ids[offset])
        {
            size_t end = offset;
            while (end < ids.size() && ids[end]) ++end;
            if (end == ids.size()) return ERROR_INVALID_DATA;
            const std::wstring id(ids.data() + offset, end - offset);
            offset = end + 1;
            if (id.size() <= prefix.size() ||
                CompareStringOrdinal(id.c_str(), static_cast<int>(prefix.size()),
                    prefix.c_str(), static_cast<int>(prefix.size()), TRUE) != CSTR_EQUAL)
                continue;
            if (id.find_first_of(L"\\&", prefix.size()) != std::wstring::npos) continue;
            if (!selected.empty()) return ERROR_DUP_NAME;
            selected = id;
        }
        if (offset >= ids.size()) return ERROR_INVALID_DATA;
        if (selected.empty()) return ERROR_NOT_FOUND;
        output = std::move(selected);
        return ERROR_SUCCESS;
    }

    // Private, transient inventory rows. Never serialize identifiers or GUIDs.
    struct NativeUsbNcmFunctionRow final
    {
        std::wstring ParentId;
        std::wstring InstanceId;
        bool Present = false;
        bool UsbNcmService = false;
        bool ProblemKnown = false;
        ULONG Problem = 0;
        UCHAR ControlInterface = 0;
    };

    struct NativeUsbNcmAdapterRow final
    {
        std::wstring PnpInstanceId;
        GUID InterfaceGuid{};
        ULONG InterfaceIndex = 0;
        bool Connected = false;
        ULONG ScopedLinkLocalAddressCount = 0;
    };

    struct NativeUsbNcmNetworkAttachment final
    {
        std::wstring ParentId;
        std::wstring FunctionId;
        GUID InterfaceGuid{};
        ULONG InterfaceIndex = 0;
        UCHAR ControlInterface = 0;
    };

    // The PnP-to-GUID association must come from a current native inventory.
    // Resolve network state by GUID, never by adapter name or default route.
    inline DWORD ReadNativeUsbNcmAdapterIpState(NativeUsbNcmAdapterRow& row)
    {
        row.Connected = false;
        row.InterfaceIndex = 0;
        row.ScopedLinkLocalAddressCount = 0;
        if (IsEqualGUID(row.InterfaceGuid, GUID{})) return ERROR_INVALID_PARAMETER;
        ULONG bytes = 16384;
        std::vector<unsigned char> storage;
        ULONG result = ERROR_BUFFER_OVERFLOW;
        for (unsigned attempt = 0; attempt < 3 && result == ERROR_BUFFER_OVERFLOW; ++attempt)
        {
            if (bytes == 0 || bytes > 4 * 1024 * 1024) return ERROR_INVALID_DATA;
            storage.resize(bytes);
            result = GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST |
                GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data()), &bytes);
        }
        if (result != ERROR_SUCCESS) return result;
        const IP_ADAPTER_ADDRESSES* match = nullptr;
        for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
            adapter; adapter = adapter->Next)
        {
            GUID guid{};
            if (ConvertInterfaceLuidToGuid(&adapter->Luid, &guid) != NO_ERROR)
                return ERROR_NOT_READY;
            if (!IsEqualGUID(guid, row.InterfaceGuid)) continue;
            if (match) return ERROR_DUP_NAME;
            match = adapter;
        }
        if (!match) return ERROR_NOT_FOUND;
        if (match->OperStatus != IfOperStatusUp || !match->Ipv6IfIndex)
            return ERROR_NOT_READY;
        ULONG count = 0;
        for (auto* address = match->FirstUnicastAddress; address; address = address->Next)
        {
            if (!address->Address.lpSockaddr ||
                address->Address.iSockaddrLength < sizeof(sockaddr_in6) ||
                address->Address.lpSockaddr->sa_family != AF_INET6 ||
                address->DadState != IpDadStatePreferred) continue;
            const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(address->Address.lpSockaddr);
            if (IN6_IS_ADDR_LINKLOCAL(&ipv6->sin6_addr) &&
                ipv6->sin6_scope_id == match->Ipv6IfIndex) ++count;
        }
        if (!count) return ERROR_NOT_READY;
        row.InterfaceIndex = match->Ipv6IfIndex;
        row.ScopedLinkLocalAddressCount = count;
        row.Connected = true;
        return ERROR_SUCCESS;
    }

    inline bool EqualNativeUsbNcmId(const std::wstring& left,
        const std::wstring& right) noexcept
    {
        return !left.empty() && !right.empty() &&
            CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
    }

    // Enumerate only present UsbNcm service devnodes. No device handles are
    // opened, and no USB, driver or registry state is changed.
    inline DWORD ReadNativeUsbNcmFunctionRows(
        const std::wstring& selectedParent,
        std::vector<NativeUsbNcmFunctionRow>& output)
    {
        output.clear();
        if (selectedParent.empty()) return ERROR_INVALID_PARAMETER;
        constexpr ULONG flags = CM_GETIDLIST_FILTER_SERVICE | CM_GETIDLIST_FILTER_PRESENT;
        ULONG chars = 0;
        if (CM_Get_Device_ID_List_SizeW(&chars, L"UsbNcm", flags) != CR_SUCCESS)
            return ERROR_NOT_READY;
        if (chars == 0 || chars > 65536) return ERROR_INVALID_DATA;
        std::vector<wchar_t> ids(chars, L'\0');
        if (CM_Get_Device_ID_ListW(L"UsbNcm", ids.data(), chars, flags) != CR_SUCCESS)
            return ERROR_NOT_READY;
        std::vector<NativeUsbNcmFunctionRow> rows;
        size_t offset = 0;
        while (offset < ids.size() && ids[offset])
        {
            size_t end = offset;
            while (end < ids.size() && ids[end]) ++end;
            if (end == ids.size()) return ERROR_INVALID_DATA;
            std::wstring id(ids.data() + offset, end - offset);
            offset = end + 1;
            DEVINST node = 0, parent = 0;
            if (CM_Locate_DevNodeW(&node, id.data(), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS ||
                CM_Get_Parent(&parent, node, 0) != CR_SUCCESS) return ERROR_NOT_READY;
            wchar_t parentId[MAX_DEVICE_ID_LEN]{};
            if (CM_Get_Device_IDW(parent, parentId, MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS)
                return ERROR_NOT_READY;
            if (!EqualNativeUsbNcmId(selectedParent, parentId)) continue;
            NativeUsbNcmFunctionRow row{};
            row.ParentId = parentId;
            row.InstanceId = std::move(id);
            row.Present = true;
            row.UsbNcmService = true;
            ULONG status = 0, problem = 0;
            row.ProblemKnown = CM_Get_DevNode_Status(&status, &problem, node, 0) == CR_SUCCESS;
            row.Problem = problem;
            // Match the observed Apple CDC collection's master-interface ID.
            const auto marker = row.InstanceId.find(L"&MI_");
            if (marker == std::wstring::npos || marker + 7 >= row.InstanceId.size() ||
                row.InstanceId[marker + 6] != L'\\' ||
                row.InstanceId[marker + 4] != L'0' ||
                (row.InstanceId[marker + 5] != L'2' && row.InstanceId[marker + 5] != L'4'))
                return ERROR_INVALID_DATA;
            row.ControlInterface = static_cast<UCHAR>(row.InstanceId[marker + 5] - L'0');
            rows.push_back(std::move(row));
        }
        if (offset >= ids.size()) return ERROR_INVALID_DATA;
        output = std::move(rows);
        return ERROR_SUCCESS;
    }

    // Caller owns a COM apartment. Query identifiers remain private and are
    // matched exactly to the current UsbNcm service inventory before IP lookup.
    inline HRESULT ReadNativeUsbNcmAdapterRows(
        const std::vector<NativeUsbNcmFunctionRow>& functions,
        std::vector<NativeUsbNcmAdapterRow>& output)
    {
        output.clear();
        struct Text final
        {
            BSTR Value;
            explicit Text(const wchar_t* text) : Value(SysAllocString(text)) {}
            ~Text() { SysFreeString(Value); }
        };
        struct Property final
        {
            VARIANT Value;
            Property() { VariantInit(&Value); }
            ~Property() { VariantClear(&Value); }
        };
        Microsoft::WRL::ComPtr<IWbemLocator> locator;
        HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr,
            CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator));
        if (FAILED(hr)) return hr;
        Text space(L"ROOT\\CIMV2"), language(L"WQL"),
            query(L"SELECT PNPDeviceID, GUID FROM Win32_NetworkAdapter");
        if (!space.Value || !language.Value || !query.Value) return E_OUTOFMEMORY;
        Microsoft::WRL::ComPtr<IWbemServices> services;
        hr = locator->ConnectServer(space.Value, nullptr, nullptr, nullptr,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &services);
        if (FAILED(hr)) return hr;
        hr = CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
            nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr, EOAC_NONE);
        if (FAILED(hr)) return hr;
        Microsoft::WRL::ComPtr<IEnumWbemClassObject> results;
        hr = services->ExecQuery(language.Value, query.Value,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &results);
        if (FAILED(hr)) return hr;
        std::vector<NativeUsbNcmAdapterRow> rows;
        const ULONGLONG deadline = GetTickCount64() + 10000;
        for (unsigned count = 0; count < 256; ++count)
        {
            if (GetTickCount64() >= deadline) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            Microsoft::WRL::ComPtr<IWbemClassObject> object;
            ULONG returned = 0;
            hr = results->Next(1000, 1, &object, &returned);
            if (FAILED(hr)) return hr;
            if (returned == 0)
            {
                if (hr == WBEM_S_FALSE) { output = std::move(rows); return S_OK; }
                return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            }
            Property id, guid;
            hr = object->Get(L"PNPDeviceID", 0, &id.Value, nullptr, nullptr);
            if (FAILED(hr)) return hr;
            if (id.Value.vt == VT_NULL || id.Value.vt == VT_EMPTY) continue;
            if (id.Value.vt != VT_BSTR || !id.Value.bstrVal) return E_UNEXPECTED;
            const std::wstring instance(id.Value.bstrVal, SysStringLen(id.Value.bstrVal));
            bool matched = false;
            for (const auto& function : functions)
                if (EqualNativeUsbNcmId(instance, function.InstanceId)) matched = true;
            if (!matched) continue;
            hr = object->Get(L"GUID", 0, &guid.Value, nullptr, nullptr);
            if (FAILED(hr)) return hr;
            if (guid.Value.vt != VT_BSTR || !guid.Value.bstrVal) return E_UNEXPECTED;
            NativeUsbNcmAdapterRow row{};
            row.PnpInstanceId = instance;
            hr = CLSIDFromString(guid.Value.bstrVal, &row.InterfaceGuid);
            if (FAILED(hr)) return hr;
            const DWORD state = ReadNativeUsbNcmAdapterIpState(row);
            if (state != ERROR_SUCCESS && state != ERROR_NOT_READY && state != ERROR_NOT_FOUND)
                return HRESULT_FROM_WIN32(state);
            rows.push_back(std::move(row));
        }
        return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
    }

    // Selection only: the caller must obtain and recheck these inventories on
    // the current attachment. This is not descriptor ownership or peer proof.
    inline DWORD SelectNativeUsbNcmNetworkAttachment(
        const std::wstring& selectedParent, bool inventoryComplete,
        const std::vector<NativeUsbNcmFunctionRow>& functions,
        const std::vector<NativeUsbNcmAdapterRow>& adapters,
        NativeUsbNcmNetworkAttachment& output)
    {
        output = {};
        if (selectedParent.empty()) return ERROR_INVALID_PARAMETER;
        if (!inventoryComplete) return ERROR_NOT_READY;
        const NativeUsbNcmFunctionRow* function = nullptr;
        for (const auto& row : functions)
        {
            if (!row.Present || !row.UsbNcmService ||
                !EqualNativeUsbNcmId(row.ParentId, selectedParent)) continue;
            // Unknown health on this parent prevents unique healthy selection.
            if (!row.ProblemKnown || row.InstanceId.empty()) return ERROR_INVALID_DATA;
            if (row.Problem != 0) continue;
            if (row.ControlInterface != 2 && row.ControlInterface != 4)
                return ERROR_INVALID_DATA;
            if (function) return ERROR_DUP_NAME;
            function = &row;
        }
        if (!function) return ERROR_NOT_FOUND;
        const NativeUsbNcmAdapterRow* adapter = nullptr;
        for (const auto& row : adapters)
        {
            if (!EqualNativeUsbNcmId(row.PnpInstanceId, function->InstanceId)) continue;
            if (adapter) return ERROR_DUP_NAME;
            adapter = &row;
        }
        if (!adapter) return ERROR_NOT_FOUND;
        if (!adapter->Connected || !adapter->InterfaceIndex ||
            !adapter->ScopedLinkLocalAddressCount ||
            IsEqualGUID(adapter->InterfaceGuid, GUID{})) return ERROR_NOT_READY;
        NativeUsbNcmNetworkAttachment selected{};
        selected.ParentId = selectedParent;
        selected.FunctionId = function->InstanceId;
        selected.InterfaceGuid = adapter->InterfaceGuid;
        selected.InterfaceIndex = adapter->InterfaceIndex;
        selected.ControlInterface = function->ControlInterface;
        output = std::move(selected);
        return ERROR_SUCCESS;
    }

    inline bool SameNativeUsbNcmNetworkAttachment(
        const NativeUsbNcmNetworkAttachment& left,
        const NativeUsbNcmNetworkAttachment& right) noexcept
    {
        return EqualNativeUsbNcmId(left.ParentId, right.ParentId) &&
            EqualNativeUsbNcmId(left.FunctionId, right.FunctionId) &&
            !IsEqualGUID(left.InterfaceGuid, GUID{}) &&
            IsEqualGUID(left.InterfaceGuid, right.InterfaceGuid) &&
            left.InterfaceIndex != 0 && left.InterfaceIndex == right.InterfaceIndex &&
            left.ControlInterface == right.ControlInterface;
    }

    // This brackets a read-only observation, not the lifetime of a later
    // socket. The attachment owner must repeat it at protocol boundaries and
    // cancel its sockets on removal; physical continuity is not inferred.
    inline HRESULT ReadNativeUsbNcmNetworkAttachment(
        const std::wstring& selectedParent,
        NativeUsbNcmNetworkAttachment& output,
        const wchar_t** stage = nullptr)
    {
        output = {};
        auto read = [&](NativeUsbNcmNetworkAttachment& selected) -> HRESULT
        {
            if (stage) *stage = L"parent_validation";
            DEVINST parent = 0;
            std::wstring parentId = selectedParent;
            if (parentId.empty()) return E_INVALIDARG;
            if (CM_Locate_DevNodeW(&parent, parentId.data(), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS)
                return HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
            ULONG status = 0, problem = 0;
            if (CM_Get_DevNode_Status(&status, &problem, parent, 0) != CR_SUCCESS || problem != 0)
                return HRESULT_FROM_WIN32(ERROR_NOT_READY);
            std::vector<NativeUsbNcmFunctionRow> functions;
            if (stage) *stage = L"function_inventory";
            DWORD error = ReadNativeUsbNcmFunctionRows(selectedParent, functions);
            if (error != ERROR_SUCCESS) return HRESULT_FROM_WIN32(error);
            std::vector<NativeUsbNcmAdapterRow> adapters;
            if (stage) *stage = L"adapter_inventory";
            HRESULT hr = ReadNativeUsbNcmAdapterRows(functions, adapters);
            if (FAILED(hr)) return hr;
            if (stage) *stage = L"adapter_selection";
            error = SelectNativeUsbNcmNetworkAttachment(selectedParent, true,
                functions, adapters, selected);
            return HRESULT_FROM_WIN32(error);
        };
        NativeUsbNcmNetworkAttachment before{}, after{};
        HRESULT hr = read(before);
        if (FAILED(hr)) return hr;
        hr = read(after);
        if (FAILED(hr)) return hr;
        if (stage) *stage = L"attachment_recheck";
        if (!SameNativeUsbNcmNetworkAttachment(before, after))
            return HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
        output = std::move(after);
        if (stage) *stage = L"ready";
        return S_OK;
    }
}
