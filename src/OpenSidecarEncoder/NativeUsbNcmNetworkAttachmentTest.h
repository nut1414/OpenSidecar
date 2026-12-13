#pragma once
#include "NativeUsbNcmNetworkAttachment.h"

namespace OpenSidecar
{
    inline bool TestNativeUsbNcmNetworkAttachmentSelection()
    {
        NativeUsbNcmFunctionRow function{};
        function.ParentId = L"fixture-parent";
        function.InstanceId = L"fixture-function";
        function.Present = function.UsbNcmService = function.ProblemKnown = true;
        function.ControlInterface = 2;
        NativeUsbNcmAdapterRow adapter{};
        adapter.PnpInstanceId = function.InstanceId;
        adapter.InterfaceGuid.Data1 = 1;
        adapter.InterfaceIndex = 6;
        adapter.Connected = true;
        adapter.ScopedLinkLocalAddressCount = 1;
        NativeUsbNcmNetworkAttachment selected{};
        auto select = [&](bool complete, const auto& functions, const auto& adapters)
        { return SelectNativeUsbNcmNetworkAttachment(L"fixture-parent", complete,
            functions, adapters, selected); };
        std::vector<NativeUsbNcmFunctionRow> functions{ function };
        std::vector<NativeUsbNcmAdapterRow> adapters{ adapter };
        if (select(true, functions, adapters) != ERROR_SUCCESS ||
            selected.InterfaceIndex != 6 || selected.ControlInterface != 2) return false;
        if (select(false, functions, adapters) != ERROR_NOT_READY ||
            !selected.ParentId.empty()) return false;
        adapters.push_back(adapter);
        if (select(true, functions, adapters) != ERROR_DUP_NAME) return false;
        adapters.pop_back();
        functions[0].ParentId = L"different-parent";
        if (select(true, functions, adapters) != ERROR_NOT_FOUND) return false;
        functions[0] = function;
        functions[0].ProblemKnown = false;
        if (select(true, functions, adapters) != ERROR_INVALID_DATA) return false;
        functions[0] = function;
        functions.push_back(function);
        if (select(true, functions, adapters) != ERROR_DUP_NAME) return false;
        functions[1].Problem = 10;
        if (select(true, functions, adapters) != ERROR_SUCCESS) return false;
        adapters[0].ScopedLinkLocalAddressCount = 0;
        if (select(true, functions, adapters) != ERROR_NOT_READY) return false;
        adapters[0] = adapter;
        adapters[0].PnpInstanceId = L"different-function";
        return select(true, functions, adapters) == ERROR_NOT_FOUND &&
            selected.FunctionId.empty();
    }
}
