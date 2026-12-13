#pragma once
#include <stddef.h>

namespace OpenSidecar::UsbModeFilter {
constexpr wchar_t AsciiUpper(wchar_t value) noexcept {
    return value >= L'a' && value <= L'z' ? static_cast<wchar_t>(value - L'a' + L'A') : value;
}

// DevicePropertyHardwareID, not compatible IDs or instance paths. A parent
// match must not also accept a function ID ending in &MI_nn.
constexpr bool IsExactParentId(const wchar_t* id, size_t count) noexcept {
    constexpr wchar_t prefix[] = L"USB\\VID_05AC&PID_12AB";
    constexpr size_t length = sizeof(prefix) / sizeof(prefix[0]) - 1;
    if (!id || count < length) return false;
    for (size_t i=0; i<length; ++i) if (AsciiUpper(id[i]) != prefix[i]) return false;
    if (count == length) return true;
    constexpr wchar_t revision[] = L"&REV_";
    if (count != length + 9) return false;
    for (size_t i=0; i<5; ++i) if (AsciiUpper(id[length+i]) != revision[i]) return false;
    for (size_t i=length+5; i<count; ++i) {
        const auto c=AsciiUpper(id[i]);
        if (!((c>=L'0' && c<=L'9') || (c>=L'A' && c<=L'F'))) return false;
    }
    return true;
}

constexpr bool IsExactParentMultiSz(const wchar_t* ids, size_t characters) noexcept {
    if (!ids || characters < 2 || characters > 512) return false;
    size_t offset=0;
    bool seen=false;
    while (offset<characters) {
        if (ids[offset]==L'\0') {
            if (!seen) return false;
            for (;offset<characters;++offset) if (ids[offset]!=L'\0') return false;
            return true;
        }
        const size_t start=offset;
        while (offset<characters && ids[offset]!=L'\0') ++offset;
        if (offset==characters || !IsExactParentId(ids+start,offset-start)) return false;
        seen=true;
        ++offset;
    }
    return false;
}
}
