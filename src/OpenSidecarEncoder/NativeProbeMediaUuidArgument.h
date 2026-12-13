#pragma once

#include <cstddef>
#include <cwchar>

namespace OpenSidecar
{
    // The native probe accepts a CLI-supplied media UUID only behind this
    // diagnostic marker. The value remains unverified: this parser makes no
    // claim that it belongs to the authenticated peer or current session.
    inline const wchar_t* GetDiagnosticUnverifiedMediaUuidArgument(
        const wchar_t* argument) noexcept
    {
        constexpr wchar_t prefix[] = L"--diagnostic-unverified-media-uuid=";
        constexpr std::size_t prefixLength = (sizeof(prefix) / sizeof(prefix[0])) - 1;
        if (!argument || std::wcsncmp(argument, prefix, prefixLength) != 0 ||
            argument[prefixLength] == L'\0')
        {
            return nullptr;
        }
        return argument + prefixLength;
    }
}
