#pragma once

#include <Windows.h>

#include <cstdint>
#include <limits>

namespace OpenSidecar
{
    // Resolve the source rectangle for one native Sidecar input target.
    // Display discovery/uniqueness is handled by the caller; this shared
    // check rejects modes whose geometry the current input sink cannot map.
    inline bool BuildNativeSidecarInputTargetBounds(
        LONG x,
        LONG y,
        DWORD width,
        DWORD height,
        DWORD orientation,
        RECT& target,
        DWORD& error) noexcept
    {
        target = {};
        error = ERROR_SUCCESS;
        if (orientation != DMDO_DEFAULT || width < 2 || height < 2 ||
            width > static_cast<DWORD>(std::numeric_limits<LONG>::max()) ||
            height > static_cast<DWORD>(std::numeric_limits<LONG>::max()))
        {
            error = ERROR_NOT_SUPPORTED;
            return false;
        }

        const int64_t right = static_cast<int64_t>(x) + width;
        const int64_t bottom = static_cast<int64_t>(y) + height;
        if (right > std::numeric_limits<LONG>::max() ||
            right < std::numeric_limits<LONG>::min() ||
            bottom > std::numeric_limits<LONG>::max() ||
            bottom < std::numeric_limits<LONG>::min())
        {
            error = ERROR_ARITHMETIC_OVERFLOW;
            return false;
        }

        target = { x, y, static_cast<LONG>(right), static_cast<LONG>(bottom) };
        return true;
    }
}
