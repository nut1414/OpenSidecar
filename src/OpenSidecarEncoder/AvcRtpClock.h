#pragma once

#include <windows.h>
#include <cstdint>
#include <limits>

namespace OpenSidecar
{
    inline HRESULT ConvertAvcRtpTimestampToHns(
        uint32_t originTimestamp,
        uint32_t timestamp,
        LONGLONG& timeHns)
    {
        constexpr uint64_t ClockRate = 90000;
        constexpr uint64_t HnsPerSecond = 10000000;
        timeHns = 0;

        // RFC 6184 uses a 90 kHz clock. Unsigned subtraction accounts for
        // RTP's 32-bit wrap; callers should rebase at least once per wrap.
        const uint32_t elapsedTicks = timestamp - originTimestamp;
        const uint64_t elapsedHns = static_cast<uint64_t>(elapsedTicks) *
            HnsPerSecond / ClockRate;
        if (elapsedHns > static_cast<uint64_t>(
                (std::numeric_limits<LONGLONG>::max)()))
            return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);

        timeHns = static_cast<LONGLONG>(elapsedHns);
        return S_OK;
    }
}
