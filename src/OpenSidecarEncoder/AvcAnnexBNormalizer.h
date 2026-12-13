#pragma once

#include <Windows.h>
#include <mferror.h>

#include <cstddef>
#include <cstdint>
#include <new>
#include <vector>

namespace OpenSidecar::AvcBitstream
{
    inline size_t StartCodeLengthAt(const uint8_t* data, size_t size,
        size_t offset) noexcept
    {
        if (!data || offset > size) return 0;
        const size_t remaining = size - offset;
        if (remaining >= 4 && data[offset] == 0 && data[offset + 1] == 0 &&
            data[offset + 2] == 0 && data[offset + 3] == 1) return 4;
        if (remaining >= 3 && data[offset] == 0 && data[offset + 1] == 0 &&
            data[offset + 2] == 1) return 3;
        return 0;
    }

    inline bool HasAnnexBStartCode(const uint8_t* data, size_t size) noexcept
    {
        return StartCodeLengthAt(data, size, 0) != 0;
    }

    // Convert every NAL in an Annex-B access unit to a four-byte start code.
    // This is the canonical form required by the native sender queue and IPC.
    inline HRESULT NormalizeAnnexBAccessUnit(const uint8_t* data, size_t size,
        size_t limit, std::vector<uint8_t>& output)
    {
        output.clear();
        if (!data || size == 0 || size > limit || !HasAnnexBStartCode(data, size))
            return E_INVALIDARG;

        std::vector<uint8_t> normalized;
        size_t offset = 0;
        while (offset < size)
        {
            const size_t prefixSize = StartCodeLengthAt(data, size, offset);
            if (prefixSize == 0) return E_INVALIDARG;
            const size_t nalStart = offset + prefixSize;
            size_t nalEnd = nalStart;
            while (nalEnd < size && StartCodeLengthAt(data, size, nalEnd) == 0)
                ++nalEnd;
            if (nalEnd == nalStart) return E_INVALIDARG;

            const size_t nalSize = nalEnd - nalStart;
            if (normalized.size() > limit || sizeof(uint32_t) > limit - normalized.size() ||
                nalSize > limit - normalized.size() - sizeof(uint32_t))
                return MF_E_BUFFERTOOSMALL;
            try
            {
                normalized.insert(normalized.end(), { 0, 0, 0, 1 });
                normalized.insert(normalized.end(), data + nalStart, data + nalEnd);
            }
            catch (const std::bad_alloc&)
            {
                return E_OUTOFMEMORY;
            }
            offset = nalEnd;
        }

        if (normalized.empty()) return E_INVALIDARG;
        output = std::move(normalized);
        return S_OK;
    }
}
