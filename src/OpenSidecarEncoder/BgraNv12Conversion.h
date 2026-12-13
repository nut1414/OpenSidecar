#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace OpenSidecar
{
    inline HRESULT ConvertBgraToNv12(
        const uint8_t* bgra,
        size_t bgraStride,
        uint32_t width,
        uint32_t height,
        uint8_t* nv12,
        size_t nv12Size) noexcept
    {
        if (!bgra || !nv12 || width < 2 || height < 2 ||
            (width & 1) != 0 || (height & 1) != 0 ||
            width > (std::numeric_limits<size_t>::max)() / 4 ||
            bgraStride < static_cast<size_t>(width) * 4 ||
            height > (std::numeric_limits<size_t>::max)() / width ||
            height > (std::numeric_limits<size_t>::max)() / bgraStride)
            return E_INVALIDARG;

        const size_t ySize = static_cast<size_t>(width) * height;
        if (ySize > (std::numeric_limits<size_t>::max)() - ySize / 2 ||
            nv12Size < ySize + ySize / 2)
            return E_INVALIDARG;

        const auto clamp = [](int value) noexcept -> uint8_t {
            return static_cast<uint8_t>((value < 0) ? 0 : (value > 255) ? 255 : value);
        };
        uint8_t* yPlane = nv12;
        for (uint32_t y = 0; y < height; y += 2)
        {
            const auto* top = bgra + static_cast<size_t>(y) * bgraStride;
            const auto* bottom = top + bgraStride;
            for (uint32_t x = 0; x < width; x += 2)
            {
                const uint8_t* p00 = top + static_cast<size_t>(x) * 4;
                const uint8_t* p01 = p00 + 4;
                const uint8_t* p10 = bottom + static_cast<size_t>(x) * 4;
                const uint8_t* p11 = p10 + 4;
                const uint8_t* pixels[] = { p00, p01, p10, p11 };
                int redSum = 0, greenSum = 0, blueSum = 0;
                for (size_t i = 0; i < 4; ++i)
                {
                    const int blue = pixels[i][0];
                    const int green = pixels[i][1];
                    const int red = pixels[i][2];
                    redSum += red;
                    greenSum += green;
                    blueSum += blue;
                    const int yValue = ((47 * red + 157 * green + 16 * blue + 128) >> 8) + 16;
                    yPlane[static_cast<size_t>(y + (i / 2)) * width + x + (i % 2)] = clamp(yValue);
                }

                const int red = (redSum + 2) / 4;
                const int green = (greenSum + 2) / 4;
                const int blue = (blueSum + 2) / 4;
                const int uValue = ((-26 * red - 87 * green + 112 * blue + 128) >> 8) + 128;
                const int vValue = ((112 * red - 102 * green - 10 * blue + 128) >> 8) + 128;
                const size_t uvOffset = ySize + static_cast<size_t>(y / 2) * width + x;
                nv12[uvOffset] = clamp(uValue);
                nv12[uvOffset + 1] = clamp(vValue);
            }
        }
        return S_OK;
    }
}
