#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <vector>

namespace OpenSidecar
{
    // Emit a standards-compliant zlib stream using DEFLATE stored blocks.
    // This keeps the wire format dependency-free and exact; it does not try to
    // reduce payload size. Callers must still supply captured/runtime values.
    inline bool CompressZlibStoredBlocks(const uint8_t* input, size_t inputSize,
        std::vector<uint8_t>& output) noexcept
    {
        constexpr size_t maxCompressedSize = 64u * 1024u * 1024u;
        constexpr uint32_t adlerModulus = 65521u;
        constexpr size_t maxBlockSize = 65535u;

        output.clear();
        if (!input && inputSize != 0) return false;

        const size_t blockCount = inputSize == 0 ? 1u :
            (inputSize / maxBlockSize) + ((inputSize % maxBlockSize) != 0 ? 1u : 0u);
        if (blockCount > (std::numeric_limits<size_t>::max() - 6u) / 5u)
            return false;
        const size_t overhead = blockCount * 5u + 6u;
        // The binary-plist envelope accepts at most 64 MiB for this payload.
        // Enforce that limit before reserving or reading caller memory.
        if (overhead > maxCompressedSize || inputSize > maxCompressedSize - overhead)
            return false;
        if (blockCount > (std::numeric_limits<size_t>::max() - inputSize - 6u) / 5u)
            return false;

        try
        {
            output.reserve(inputSize + blockCount * 5u + 6u);

            // CM=DEFLATE, CINFO=7, FLEVEL=0, FCHECK chosen for a valid header.
            output.push_back(0x78);
            output.push_back(0x01);

            size_t offset = 0;
            do
            {
                const size_t remaining = inputSize - offset;
                const uint16_t blockSize = static_cast<uint16_t>(
                    remaining > maxBlockSize ? maxBlockSize : remaining);
                const bool finalBlock = offset + blockSize == inputSize;

                // BFINAL followed by BTYPE=00; padding bits are zero.
                output.push_back(finalBlock ? 0x01 : 0x00);
                output.push_back(static_cast<uint8_t>(blockSize));
                output.push_back(static_cast<uint8_t>(blockSize >> 8));
                const uint16_t inverseSize = static_cast<uint16_t>(~blockSize);
                output.push_back(static_cast<uint8_t>(inverseSize));
                output.push_back(static_cast<uint8_t>(inverseSize >> 8));
                if (blockSize != 0)
                {
                    output.insert(output.end(), input + offset, input + offset + blockSize);
                }
                offset += blockSize;
            } while (offset < inputSize);

            uint32_t a = 1;
            uint32_t b = 0;
            size_t chunk = 0;
            for (size_t index = 0; index < inputSize; ++index)
            {
                a += input[index];
                b += a;
                if (++chunk == 5552u)
                {
                    a %= adlerModulus;
                    b %= adlerModulus;
                    chunk = 0;
                }
            }
            a %= adlerModulus;
            b %= adlerModulus;
            const uint32_t adler32 = (b << 16) | a;
            output.push_back(static_cast<uint8_t>(adler32 >> 24));
            output.push_back(static_cast<uint8_t>(adler32 >> 16));
            output.push_back(static_cast<uint8_t>(adler32 >> 8));
            output.push_back(static_cast<uint8_t>(adler32));
            return true;
        }
        catch (const std::bad_alloc&)
        {
            output.clear();
            return false;
        }
        catch (...)
        {
            output.clear();
            return false;
        }
    }
}
