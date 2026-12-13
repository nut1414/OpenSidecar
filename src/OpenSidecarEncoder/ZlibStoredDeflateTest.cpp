#include "ZlibStoredDeflate.h"

#include <array>
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <vector>

namespace OpenSidecar
{
    bool RunZlibStoredDeflateTests()
    {
        std::vector<uint8_t> compressed;
        constexpr std::array<uint8_t, 5> hello = { 'h', 'e', 'l', 'l', 'o' };
        constexpr std::array<uint8_t, 16> expectedHello = {
            0x78, 0x01, 0x01, 0x05, 0x00, 0xfa, 0xff,
            'h', 'e', 'l', 'l', 'o', 0x06, 0x2c, 0x02, 0x15 };
        if (!CompressZlibStoredBlocks(hello.data(), hello.size(), compressed) ||
            compressed.size() != expectedHello.size() ||
            !std::equal(compressed.begin(), compressed.end(), expectedHello.begin()))
        {
            std::cerr << "zlib stored-block known-answer mismatch\n";
            return false;
        }

        constexpr std::array<uint8_t, 11> expectedEmpty = {
            0x78, 0x01, 0x01, 0x00, 0x00, 0xff, 0xff,
            0x00, 0x00, 0x00, 0x01 };
        if (!CompressZlibStoredBlocks(nullptr, 0, compressed) ||
            compressed.size() != expectedEmpty.size() ||
            !std::equal(compressed.begin(), compressed.end(), expectedEmpty.begin()))
        {
            std::cerr << "zlib stored-block empty-input mismatch\n";
            return false;
        }

        // Exercise both sides of the DEFLATE stored-block 16-bit length limit.
        std::vector<uint8_t> boundary(65536u, static_cast<uint8_t>('A'));
        if (!CompressZlibStoredBlocks(boundary.data(), boundary.size(), compressed) ||
            compressed.size() != 65552u || compressed[0] != 0x78 || compressed[1] != 0x01 ||
            compressed[2] != 0x00 || compressed[3] != 0xff || compressed[4] != 0xff ||
            compressed[5] != 0x00 || compressed[6] != 0x00 ||
            compressed[65542] != 0x01 || compressed[65543] != 0x01 ||
            compressed[65544] != 0x00 || compressed[65545] != 0xfe ||
            compressed[65546] != 0xff || compressed[65547] != 'A' ||
            compressed[65548] != 0x1e || compressed[65549] != 0x87 ||
            compressed[65550] != 0x03 || compressed[65551] != 0xd0)
        {
            std::cerr << "zlib stored-block 65535-byte boundary mismatch\n";
            return false;
        }

        if (CompressZlibStoredBlocks(nullptr, 1, compressed) || !compressed.empty())
        {
            std::cerr << "zlib stored-block invalid-input handling mismatch\n";
            return false;
        }

        // Reject an input whose valid zlib framing would exceed the binary
        // plist media-payload limit. The pointer must not be dereferenced.
        compressed.push_back(0xAA);
        const auto* oversized = reinterpret_cast<const uint8_t*>(1);
        if (CompressZlibStoredBlocks(oversized, 64u * 1024u * 1024u, compressed) ||
            !compressed.empty())
        {
            std::cerr << "zlib stored-block payload-limit handling mismatch\n";
            return false;
        }
        return true;
    }
}
