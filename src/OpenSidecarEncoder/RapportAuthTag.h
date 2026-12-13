#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace OpenSidecar
{
    namespace Detail
    {
        inline uint64_t RotateLeft64(uint64_t value, unsigned int bits) noexcept
        {
            return (value << bits) | (value >> (64 - bits));
        }

        inline uint64_t LoadLittleEndian64(const uint8_t* bytes) noexcept
        {
            uint64_t value = 0;
            for (unsigned int i = 0; i < 8; ++i)
                value |= static_cast<uint64_t>(bytes[i]) << (i * 8);
            return value;
        }

        inline void SipHash24Round(uint64_t& v0, uint64_t& v1,
            uint64_t& v2, uint64_t& v3) noexcept
        {
            v0 += v1;
            v1 = RotateLeft64(v1, 13);
            v1 ^= v0;
            v0 = RotateLeft64(v0, 32);
            v2 += v3;
            v3 = RotateLeft64(v3, 16);
            v3 ^= v2;
            v0 += v3;
            v3 = RotateLeft64(v3, 21);
            v3 ^= v0;
            v2 += v1;
            v1 = RotateLeft64(v1, 17);
            v1 ^= v2;
            v2 = RotateLeft64(v2, 32);
        }
    }

    // Rapport RPIdentity uses SipHash-2-4 with its 16-byte device IRK.
    inline uint64_t RapportSipHash24(const uint8_t key[16],
        const uint8_t* message, size_t messageSize) noexcept
    {
        if (!key || (!message && messageSize != 0)) return 0;

        const uint64_t key0 = Detail::LoadLittleEndian64(key);
        const uint64_t key1 = Detail::LoadLittleEndian64(key + 8);
        uint64_t v0 = 0x736f6d6570736575ULL ^ key0;
        uint64_t v1 = 0x646f72616e646f6dULL ^ key1;
        uint64_t v2 = 0x6c7967656e657261ULL ^ key0;
        uint64_t v3 = 0x7465646279746573ULL ^ key1;

        size_t offset = 0;
        while (messageSize - offset >= 8)
        {
            const uint64_t block = Detail::LoadLittleEndian64(message + offset);
            v3 ^= block;
            Detail::SipHash24Round(v0, v1, v2, v3);
            Detail::SipHash24Round(v0, v1, v2, v3);
            v0 ^= block;
            offset += 8;
        }

        uint64_t finalBlock = static_cast<uint64_t>(messageSize & 0xff) << 56;
        for (size_t i = 0; i < messageSize - offset; ++i)
            finalBlock |= static_cast<uint64_t>(message[offset + i]) << (i * 8);
        v3 ^= finalBlock;
        Detail::SipHash24Round(v0, v1, v2, v3);
        Detail::SipHash24Round(v0, v1, v2, v3);
        v0 ^= finalBlock;
        v2 ^= 0xff;
        for (unsigned int i = 0; i < 4; ++i)
            Detail::SipHash24Round(v0, v1, v2, v3);
        return v0 ^ v1 ^ v2 ^ v3;
    }

    // RPIdentity type 1 keeps the low six hash bytes in big-endian order.
    inline bool ComputeRapportRpAdTag(const uint8_t deviceIrk[16],
        const uint8_t* rotatingIdentifier, size_t dataSize,
        std::array<uint8_t, 6>& tag) noexcept
    {
        tag = {};
        if (!deviceIrk || (!rotatingIdentifier && dataSize != 0)) return false;
        const uint64_t hash = RapportSipHash24(deviceIrk,
            rotatingIdentifier, dataSize);
        for (size_t i = 0; i < tag.size(); ++i)
            tag[i] = static_cast<uint8_t>(hash >> ((tag.size() - i - 1) * 8));
        return true;
    }
}
