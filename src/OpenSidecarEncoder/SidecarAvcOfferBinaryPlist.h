#pragma once

#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <new>
#include <string_view>
#include <vector>

#include "AvConferenceMode1Protobuf.h"
#include "ZlibStoredDeflate.h"

namespace OpenSidecar
{
    // Builds only the exact macOS 14.8.9 Sidecar mode-1 AVC offer envelope.
    // The compressed media blob, AVC CallID, and serialized local endpoint
    // info are independent caller-owned inputs; in particular, CallID is not
    // inferred from the SidecarCore request UUID or transfer ID.
    inline HRESULT BuildSidecarAvcOfferBinaryPlist(
        const uint8_t* compressedMediaBlob, size_t compressedMediaBlobSize,
        std::string_view avcCallId,
        const uint8_t* endpointInfo, size_t endpointInfoSize,
        std::vector<uint8_t>& output) noexcept
    {
        constexpr size_t maximumPayloadSize = 64u * 1024u * 1024u;
        constexpr size_t maximumPlistSize = maximumPayloadSize + 4096u;
        constexpr uint64_t objectCount = 9;
        constexpr std::string_view mediaBlobKey = "avcMediaStreamNegotiatorMediaBlob";
        constexpr std::string_view modeKey = "avcMediaStreamNegotiatorMode";
        constexpr std::string_view callIdKey = "avcMediaStreamOptionCallID";
        constexpr std::string_view endpointInfoKey = "avcMediaStreamOptionRemoteEndpointInfo";

        output.clear();
        if (!compressedMediaBlob || compressedMediaBlobSize == 0 ||
            compressedMediaBlobSize > maximumPayloadSize ||
            !endpointInfo || endpointInfoSize == 0 || endpointInfoSize > maximumPayloadSize ||
            compressedMediaBlobSize > maximumPayloadSize - endpointInfoSize ||
            avcCallId.size() != 36)
        {
            return E_INVALIDARG;
        }

        for (size_t i = 0; i < avcCallId.size(); ++i)
        {
            const bool hyphenPosition = i == 8 || i == 13 || i == 18 || i == 23;
            const char value = avcCallId[i];
            const bool hex = (value >= '0' && value <= '9') ||
                (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F');
            if (hyphenPosition ? value != '-' : !hex) return E_INVALIDARG;
        }

        try
        {
            std::vector<uint8_t> objects;
            std::vector<uint64_t> offsets;
            objects.reserve(compressedMediaBlobSize + endpointInfoSize + 256u);
            offsets.reserve(static_cast<size_t>(objectCount));

            // Binary plist object zero: dictionary with four key/value pairs.
            offsets.push_back(8); // The bplist00 header is eight bytes.
            objects.push_back(0xD4);
            // Key references, followed by value references, as required by
            // the binary-plist dictionary object representation.
            const uint8_t dictionaryReferences[] = { 1, 3, 5, 7, 2, 4, 6, 8 };
            objects.insert(objects.end(), std::begin(dictionaryReferences),
                std::end(dictionaryReferences));

            const auto appendBigEndian = [](std::vector<uint8_t>& bytes,
                uint64_t value, uint8_t width)
            {
                for (int shift = static_cast<int>(width) * 8 - 8; shift >= 0; shift -= 8)
                {
                    bytes.push_back(static_cast<uint8_t>(value >> shift));
                }
            };

            const auto integerWidth = [](uint64_t value) -> uint8_t
            {
                if (value <= 0xFF) return 1;
                if (value <= 0xFFFF) return 2;
                if (value <= 0xFFFFFFFFULL) return 4;
                return 8;
            };

            const auto appendLength = [&](uint8_t marker, uint64_t length)
            {
                if (length < 15)
                {
                    objects.push_back(static_cast<uint8_t>(marker | length));
                    return;
                }

                objects.push_back(static_cast<uint8_t>(marker | 0x0F));
                const uint8_t width = integerWidth(length);
                uint8_t exponent = 0;
                for (uint8_t n = width; n > 1; n >>= 1) ++exponent;
                objects.push_back(static_cast<uint8_t>(0x10 | exponent));
                appendBigEndian(objects, length, width);
            };

            const auto appendString = [&](std::string_view value)
            {
                for (const unsigned char ch : value)
                {
                    if (ch > 0x7F) return false;
                }
                appendLength(0x50, value.size()); // ASCII string object.
                objects.insert(objects.end(), value.begin(), value.end());
                return true;
            };

            const auto appendObject = [&](auto&& append)
            {
                offsets.push_back(static_cast<uint64_t>(8u + objects.size()));
                return append();
            };

            if (!appendObject([&] { return appendString(mediaBlobKey); })) return E_INVALIDARG;
            if (!appendObject([&]
                {
                    appendLength(0x40, compressedMediaBlobSize);
                    objects.insert(objects.end(), compressedMediaBlob,
                        compressedMediaBlob + compressedMediaBlobSize);
                    return true;
                })) return E_FAIL;
            if (!appendObject([&] { return appendString(modeKey); })) return E_INVALIDARG;
            if (!appendObject([&]
                {
                    objects.push_back(0x10); // One-byte integer object.
                    objects.push_back(0x01); // Sidecar mode 1.
                    return true;
                })) return E_FAIL;
            if (!appendObject([&] { return appendString(callIdKey); })) return E_INVALIDARG;
            if (!appendObject([&] { return appendString(avcCallId); })) return E_INVALIDARG;
            if (!appendObject([&] { return appendString(endpointInfoKey); })) return E_INVALIDARG;
            if (!appendObject([&]
                {
                    appendLength(0x40, endpointInfoSize);
                    objects.insert(objects.end(), endpointInfo,
                        endpointInfo + endpointInfoSize);
                    return true;
                })) return E_FAIL;

            if (offsets.size() != objectCount || objects.size() > maximumPlistSize - 40u)
            {
                return HRESULT_FROM_WIN32(ERROR_FILE_TOO_LARGE);
            }

            uint64_t largestOffset = 0;
            for (const uint64_t offset : offsets)
            {
                if (offset >= 8u + objects.size()) return E_FAIL;
                if (offset > largestOffset) largestOffset = offset;
            }
            const uint8_t offsetWidth = integerWidth(largestOffset);
            const uint64_t offsetTablePosition = 8u + objects.size();

            output.reserve(static_cast<size_t>(offsetTablePosition) +
                offsets.size() * offsetWidth + 32u);
            const uint8_t header[] = { 'b', 'p', 'l', 'i', 's', 't', '0', '0' };
            output.insert(output.end(), std::begin(header), std::end(header));
            output.insert(output.end(), objects.begin(), objects.end());
            for (const uint64_t offset : offsets)
            {
                appendBigEndian(output, offset, offsetWidth);
            }

            output.insert(output.end(), 6, 0); // Binary plist trailer reserved bytes.
            output.push_back(offsetWidth);
            output.push_back(1); // One-byte object references.
            appendBigEndian(output, objectCount, 8);
            appendBigEndian(output, 0, 8); // Top object is the dictionary.
            appendBigEndian(output, offsetTablePosition, 8);

            if (output.size() > maximumPlistSize) { output.clear(); return HRESULT_FROM_WIN32(ERROR_FILE_TOO_LARGE); }
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            output.clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            output.clear();
            return E_FAIL;
        }
    }

    // Compose the traced mode-1 protobuf -> zlib media blob -> binary plist
    // path. Every media field, CallID, and endpoint-info byte remains an
    // explicit caller input; this helper supplies no runtime defaults.
    inline HRESULT BuildSidecarAvcOfferBinaryPlistFromMode1Values(
        const AvConferenceMode1::MediaNegotiationBlob& mediaValues,
        std::string_view avcCallId,
        const uint8_t* endpointInfo, size_t endpointInfoSize,
        std::vector<uint8_t>& output) noexcept
    {
        output.clear();
        std::vector<uint8_t> protobuf;
        std::vector<uint8_t> compressed;
        if (!AvConferenceMode1::Serialize(mediaValues, protobuf) ||
            !CompressZlibStoredBlocks(protobuf.data(), protobuf.size(), compressed))
        {
            return E_FAIL;
        }
        return BuildSidecarAvcOfferBinaryPlist(compressed.data(), compressed.size(),
            avcCallId, endpointInfo, endpointInfoSize, output);
    }
}
