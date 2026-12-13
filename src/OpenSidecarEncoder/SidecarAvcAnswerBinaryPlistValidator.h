#pragma once

#include "SidecarAvcOfferBinaryPlistValidator.h"

namespace OpenSidecar
{
    struct SidecarAvcAnswerBinaryPlistView final
    {
        const uint8_t* MediaBlob = nullptr;
        size_t MediaBlobSize = 0;
        const uint8_t* AdditionalData = nullptr;
        size_t AdditionalDataSize = 0;

        void Clear() noexcept { *this = {}; }
    };

    // Validates only the envelope established for the iPad's mode-1 answer:
    // a two-entry binary-plist dictionary containing the known media-blob key
    // and one additional string-keyed Data value. The exact private spelling
    // of the additional endpoint-info key and both opaque payloads remain
    // intentionally uninterpreted.
    inline HRESULT ValidateSidecarAvcAnswerBinaryPlist(
        const uint8_t* bytes, size_t size,
        SidecarAvcAnswerBinaryPlistView& result) noexcept
    {
        using namespace SidecarAvcOfferBinaryPlistDetails;
        result.Clear();
        constexpr size_t TrailerSize = 32;
        constexpr size_t AnswerObjectCount = 5;
        constexpr std::string_view MediaKey = "avcMediaStreamNegotiatorMediaBlob";

        if (!bytes || size < 8 + TrailerSize || size > MaximumPlistBytes ||
            bytes[0] != 'b' || bytes[1] != 'p' || bytes[2] != 'l' ||
            bytes[3] != 'i' || bytes[4] != 's' || bytes[5] != 't' ||
            bytes[6] != '0' || bytes[7] != '0')
            return E_INVALIDARG;

        const size_t trailer = size - TrailerSize;
        const size_t offsetWidth = bytes[trailer + 6];
        const size_t referenceWidth = bytes[trailer + 7];
        if (offsetWidth == 0 || offsetWidth > 8 || referenceWidth == 0 ||
            referenceWidth > 8)
            return E_INVALIDARG;

        size_t cursor = trailer + 8;
        uint64_t objectCount = 0, topObject = 0, offsetTable = 0;
        if (!ReadBigEndian(bytes, size, cursor, 8, objectCount) ||
            !ReadBigEndian(bytes, size, cursor, 8, topObject) ||
            !ReadBigEndian(bytes, size, cursor, 8, offsetTable) ||
            objectCount != AnswerObjectCount || topObject != 0 || offsetTable < 8 ||
            offsetTable > trailer ||
            AnswerObjectCount > (trailer - static_cast<size_t>(offsetTable)) / offsetWidth ||
            static_cast<size_t>(offsetTable) + AnswerObjectCount * offsetWidth != trailer)
            return E_INVALIDARG;

        std::array<Object, AnswerObjectCount> objects{};
        cursor = static_cast<size_t>(offsetTable);
        for (size_t i = 0; i < AnswerObjectCount; ++i)
        {
            uint64_t offset = 0;
            if (!ReadBigEndian(bytes, trailer, cursor, offsetWidth, offset) ||
                offset < 8 || offset >= offsetTable)
                return E_INVALIDARG;
            for (size_t j = 0; j < i; ++j)
                if (objects[j].Begin == static_cast<size_t>(offset)) return E_INVALIDARG;
            objects[i].Begin = static_cast<size_t>(offset);
        }

        for (size_t i = 0; i < AnswerObjectCount; ++i)
        {
            size_t end = static_cast<size_t>(offsetTable);
            for (size_t j = 0; j < AnswerObjectCount; ++j)
                if (objects[j].Begin > objects[i].Begin && objects[j].Begin < end)
                    end = objects[j].Begin;
            objects[i].End = end;
        }
        std::array<size_t, AnswerObjectCount> order{};
        for (size_t i = 0; i < AnswerObjectCount; ++i) order[i] = i;
        for (size_t i = 0; i < AnswerObjectCount; ++i)
            for (size_t j = i + 1; j < AnswerObjectCount; ++j)
                if (objects[order[j]].Begin < objects[order[i]].Begin)
                {
                    const size_t tmp = order[i]; order[i] = order[j]; order[j] = tmp;
                }
        size_t expectedBegin = 8;
        for (const size_t index : order)
        {
            if (objects[index].Begin != expectedBegin || objects[index].End <= expectedBegin)
                return E_INVALIDARG;
            expectedBegin = objects[index].End;
        }
        if (expectedBegin != offsetTable || objects[0].Begin != 8 ||
            bytes[objects[0].Begin] != 0xd2)
            return E_INVALIDARG;

        std::array<uint64_t, 4> refs{};
        std::array<bool, AnswerObjectCount> seen{};
        seen[0] = true;
        cursor = objects[0].Begin + 1;
        for (auto& ref : refs)
        {
            if (!ReadBigEndian(bytes, objects[0].End, cursor, referenceWidth, ref) ||
                ref == 0 || ref >= AnswerObjectCount || seen[static_cast<size_t>(ref)])
                return E_INVALIDARG;
            seen[static_cast<size_t>(ref)] = true;
        }
        if (cursor != objects[0].End) return E_INVALIDARG;
        for (const bool wasSeen : seen) if (!wasSeen) return E_INVALIDARG;

        bool gotMedia = false, gotAdditional = false;
        std::string_view additionalKey{};
        SidecarAvcAnswerBinaryPlistView parsed{};
        for (size_t pair = 0; pair < 2; ++pair)
        {
            const size_t keyIndex = static_cast<size_t>(refs[pair]);
            const size_t valueIndex = static_cast<size_t>(refs[pair + 2]);
            std::string_view key;
            size_t keyEnd = 0;
            if (!ParseString(bytes, objects[keyIndex].End, objects[keyIndex].Begin,
                key, keyEnd) || keyEnd != objects[keyIndex].End || key.empty() ||
                key.find('\0') != std::string_view::npos)
                return E_INVALIDARG;

            const uint8_t* data = nullptr;
            size_t dataSize = 0, valueEnd = 0;
            if (!ParseData(bytes, objects[valueIndex].End, objects[valueIndex].Begin,
                data, dataSize, valueEnd) || valueEnd != objects[valueIndex].End ||
                dataSize == 0 || dataSize > MaximumPayloadBytes)
                return E_INVALIDARG;

            if (key == MediaKey)
            {
                if (gotMedia) return E_INVALIDARG;
                parsed.MediaBlob = data;
                parsed.MediaBlobSize = dataSize;
                gotMedia = true;
            }
            else
            {
                if (gotAdditional || key == MediaKey) return E_INVALIDARG;
                additionalKey = key;
                parsed.AdditionalData = data;
                parsed.AdditionalDataSize = dataSize;
                gotAdditional = true;
            }
        }
        if (!gotMedia || !gotAdditional || additionalKey == MediaKey ||
            parsed.MediaBlobSize > MaximumPayloadBytes - parsed.AdditionalDataSize)
            return E_INVALIDARG;
        result = parsed;
        return S_OK;
    }
}
