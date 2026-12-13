#pragma once

#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace OpenSidecar
{
    struct SidecarAvcOfferBinaryPlistView final
    {
        const uint8_t* MediaBlob = nullptr;
        size_t MediaBlobSize = 0;
        std::string_view CallId{};
        const uint8_t* EndpointInfo = nullptr;
        size_t EndpointInfoSize = 0;

        void Clear() noexcept { *this = {}; }
    };

    namespace SidecarAvcOfferBinaryPlistDetails
    {
        constexpr size_t MaximumPayloadBytes = 64u * 1024u * 1024u;
        constexpr size_t MaximumPlistBytes = MaximumPayloadBytes + 4096u;
        constexpr size_t ObjectCount = 9;

        struct Object final
        {
            size_t Begin = 0;
            size_t End = 0;
        };

        inline bool ReadBigEndian(const uint8_t* bytes, size_t size,
            size_t& cursor, size_t width, uint64_t& value) noexcept
        {
            if (!bytes || width == 0 || width > 8 || cursor > size || width > size - cursor)
                return false;
            value = 0;
            for (size_t i = 0; i < width; ++i)
                value = (value << 8) | bytes[cursor++];
            return true;
        }

        inline bool ReadLength(const uint8_t* bytes, size_t limit,
            size_t& cursor, uint8_t inlineLength, uint64_t& length) noexcept
        {
            if (inlineLength != 0x0f)
            {
                length = inlineLength;
                return true;
            }

            if (cursor >= limit) return false;
            const uint8_t marker = bytes[cursor++];
            if ((marker >> 4) != 0x01 || (marker & 0x0f) > 3) return false;
            const size_t width = size_t{ 1 } << (marker & 0x0f);
            return ReadBigEndian(bytes, limit, cursor, width, length);
        }

        inline bool ParseString(const uint8_t* bytes, size_t limit,
            size_t begin, std::string_view& value, size_t& end) noexcept
        {
            if (!bytes || begin >= limit) return false;
            const uint8_t marker = bytes[begin++];
            const uint8_t kind = marker >> 4;
            if (kind != 0x05 && kind != 0x07) return false;
            uint64_t length = 0;
            if (!ReadLength(bytes, limit, begin, marker & 0x0f, length) ||
                length > limit - begin || length > SIZE_MAX)
                return false;
            for (size_t i = 0; i < static_cast<size_t>(length); ++i)
                if (bytes[begin + i] > 0x7f) return false;
            value = std::string_view(reinterpret_cast<const char*>(bytes + begin),
                static_cast<size_t>(length));
            end = begin + static_cast<size_t>(length);
            return true;
        }

        inline bool ParseData(const uint8_t* bytes, size_t limit,
            size_t begin, const uint8_t*& value, size_t& valueSize, size_t& end) noexcept
        {
            if (!bytes || begin >= limit || (bytes[begin] >> 4) != 0x04) return false;
            const uint8_t marker = bytes[begin++];
            uint64_t length = 0;
            if (!ReadLength(bytes, limit, begin, marker & 0x0f, length) ||
                length > limit - begin || length > SIZE_MAX)
                return false;
            value = bytes + begin;
            valueSize = static_cast<size_t>(length);
            end = begin + valueSize;
            return true;
        }

        inline bool ParseInteger(const uint8_t* bytes, size_t limit,
            size_t begin, uint64_t& value, size_t& end) noexcept
        {
            if (!bytes || begin >= limit) return false;
            const uint8_t marker = bytes[begin++];
            if ((marker >> 4) != 0x01 || (marker & 0x0f) > 3) return false;
            const size_t width = size_t{ 1 } << (marker & 0x0f);
            return ReadBigEndian(bytes, limit, begin, width, value) && (end = begin, true);
        }

        inline bool IsUuid(std::string_view value) noexcept
        {
            if (value.size() != 36) return false;
            for (size_t i = 0; i < value.size(); ++i)
            {
                const char ch = value[i];
                if (i == 8 || i == 13 || i == 18 || i == 23)
                {
                    if (ch != '-') return false;
                }
                else if (!((ch >= '0' && ch <= '9') ||
                    (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
                    return false;
            }
            return true;
        }
    }

    // Validates the exact four-pair mode-1 offer envelope emitted by
    // BuildSidecarAvcOfferBinaryPlist. The media blob and endpoint-info data
    // are treated as bounded opaque bytes; this does not decode or validate
    // their AVConference semantics.
    inline HRESULT ValidateSidecarAvcOfferBinaryPlist(
        const uint8_t* bytes, size_t size,
        SidecarAvcOfferBinaryPlistView& result) noexcept
    {
        using namespace SidecarAvcOfferBinaryPlistDetails;
        result.Clear();
        constexpr size_t TrailerSize = 32;
        constexpr std::string_view MediaKey = "avcMediaStreamNegotiatorMediaBlob";
        constexpr std::string_view ModeKey = "avcMediaStreamNegotiatorMode";
        constexpr std::string_view CallIdKey = "avcMediaStreamOptionCallID";
        constexpr std::string_view EndpointKey = "avcMediaStreamOptionRemoteEndpointInfo";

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
            objectCount != ObjectCount || topObject != 0 || offsetTable < 8 ||
            offsetTable > trailer ||
            ObjectCount > (trailer - static_cast<size_t>(offsetTable)) / offsetWidth ||
            static_cast<size_t>(offsetTable) + ObjectCount * offsetWidth != trailer)
            return E_INVALIDARG;

        std::array<Object, ObjectCount> objects{};
        std::array<bool, ObjectCount> seen{};
        cursor = static_cast<size_t>(offsetTable);
        for (size_t i = 0; i < ObjectCount; ++i)
        {
            uint64_t offset = 0;
            if (!ReadBigEndian(bytes, trailer, cursor, offsetWidth, offset) ||
                offset < 8 || offset >= offsetTable)
                return E_INVALIDARG;
            for (size_t j = 0; j < i; ++j)
                if (objects[j].Begin == static_cast<size_t>(offset)) return E_INVALIDARG;
            objects[i].Begin = static_cast<size_t>(offset);
        }

        // Each serialized object must occupy a non-overlapping, gap-free
        // range of the object table. This also prevents a declared object
        // from running into the offset table or another object.
        for (size_t i = 0; i < ObjectCount; ++i)
        {
            size_t end = static_cast<size_t>(offsetTable);
            for (size_t j = 0; j < ObjectCount; ++j)
                if (objects[j].Begin > objects[i].Begin && objects[j].Begin < end)
                    end = objects[j].Begin;
            objects[i].End = end;
        }
        std::array<size_t, ObjectCount> order{};
        for (size_t i = 0; i < ObjectCount; ++i) order[i] = i;
        for (size_t i = 0; i < ObjectCount; ++i)
            for (size_t j = i + 1; j < ObjectCount; ++j)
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
        if (expectedBegin != offsetTable) return E_INVALIDARG;

        const size_t dictBegin = objects[0].Begin;
        if (dictBegin != 8 || bytes[dictBegin] != 0xd4) return E_INVALIDARG;
        cursor = dictBegin + 1;
        std::array<uint64_t, 8> refs{};
        for (auto& ref : refs)
        {
            if (!ReadBigEndian(bytes, objects[0].End, cursor, referenceWidth, ref) ||
                ref >= ObjectCount || ref == 0 || seen[static_cast<size_t>(ref)])
                return E_INVALIDARG;
            seen[static_cast<size_t>(ref)] = true;
        }
        for (size_t i = 1; i < ObjectCount; ++i)
            if (!seen[i]) return E_INVALIDARG;
        if (cursor != objects[0].End) return E_INVALIDARG;

        const uint64_t keyRefs[4] = { refs[0], refs[1], refs[2], refs[3] };
        const uint64_t valueRefs[4] = { refs[4], refs[5], refs[6], refs[7] };
        bool gotMedia = false, gotMode = false, gotCallId = false, gotEndpoint = false;
        SidecarAvcOfferBinaryPlistView parsed{};
        for (size_t pair = 0; pair < 4; ++pair)
        {
            const size_t keyIndex = static_cast<size_t>(keyRefs[pair]);
            const size_t valueIndex = static_cast<size_t>(valueRefs[pair]);
            std::string_view key;
            size_t keyEnd = 0;
            if (!ParseString(bytes, objects[keyIndex].End, objects[keyIndex].Begin,
                key, keyEnd) || keyEnd != objects[keyIndex].End)
                return E_INVALIDARG;

            if (key == MediaKey)
            {
                if (gotMedia) return E_INVALIDARG;
                size_t end = 0;
                if (!ParseData(bytes, objects[valueIndex].End, objects[valueIndex].Begin,
                    parsed.MediaBlob, parsed.MediaBlobSize, end) ||
                    end != objects[valueIndex].End || parsed.MediaBlobSize == 0 ||
                    parsed.MediaBlobSize > MaximumPayloadBytes)
                    return E_INVALIDARG;
                gotMedia = true;
            }
            else if (key == ModeKey)
            {
                if (gotMode) return E_INVALIDARG;
                uint64_t mode = 0;
                size_t end = 0;
                if (!ParseInteger(bytes, objects[valueIndex].End,
                    objects[valueIndex].Begin, mode, end) ||
                    end != objects[valueIndex].End || mode != 1)
                    return E_INVALIDARG;
                gotMode = true;
            }
            else if (key == CallIdKey)
            {
                if (gotCallId) return E_INVALIDARG;
                size_t end = 0;
                if (!ParseString(bytes, objects[valueIndex].End, objects[valueIndex].Begin,
                    parsed.CallId, end) || end != objects[valueIndex].End ||
                    !IsUuid(parsed.CallId))
                    return E_INVALIDARG;
                gotCallId = true;
            }
            else if (key == EndpointKey)
            {
                if (gotEndpoint) return E_INVALIDARG;
                size_t end = 0;
                if (!ParseData(bytes, objects[valueIndex].End, objects[valueIndex].Begin,
                    parsed.EndpointInfo, parsed.EndpointInfoSize, end) ||
                    end != objects[valueIndex].End || parsed.EndpointInfoSize == 0 ||
                    parsed.EndpointInfoSize > MaximumPayloadBytes)
                    return E_INVALIDARG;
                gotEndpoint = true;
            }
            else return E_INVALIDARG;
        }
        if (!gotMedia || !gotMode || !gotCallId || !gotEndpoint ||
            parsed.MediaBlobSize > MaximumPayloadBytes - parsed.EndpointInfoSize)
            return E_INVALIDARG;
        result = parsed;
        return S_OK;
    }
}
