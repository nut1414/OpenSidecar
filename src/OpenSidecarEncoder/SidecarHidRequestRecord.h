#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <new>
#include <vector>

namespace OpenSidecar
{
    // Bounded codec for the eight-byte SidecarHID.HIDRequest rawData record
    // recovered from the iPadOS 18.7.8 ContinuityDisplay binary. This is an
    // inner HID control record; it does not parse Rapport AEAD or TCP framing.
    struct SidecarHidRequestRecord
    {
        uint8_t RequestType = 0;
        uint8_t RequestCode = 0;
        // Raw enum discriminant produced by the iPadOS HIDRequest mapper.
        // Values 0..13 are defined; 0x0e is its invalid sentinel.
        uint8_t RequestDiscriminant = 0;
        uint16_t Value = 0;
        uint16_t Index = 0;
        std::vector<uint8_t> Payload;
    };

    // Mirrors the bounded two-byte mapper at ContinuityDisplay 0x100047c74.
    // These are observed enum discriminants, deliberately not semantic names.
    inline uint8_t MapSidecarHidRequestDiscriminant(
        uint8_t requestType, uint8_t requestCode) noexcept
    {
        constexpr uint8_t Invalid = 0x0e;
        if ((requestType & 0x60) == 0x00)
        {
            constexpr uint8_t StandardRequests[12]{
                0x00, 0x01, Invalid, 0x02, Invalid, 0x03,
                0x04, 0x05, 0x06, 0x07, 0x0c, 0x0d,
            };
            return requestCode < std::size(StandardRequests)
                ? StandardRequests[requestCode] : Invalid;
        }
        if ((requestType & 0x60) == 0x20)
        {
            constexpr uint8_t ClassRequests[12]{
                Invalid, 0x08, 0x09, 0x0a, Invalid, Invalid,
                Invalid, Invalid, Invalid, 0x0b, 0x0c, 0x0d,
            };
            return requestCode < std::size(ClassRequests)
                ? ClassRequests[requestCode] : Invalid;
        }
        return Invalid;
    }

    // Validates the observed request discriminant and length invariant; it
    // deliberately does not claim that a matching payload is an HIDRelay
    // application message.
    inline HRESULT ValidateSidecarHidRequestRecord(
        const uint8_t* bytes, size_t size) noexcept
    {
        if (!bytes || size < 8) return E_INVALIDARG;
        if (MapSidecarHidRequestDiscriminant(bytes[0], bytes[1]) == 0x0e)
            return E_INVALIDARG;
        const uint16_t payloadLength = static_cast<uint16_t>(bytes[6]) |
            (static_cast<uint16_t>(bytes[7]) << 8);
        return size == size_t(8) + payloadLength ? S_OK : E_INVALIDARG;
    }

    inline HRESULT ParseSidecarHidRequestRecord(
        const uint8_t* bytes,
        size_t size,
        SidecarHidRequestRecord& record)
    {
        record = {};
        if (FAILED(ValidateSidecarHidRequestRecord(bytes, size)))
            return E_INVALIDARG;

        try
        {
            record.RequestType = bytes[0];
            record.RequestCode = bytes[1];
            record.RequestDiscriminant = MapSidecarHidRequestDiscriminant(
                record.RequestType, record.RequestCode);
            record.Value = static_cast<uint16_t>(bytes[2]) |
                (static_cast<uint16_t>(bytes[3]) << 8);
            record.Index = static_cast<uint16_t>(bytes[4]) |
                (static_cast<uint16_t>(bytes[5]) << 8);
            record.Payload.assign(bytes + 8, bytes + size);
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            record = {};
            return E_OUTOFMEMORY;
        }
    }

    inline HRESULT EncodeSidecarHidRequestRecord(
        const SidecarHidRequestRecord& record,
        std::vector<uint8_t>& bytes)
    {
        bytes.clear();
        if (record.Payload.size() > UINT16_MAX ||
            MapSidecarHidRequestDiscriminant(
                record.RequestType, record.RequestCode) == 0x0e)
            return E_INVALIDARG;
        try
        {
            const uint16_t payloadLength = static_cast<uint16_t>(record.Payload.size());
            bytes.reserve(size_t(8) + payloadLength);
            bytes.push_back(record.RequestType);
            bytes.push_back(record.RequestCode);
            bytes.push_back(static_cast<uint8_t>(record.Value));
            bytes.push_back(static_cast<uint8_t>(record.Value >> 8));
            bytes.push_back(static_cast<uint8_t>(record.Index));
            bytes.push_back(static_cast<uint8_t>(record.Index >> 8));
            bytes.push_back(static_cast<uint8_t>(payloadLength));
            bytes.push_back(static_cast<uint8_t>(payloadLength >> 8));
            bytes.insert(bytes.end(), record.Payload.begin(), record.Payload.end());
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            bytes.clear();
            return E_OUTOFMEMORY;
        }
    }
}
