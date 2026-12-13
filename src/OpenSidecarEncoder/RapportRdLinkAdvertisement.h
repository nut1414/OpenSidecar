#pragma once

#include "RapportAuthTag.h"

#include <Windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdint>
#include <string>

namespace OpenSidecar
{
    struct RapportRdLinkTxtIdentity
    {
        std::array<uint8_t, 6> RotatingIdentifier{};
        std::array<uint8_t, 6> RpAdBytes{};
        std::string RpAd;
        std::string RpBa;
        std::string RpVr;
    };

    inline std::string FormatRapportHex(const uint8_t* bytes, size_t size)
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string value(size * 2, '\0');
        for (size_t i = 0; i < size; ++i)
        {
            value[i * 2] = digits[bytes[i] >> 4];
            value[i * 2 + 1] = digits[bytes[i] & 0x0f];
        }
        return value;
    }

    // CoreUtils' %.6a representation is a six-octet Bluetooth-style address.
    inline std::string FormatRapportRotatingAddress(const std::array<uint8_t, 6>& address)
    {
        static constexpr char digits[] = "0123456789ABCDEF";
        std::string value(17, ':');
        for (size_t i = 0; i < address.size(); ++i)
        {
            value[i * 3] = digits[address[i] >> 4];
            value[i * 3 + 1] = digits[address[i] & 0x0f];
        }
        return value;
    }

    inline bool BuildRapportRdLinkTxtIdentity(const uint8_t deviceIrk[16],
        const std::array<uint8_t, 6>& rotatingIdentifier,
        RapportRdLinkTxtIdentity& result)
    {
        result = {};
        if (!deviceIrk ||
            !ComputeRapportRpAdTag(deviceIrk, rotatingIdentifier.data(),
                rotatingIdentifier.size(), result.RpAdBytes))
            return false;
        try
        {
            result.RotatingIdentifier = rotatingIdentifier;
            result.RpAd = FormatRapportHex(result.RpAdBytes.data(), result.RpAdBytes.size());
            result.RpBa = FormatRapportRotatingAddress(rotatingIdentifier);
            result.RpVr = "580.4";
            return true;
        }
        catch (...)
        {
            result = {};
            return false;
        }
    }

    // Creates the local six-byte rotating value used as both the SipHash
    // message and rpBA. Call again when rotating the local advertised identity.
    inline HRESULT GenerateRapportRdLinkTxtIdentity(const uint8_t deviceIrk[16],
        RapportRdLinkTxtIdentity& result)
    {
        result = {};
        if (!deviceIrk) return E_INVALIDARG;
        std::array<uint8_t, 6> rotatingIdentifier{};
        const NTSTATUS status = BCryptGenRandom(nullptr, rotatingIdentifier.data(),
            static_cast<ULONG>(rotatingIdentifier.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0)
        {
            SecureZeroMemory(rotatingIdentifier.data(), rotatingIdentifier.size());
            return HRESULT_FROM_NT(status);
        }
        const bool built = BuildRapportRdLinkTxtIdentity(deviceIrk, rotatingIdentifier, result);
        SecureZeroMemory(rotatingIdentifier.data(), rotatingIdentifier.size());
        return built ? S_OK : E_OUTOFMEMORY;
    }
}
