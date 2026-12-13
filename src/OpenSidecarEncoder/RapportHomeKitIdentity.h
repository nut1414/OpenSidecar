#pragma once

#include "RapportAuthTag.h"
#include "RapportKeyAgreement.h"

#include <sodium.h>
#include <sodium/crypto_stream_chacha20.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>

namespace OpenSidecar
{
    struct RapportHomeKitLinkInputs
    {
        // Public HomeKit long-term public key (LTPK), not the private key.
        std::array<uint8_t, 32> LongTermPublicKey{};
        std::array<uint8_t, 6> BluetoothRotatingIdentifier{};
        std::array<uint8_t, 6> DiscoveryNonce{};
        // Caller-sourced stable six-byte host identifier. Never inferred from
        // a Mac/iPad identity or generated per advertisement.
        std::array<uint8_t, 6> HostUniqueIdentifier{};
    };

    struct RapportHomeKitLinkTxtIdentity
    {
        std::array<uint8_t, 6> RpHaBytes{};
        std::array<uint8_t, 6> RpHiBytes{};
        std::string RpHa;
        std::string RpHi;
    };

    inline std::string FormatRapportHomeKitHex(const std::array<uint8_t, 6>& value)
    {
        static constexpr char digits[] = "0123456789ABCDEF";
        std::string result(value.size() * 2, '\0');
        for (size_t i = 0; i < value.size(); ++i)
        {
            result[i * 2] = digits[value[i] >> 4];
            result[i * 2 + 1] = digits[value[i] & 0x0f];
        }
        return result;
    }

    inline bool ParseRapportHomeKitHex(std::string_view text,
        uint8_t* output, size_t outputSize) noexcept
    {
        if ((!output && outputSize) || text.size() != outputSize * 2) return false;
        auto nibble = [](char value) -> int
        {
            if (value >= '0' && value <= '9') return value - '0';
            if (value >= 'a' && value <= 'f') return value - 'a' + 10;
            if (value >= 'A' && value <= 'F') return value - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < outputSize; ++i)
        {
            const int high = nibble(text[i * 2]);
            const int low = nibble(text[i * 2 + 1]);
            if (high < 0 || low < 0)
            {
                SecureZeroMemory(output, outputSize);
                return false;
            }
            output[i] = static_cast<uint8_t>((high << 4) | low);
        }
        return true;
    }

    // Mirrors RPCompanionLinkDaemon's optional HomeKit TXT fields. Inputs are
    // explicit so the caller must supply its own valid HomeKit identity and
    // stable host ID; this never reads Apple credentials or another device's
    // identity. The Pair-Setup altIRK is not used by this derivation.
    inline HRESULT BuildRapportHomeKitLinkTxtIdentity(
        const RapportHomeKitLinkInputs& inputs,
        RapportHomeKitLinkTxtIdentity& result)
    {
        result = {};
        if (sodium_init() < 0) return E_FAIL;

        static constexpr uint8_t irkSalt[] = "HomeKitIRK-Salt";
        static constexpr uint8_t irkInfo[] = "HomeKitIRK-Info";
        static constexpr uint8_t rotatingSalt[] = "HomeKitRotatingKey-Salt";
        static constexpr uint8_t rotatingInfo[] = "HomeKitRotatingKey-Info";
        std::array<uint8_t, 32> irkExpansion{};
        std::array<uint8_t, 32> rotatingKey{};
        std::array<uint8_t, 12> nonce{};
        std::array<uint8_t, 6> encryptedHostId{};
        HRESULT hr = DeriveRapportHkdfSha512(inputs.LongTermPublicKey.data(),
            inputs.LongTermPublicKey.size(), irkSalt, sizeof(irkSalt) - 1,
            irkInfo, sizeof(irkInfo) - 1, irkExpansion.data());
        if (SUCCEEDED(hr))
            hr = DeriveRapportHkdfSha512(inputs.LongTermPublicKey.data(),
                inputs.LongTermPublicKey.size(), rotatingSalt, sizeof(rotatingSalt) - 1,
                rotatingInfo, sizeof(rotatingInfo) - 1, rotatingKey.data());
        if (SUCCEEDED(hr) && !ComputeRapportRpAdTag(irkExpansion.data(),
                inputs.BluetoothRotatingIdentifier.data(),
                inputs.BluetoothRotatingIdentifier.size(), result.RpHaBytes))
            hr = E_FAIL;
        if (SUCCEEDED(hr))
        {
            std::copy(inputs.BluetoothRotatingIdentifier.begin(),
                inputs.BluetoothRotatingIdentifier.end(), nonce.begin());
            std::copy(inputs.DiscoveryNonce.begin(), inputs.DiscoveryNonce.end(),
                nonce.begin() + inputs.BluetoothRotatingIdentifier.size());
            if (crypto_stream_chacha20_ietf_xor(encryptedHostId.data(),
                    inputs.HostUniqueIdentifier.data(), encryptedHostId.size(),
                    nonce.data(), rotatingKey.data()) != 0)
                hr = E_FAIL;
        }
        if (SUCCEEDED(hr))
        {
            result.RpHiBytes = encryptedHostId;
            try
            {
                result.RpHa = FormatRapportHomeKitHex(result.RpHaBytes);
                result.RpHi = FormatRapportHomeKitHex(result.RpHiBytes);
            }
            catch (...)
            {
                hr = E_OUTOFMEMORY;
            }
        }
        SecureZeroMemory(irkExpansion.data(), irkExpansion.size());
        SecureZeroMemory(rotatingKey.data(), rotatingKey.size());
        SecureZeroMemory(nonce.data(), nonce.size());
        SecureZeroMemory(encryptedHostId.data(), encryptedHostId.size());
        if (FAILED(hr)) result = {};
        return hr;
    }
}
