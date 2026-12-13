#pragma once

#include "RapportRdLinkAdvertisement.h"
#include "RapportHomeKitIdentity.h"

#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct RapportCompanionLinkRpFlInputs
    {
        // Local RPCompanionLinkDevice flags/statusFlags after the daemon's
        // device-update logic has applied platform and feature inputs.
        uint64_t DeviceFlags = 0;
        uint64_t StatusFlags = 0;
        bool CoreDeviceClass = false; // Gestalt device class 100 in the Mac source.
        bool Communal = false;
        bool CoreDeviceEnabled = false;
        bool CoreDevicePaired = false;
        bool ServerBonjourInfraPairing = false;
        bool MediaControlEnabled = false;
        bool TouchEnabled = false;
    };

    struct RapportCompanionLinkTxtProfile
    {
        int32_t RpMac = 0;
        // Source inputs are transformed to the Mac's 64-bit rpFl word by the
        // builder. Windows capability policy remains caller-fed.
        RapportCompanionLinkRpFlInputs RpFlInputs{};
        std::wstring RpHN;
        std::wstring RpHA;
        std::wstring RpHI;
        std::optional<uint64_t> ExplicitRpFl;
        std::optional<RapportHomeKitLinkInputs> HomeKitInputs;
        std::string IdsDeviceId;
    };

    struct RapportCompanionLinkAdvertisement
    {
        RapportRdLinkTxtIdentity Identity;
        std::vector<std::pair<std::wstring, std::wstring>> TxtItems;
    };

    inline bool IsValidCompanionLinkTxtValue(const std::wstring& value)
    {
        return !value.empty() && value.size() <= 255 &&
            std::all_of(value.begin(), value.end(), [](wchar_t c)
            {
                return c >= 0x20 && c != 0x7f;
            });
    }

    inline bool IsValidRapportCompanionLinkHex(const std::wstring& value,
        size_t expectedLength) noexcept
    {
        return value.size() == expectedLength &&
            std::all_of(value.begin(), value.end(), [](wchar_t c)
            {
                return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
                    (c >= L'A' && c <= L'F');
            });
    }

    // Mirrors RPCompanionLinkDaemon's observed mapping from AirPlay's
    // accessControlLevel/p2pAllow integer preferences. Windows must supply
    // policy values from its own settings; Mac preferences are not defaults.
    inline int32_t ComputeRapportCompanionLinkRpMac(int64_t accessControlLevel,
        int64_t peerToPeerAllow) noexcept
    {
        if (accessControlLevel == 1) return 3;
        return peerToPeerAllow == 1 ? 1 : 2;
    }

    inline std::wstring FormatRapportCompanionLinkFlags(uint64_t flags)
    {
        static constexpr wchar_t digits[] = L"0123456789ABCDEF";
        wchar_t buffer[16];
        size_t length = 0;
        do
        {
            buffer[length++] = digits[flags & 0x0f];
            flags >>= 4;
        } while (flags != 0);
        std::wstring value = L"0x";
        while (length) value.push_back(buffer[--length]);
        return value;
    }

    inline uint64_t ComputeRapportCompanionLinkRpFl(const RapportCompanionLinkRpFlInputs& input) noexcept
    {
        uint64_t flags = input.DeviceFlags & 0xfffffffffffff803ULL;
        flags |= (input.DeviceFlags >> 1) & 0x4ULL;
        flags |= (input.DeviceFlags & 0x2ULL) << 3;
        flags |= (input.DeviceFlags >> 1) & 0x80ULL;
        flags |= (input.DeviceFlags & 0x34ULL) << 1;
        flags |= (input.DeviceFlags >> 2) & 0x700ULL;

        flags &= ~0x40002ULL;
        if (input.Communal) flags |= 0x2ULL;
        if (input.CoreDeviceEnabled) flags |= 0x400000ULL;
        if (input.CoreDeviceClass)
        {
            flags &= ~0x200000ULL;
            if (input.CoreDevicePaired) flags |= 0x200000ULL;
        }
        if (input.ServerBonjourInfraPairing) flags |= 0xa0000ULL;
        else flags &= 0xfffffffffff4dfffULL;
        flags &= ~0x2000ULL;
        if (input.MediaControlEnabled) flags |= 0x2000ULL;
        flags &= ~0x10000ULL;
        if (input.TouchEnabled) flags |= 0x10000ULL;
        flags &= ~0x4000ULL;
        flags |= (input.StatusFlags >> 2) & 0x4000ULL;
        flags &= ~0x800000ULL;
        flags |= (input.StatusFlags >> 11) & 0x800000ULL;
        return flags;
    }

    inline std::wstring FormatRapportCompanionLinkDiscoveryNonce(
        const std::array<uint8_t, 6>& nonce)
    {
        static constexpr wchar_t digits[] = L"0123456789ABCDEF";
        std::wstring value(nonce.size() * 2, L'0');
        for (size_t i = 0; i < nonce.size(); ++i)
        {
            value[i * 2] = digits[nonce[i] >> 4];
            value[i * 2 + 1] = digits[nonce[i] & 0x0f];
        }
        return value;
    }

    inline HRESULT GenerateRapportCompanionLinkDiscoveryNonce(std::wstring& value)
    {
        value.clear();
        std::array<uint8_t, 6> nonce{};
        const NTSTATUS status = BCryptGenRandom(nullptr, nonce.data(),
            static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0) return HRESULT_FROM_NT(status);
        try { value = FormatRapportCompanionLinkDiscoveryNonce(nonce); }
        catch (const std::bad_alloc&)
        {
            SecureZeroMemory(nonce.data(), nonce.size());
            value.clear();
            return E_OUTOFMEMORY;
        }
        SecureZeroMemory(nonce.data(), nonce.size());
        return S_OK;
    }

    inline HRESULT BuildRapportCompanionLinkAdvertisement(const uint8_t localIrk[16],
        const RapportCompanionLinkTxtProfile& profile,
        RapportCompanionLinkAdvertisement& result)
    {
        result = {};
        if (!localIrk || (!profile.RpHN.empty() &&
                !IsValidRapportCompanionLinkHex(profile.RpHN, 12)) ||
            (!profile.RpHA.empty() && !IsValidRapportCompanionLinkHex(profile.RpHA, 12)) ||
            (!profile.RpHI.empty() && !IsValidRapportCompanionLinkHex(profile.RpHI, 12)))
            return E_INVALIDARG;

        std::wstring discoveryNonce = profile.RpHN;
        if (discoveryNonce.empty())
        {
            const HRESULT nonceResult = GenerateRapportCompanionLinkDiscoveryNonce(discoveryNonce);
            if (FAILED(nonceResult)) return nonceResult;
        }

        std::wstring rpHa = profile.RpHA;
        std::wstring rpHi = profile.RpHI;
        if (profile.HomeKitInputs && (!rpHa.empty() || !rpHi.empty()))
            return E_INVALIDARG;

        RapportRdLinkTxtIdentity identity;
        const HRESULT hr = GenerateRapportRdLinkTxtIdentity(localIrk, identity);
        if (FAILED(hr)) return hr;

        if (profile.HomeKitInputs)
        {
            std::array<char, 12> nonceText{};
            for (size_t i = 0; i < nonceText.size(); ++i)
            {
                if (discoveryNonce[i] > 0x7f) return E_INVALIDARG;
                nonceText[i] = static_cast<char>(discoveryNonce[i]);
            }
            auto homeKitInputs = *profile.HomeKitInputs;
            homeKitInputs.BluetoothRotatingIdentifier = identity.RotatingIdentifier;
            if (!ParseRapportHomeKitHex(std::string_view(nonceText.data(), nonceText.size()),
                    homeKitInputs.DiscoveryNonce.data(),
                    homeKitInputs.DiscoveryNonce.size())) return E_INVALIDARG;
            RapportHomeKitLinkTxtIdentity homeKitIdentity{};
            const HRESULT homeKitResult = BuildRapportHomeKitLinkTxtIdentity(
                homeKitInputs, homeKitIdentity);
            SecureZeroMemory(homeKitInputs.DiscoveryNonce.data(), homeKitInputs.DiscoveryNonce.size());
            if (FAILED(homeKitResult)) return homeKitResult;
            try
            {
                rpHa.assign(homeKitIdentity.RpHa.begin(), homeKitIdentity.RpHa.end());
                rpHi.assign(homeKitIdentity.RpHi.begin(), homeKitIdentity.RpHi.end());
            }
            catch (...)
            {
                SecureZeroMemory(homeKitIdentity.RpHaBytes.data(), homeKitIdentity.RpHaBytes.size());
                SecureZeroMemory(homeKitIdentity.RpHiBytes.data(), homeKitIdentity.RpHiBytes.size());
                return E_OUTOFMEMORY;
            }
            SecureZeroMemory(homeKitIdentity.RpHaBytes.data(), homeKitIdentity.RpHaBytes.size());
            SecureZeroMemory(homeKitIdentity.RpHiBytes.data(), homeKitIdentity.RpHiBytes.size());
        }

        const uint64_t rpFl = profile.ExplicitRpFl.value_or(
            ComputeRapportCompanionLinkRpFl(profile.RpFlInputs));

        try
        {
            result.Identity = std::move(identity);
            result.TxtItems = {
                { L"rpMac", std::to_wstring(profile.RpMac) },
                { L"rpHN", discoveryNonce },
            };
            if (rpFl != 0)
                result.TxtItems.emplace_back(L"rpFl", FormatRapportCompanionLinkFlags(rpFl));
            if (!rpHa.empty()) result.TxtItems.emplace_back(L"rpHA", rpHa);
            result.TxtItems.emplace_back(L"rpVr", L"580.4");
            result.TxtItems.emplace_back(L"rpAD",
                std::wstring(result.Identity.RpAd.begin(), result.Identity.RpAd.end()));
            if (!rpHi.empty()) result.TxtItems.emplace_back(L"rpHI", rpHi);
            result.TxtItems.emplace_back(L"rpBA",
                std::wstring(result.Identity.RpBa.begin(), result.Identity.RpBa.end()));
        }
        catch (const std::bad_alloc&)
        {
            result = {};
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    inline bool ValidateRapportCompanionLinkAdvertisement(
        const RapportCompanionLinkAdvertisement& advertisement)
    {
        static const std::array<std::wstring, 5> requiredKeys = {
            L"rpMac", L"rpHN", L"rpVr", L"rpAD", L"rpBA" };
        if (advertisement.TxtItems.size() < requiredKeys.size() || advertisement.TxtItems.size() > 8 ||
            advertisement.Identity.RpVr != "580.4" ||
            advertisement.Identity.RpAd.size() != 12 || advertisement.Identity.RpBa.size() != 17)
            return false;
        for (size_t i = 0; i < advertisement.TxtItems.size(); ++i)
        {
            const auto& item = advertisement.TxtItems[i];
            if (!IsValidCompanionLinkTxtValue(item.second)) return false;
            for (size_t j = i + 1; j < advertisement.TxtItems.size(); ++j)
                if (advertisement.TxtItems[j].first == item.first) return false;
            if (item.first != L"rpMac" && item.first != L"rpHN" && item.first != L"rpFl" &&
                item.first != L"rpHA" && item.first != L"rpVr" && item.first != L"rpAD" &&
                item.first != L"rpHI" && item.first != L"rpBA") return false;
        }
        for (const auto& key : requiredKeys)
        {
            const auto found = std::find_if(advertisement.TxtItems.begin(), advertisement.TxtItems.end(),
                [&key](const auto& item) { return item.first == key; });
            if (found == advertisement.TxtItems.end() || !IsValidCompanionLinkTxtValue(found->second))
                return false;
            if (key == L"rpAD" && found->second != std::wstring(
                    advertisement.Identity.RpAd.begin(), advertisement.Identity.RpAd.end())) return false;
            if (key == L"rpBA" && found->second != std::wstring(
                    advertisement.Identity.RpBa.begin(), advertisement.Identity.RpBa.end())) return false;
            if (key == L"rpVr" && found->second != L"580.4") return false;
            if (key == L"rpMac")
            {
                if (found->second.empty() || found->second.size() > 11 ||
                    !std::all_of(found->second.begin(), found->second.end(), [](wchar_t c)
                    { return (c >= L'0' && c <= L'9') || c == L'-'; })) return false;
            }
        }
        for (const auto& key : { std::wstring(L"rpFl"), std::wstring(L"rpHA"), std::wstring(L"rpHI") })
        {
            const auto found = std::find_if(advertisement.TxtItems.begin(), advertisement.TxtItems.end(),
                [&key](const auto& item) { return item.first == key; });
            if (found != advertisement.TxtItems.end() && !IsValidCompanionLinkTxtValue(found->second))
                return false;
            if (key == L"rpFl" && found != advertisement.TxtItems.end())
            {
                const auto& value = found->second;
                if (value.size() < 3 || value.size() > 18 || value[0] != L'0' || value[1] != L'x' ||
                    !std::all_of(value.begin() + 2, value.end(), [](wchar_t c)
                    { return (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F'); }) ||
                    std::all_of(value.begin() + 2, value.end(), [](wchar_t c) { return c == L'0'; }))
                    return false;
            }
        }
        return true;
    }
}
