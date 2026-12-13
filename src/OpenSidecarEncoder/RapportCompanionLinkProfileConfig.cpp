#include "RapportCompanionLinkProfileConfig.h"

#include <Windows.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/base.h>

#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace OpenSidecar
{
    namespace
    {
        bool ParseHex64(std::string_view value, uint64_t& number) noexcept
        {
            if (value.empty() || value.size() > 16) return false;
            uint64_t parsed = 0;
            for (const char c : value)
            {
                unsigned digit = 0;
                if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
                else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
                else return false;
                parsed = (parsed << 4) | digit;
            }
            number = parsed;
            return true;
        }

        void SetInvalidData(unsigned long& error) noexcept
        {
            error = ERROR_INVALID_DATA;
        }
    }

    bool ParseRapportCompanionLinkTxtProfileJson(std::string_view json,
        RapportCompanionLinkTxtProfile& profile, unsigned long& error) noexcept
    {
        profile = {};
        error = ERROR_SUCCESS;
        if (json.empty() || json.size() > 8192)
        {
            SetInvalidData(error);
            return false;
        }

        try
        {
            auto object = winrt::Windows::Data::Json::JsonObject::Parse(
                winrt::to_hstring(std::string(json)));
            using winrt::Windows::Data::Json::JsonValueType;
            const std::array<std::wstring_view, 11> required = {
                L"version", L"rpMac", L"deviceFlags", L"statusFlags", L"coreDeviceClass",
                L"communal", L"coreDeviceEnabled", L"coreDevicePaired",
                L"serverBonjourInfraPairing", L"mediaControlEnabled", L"touchEnabled" };
            for (const auto& key : required)
            {
                if (!object.HasKey(key))
                {
                    SetInvalidData(error);
                    return false;
                }
            }

            const bool hasRpHn = object.HasKey(L"rpHN");
            const bool hasRpHa = object.HasKey(L"rpHA");
            const bool hasRpHi = object.HasKey(L"rpHI");
            const bool hasRpFl = object.HasKey(L"rpFl");
            const bool hasHomeKitLtpk = object.HasKey(L"homeKitLongTermPublicKey");
            const bool hasBluetoothRotatingId = object.HasKey(L"bluetoothRotatingIdentifier");
            const bool hasHomeKitHostId = object.HasKey(L"homeKitHostUniqueId");
            const bool hasIdsDeviceId = object.HasKey(L"idsDeviceId");
            const bool hasAnyHomeKitInput = hasHomeKitLtpk || hasBluetoothRotatingId || hasHomeKitHostId;
            const bool hasAllHomeKitInputs = hasHomeKitLtpk && hasHomeKitHostId;
            if (object.Size() != required.size() + hasRpHn + hasRpHa + hasRpHi + hasRpFl +
                    hasHomeKitLtpk + hasBluetoothRotatingId + hasHomeKitHostId + hasIdsDeviceId ||
                (hasAnyHomeKitInput && !hasAllHomeKitInputs) ||
                (hasAllHomeKitInputs && (hasRpHa || hasRpHi)) ||
                object.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                object.GetNamedNumber(L"version") != 1.0 ||
                object.GetNamedValue(L"rpMac").ValueType() != JsonValueType::Number)
            {
                SetInvalidData(error);
                return false;
            }

            RapportCompanionLinkTxtProfile parsed{};
            const double rpMac = object.GetNamedNumber(L"rpMac");
            if (!std::isfinite(rpMac) || std::floor(rpMac) != rpMac ||
                rpMac < static_cast<double>((std::numeric_limits<int32_t>::min)()) ||
                rpMac > static_cast<double>((std::numeric_limits<int32_t>::max)()))
            {
                SetInvalidData(error);
                return false;
            }
            parsed.RpMac = static_cast<int32_t>(rpMac);
            if (object.GetNamedValue(L"deviceFlags").ValueType() != JsonValueType::String ||
                object.GetNamedValue(L"statusFlags").ValueType() != JsonValueType::String ||
                !ParseHex64(winrt::to_string(object.GetNamedString(L"deviceFlags")),
                    parsed.RpFlInputs.DeviceFlags) ||
                !ParseHex64(winrt::to_string(object.GetNamedString(L"statusFlags")),
                    parsed.RpFlInputs.StatusFlags))
            {
                SetInvalidData(error);
                return false;
            }

            auto readBool = [&](const wchar_t* key, bool& value)
            {
                if (object.GetNamedValue(key).ValueType() != JsonValueType::Boolean) return false;
                value = object.GetNamedBoolean(key);
                return true;
            };
            if (!readBool(L"coreDeviceClass", parsed.RpFlInputs.CoreDeviceClass) ||
                !readBool(L"communal", parsed.RpFlInputs.Communal) ||
                !readBool(L"coreDeviceEnabled", parsed.RpFlInputs.CoreDeviceEnabled) ||
                !readBool(L"coreDevicePaired", parsed.RpFlInputs.CoreDevicePaired) ||
                !readBool(L"serverBonjourInfraPairing", parsed.RpFlInputs.ServerBonjourInfraPairing) ||
                !readBool(L"mediaControlEnabled", parsed.RpFlInputs.MediaControlEnabled) ||
                !readBool(L"touchEnabled", parsed.RpFlInputs.TouchEnabled))
            {
                SetInvalidData(error);
                return false;
            }

            for (const auto& optional : { std::pair<const wchar_t*, bool>{L"rpHN", hasRpHn},
                    {L"rpHA", hasRpHa}, {L"rpHI", hasRpHi} })
            {
                if (optional.second &&
                    object.GetNamedValue(optional.first).ValueType() != JsonValueType::String)
                {
                    SetInvalidData(error);
                    return false;
                }
            }
            if (hasRpHn) parsed.RpHN = object.GetNamedString(L"rpHN").c_str();
            if (hasRpHa) parsed.RpHA = object.GetNamedString(L"rpHA").c_str();
            if (hasRpHi) parsed.RpHI = object.GetNamedString(L"rpHI").c_str();
            if ((hasRpHn && !IsValidRapportCompanionLinkHex(parsed.RpHN, 12)) ||
                (hasRpHa && !IsValidRapportCompanionLinkHex(parsed.RpHA, 12)) ||
                (hasRpHi && !IsValidRapportCompanionLinkHex(parsed.RpHI, 12)))
            {
                SetInvalidData(error);
                return false;
            }
            if (hasRpFl)
            {
                if (object.GetNamedValue(L"rpFl").ValueType() != JsonValueType::String)
                {
                    SetInvalidData(error);
                    return false;
                }
                std::string rpFlStr = winrt::to_string(object.GetNamedString(L"rpFl"));
                std::string_view sv(rpFlStr);
                if (sv.size() > 2 && sv[0] == '0' && (sv[1] == 'x' || sv[1] == 'X'))
                    sv.remove_prefix(2);
                uint64_t explicitFl = 0;
                if (!ParseHex64(sv, explicitFl))
                {
                    SetInvalidData(error);
                    return false;
                }
                parsed.ExplicitRpFl = explicitFl;
            }

            if (hasAllHomeKitInputs)
            {
                for (const auto* key : { L"homeKitLongTermPublicKey", L"homeKitHostUniqueId" })
                {
                    if (object.GetNamedValue(key).ValueType() != JsonValueType::String)
                    {
                        SetInvalidData(error);
                        return false;
                    }
                }
                const std::string ltpk = winrt::to_string(
                    object.GetNamedString(L"homeKitLongTermPublicKey"));
                const std::string hostId = winrt::to_string(
                    object.GetNamedString(L"homeKitHostUniqueId"));
                RapportHomeKitLinkInputs homeKit{};
                if (!ParseRapportHomeKitHex(ltpk, homeKit.LongTermPublicKey.data(),
                        homeKit.LongTermPublicKey.size()) ||
                    !ParseRapportHomeKitHex(hostId, homeKit.HostUniqueIdentifier.data(),
                        homeKit.HostUniqueIdentifier.size()))
                {
                    SetInvalidData(error);
                    return false;
                }
                // Older profiles supplied a rotating ID. Validate it for compatibility.
                if (hasBluetoothRotatingId && !ParseRapportHomeKitHex(winrt::to_string(
                        object.GetNamedString(L"bluetoothRotatingIdentifier")),
                        homeKit.BluetoothRotatingIdentifier.data(),
                        homeKit.BluetoothRotatingIdentifier.size()))
                {
                    SetInvalidData(error);
                    return false;
                }
                parsed.HomeKitInputs = homeKit;
            }
            if (hasIdsDeviceId)
            {
                if (object.GetNamedValue(L"idsDeviceId").ValueType() != JsonValueType::String)
                {
                    SetInvalidData(error);
                    return false;
                }
                const std::string ids = winrt::to_string(object.GetNamedString(L"idsDeviceId"));
                if (ids.size() != 36)
                {
                    SetInvalidData(error);
                    return false;
                }
                for (size_t i = 0; i < ids.size(); ++i)
                {
                    const char c = ids[i];
                    if (i == 8 || i == 13 || i == 18 || i == 23)
                    {
                        if (c != '-') { SetInvalidData(error); return false; }
                    }
                    else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                    {
                        SetInvalidData(error);
                        return false;
                    }
                }
                parsed.IdsDeviceId = ids;
            }
            profile = std::move(parsed);
            return true;
        }
        catch (const winrt::hresult_error&) { SetInvalidData(error); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; }
        profile = {};
        return false;
    }
}
