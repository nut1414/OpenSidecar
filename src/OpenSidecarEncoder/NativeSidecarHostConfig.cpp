#include "NativeSidecarHostConfig.h"

#include "RapportCompanionLinkProfileConfig.h"

#include <algorithm>
#include <array>
#include <bcrypt.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/base.h>

namespace OpenSidecar::HostConfig
{
    static bool IsLowerHex64(const std::string& value)
    {
        return value.size() == 64 && std::all_of(value.begin(), value.end(), [](char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        });
    }

    static bool HashUtf8(std::string_view input, std::string& output)
    {
        output.clear();
        if (input.empty() || input.size() > ULONG_MAX) return false;
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
            return false;
        DWORD objectLength = 0, hashLength = 0, actual = 0;
        bool success = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &actual, 0) >= 0 &&
            actual == sizeof(objectLength) && objectLength != 0 &&
            BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &actual, 0) >= 0 &&
            actual == sizeof(hashLength) && hashLength == 32;
        std::vector<uint8_t> object;
        if (success)
        {
            try { object.resize(objectLength); }
            catch (...) { success = false; }
        }
        BCRYPT_HASH_HANDLE hash = nullptr;
        std::array<uint8_t, 32> digest{};
        if (success)
            success = BCryptCreateHash(algorithm, &hash, object.data(), objectLength,
                nullptr, 0, 0) >= 0 &&
                BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                    static_cast<ULONG>(input.size()), 0) >= 0 &&
                BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) >= 0;
        if (hash) BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(algorithm, 0);
        if (!object.empty()) SecureZeroMemory(object.data(), object.size());
        if (!success) { SecureZeroMemory(digest.data(), digest.size()); return false; }
        constexpr char digits[] = "0123456789abcdef";
        try
        {
            output.resize(digest.size() * 2);
            for (size_t i = 0; i < digest.size(); ++i)
            {
                output[i * 2] = digits[digest[i] >> 4];
                output[i * 2 + 1] = digits[digest[i] & 0x0f];
            }
        }
        catch (...) { output.clear(); success = false; }
        SecureZeroMemory(digest.data(), digest.size());
        return success;
    }

    bool LoadCredentialTarget(const std::wstring& path,
        const std::wstring& actualInstanceId, std::string& binding, DWORD& error)
    {
        binding.clear();
        error = ERROR_SUCCESS;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER length{};
        if (!GetFileInformationByHandle(file, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(file, &length) || length.QuadPart <= 0 || length.QuadPart > 4096)
        {
            error = HRESULT_CODE(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
            CloseHandle(file);
            return false;
        }
        std::vector<char> bytes;
        try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; CloseHandle(file); return false; }
        DWORD read = 0;
        const BOOL readOk = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
        const DWORD readError = readOk ? ERROR_SUCCESS : GetLastError();
        CloseHandle(file);
        if (!readOk || read != bytes.size())
        {
            error = readError ? readError : ERROR_HANDLE_EOF;
            return false;
        }
        try
        {
            const std::string json(bytes.begin(), bytes.end());
            auto record = winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(json));
            using winrt::Windows::Data::Json::JsonValueType;
            if (!record.HasKey(L"version") ||
                record.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                record.GetNamedNumber(L"version") != 1.0 ||
                !record.HasKey(L"usb_binding") ||
                record.GetNamedValue(L"usb_binding").ValueType() != JsonValueType::String ||
                !record.HasKey(L"instance_hash") ||
                record.GetNamedValue(L"instance_hash").ValueType() != JsonValueType::String)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            binding = winrt::to_string(record.GetNamedString(L"usb_binding"));
            const std::string expectedInstanceHash = winrt::to_string(record.GetNamedString(L"instance_hash"));
            if (!IsLowerHex64(binding) || !IsLowerHex64(expectedInstanceHash))
            {
                binding.clear();
                error = ERROR_INVALID_DATA;
                return false;
            }
            const std::string actualId = winrt::to_string(winrt::hstring(actualInstanceId));
            std::string actualInstanceHash;
            if (!HashUtf8(actualId, actualInstanceHash))
            {
                binding.clear();
                error = ERROR_GEN_FAILURE;
                return false;
            }
            if (actualInstanceHash != expectedInstanceHash)
            {
                binding.clear();
                error = ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            return true;
        }
        catch (const winrt::hresult_error&)
        {
            binding.clear();
            error = ERROR_INVALID_DATA;
            return false;
        }
        catch (...)
        {
            binding.clear();
            error = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
    }


    static bool ParseMac(const std::string& value, std::vector<uint8_t>& bytes)
    {
        bytes.clear();
        std::string compact;
        try
        {
            for (char ch : value)
            {
                if (ch == ':' || ch == '-') continue;
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                    (ch >= 'A' && ch <= 'F'))) return false;
                compact.push_back(ch);
            }
        }
        catch (...) { return false; }
        if (compact.size() != 12) return false;
        try { bytes.reserve(6); }
        catch (...) { return false; }
        auto nibble = [](char ch) -> uint8_t {
            if (ch >= '0' && ch <= '9') return static_cast<uint8_t>(ch - '0');
            if (ch >= 'a' && ch <= 'f') return static_cast<uint8_t>(ch - 'a' + 10);
            return static_cast<uint8_t>(ch - 'A' + 10);
        };
        for (size_t index = 0; index < compact.size(); index += 2)
            bytes.push_back(static_cast<uint8_t>((nibble(compact[index]) << 4) | nibble(compact[index + 1])));
        return bytes.size() == 6 && std::any_of(bytes.begin(), bytes.end(), [](uint8_t byte) { return byte != 0; }) &&
            (bytes[0] & 1) == 0;
    }



    bool LoadCompanionHostProfile(const std::wstring& path,
        OpenSidecar::RapportCompanionLinkTxtProfile& profile, DWORD& error)
    {
        profile = {};
        error = ERROR_SUCCESS;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER length{};
        if (!GetFileInformationByHandle(file, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(file, &length) || length.QuadPart <= 0 || length.QuadPart > 8192)
        {
            error = ERROR_INVALID_DATA;
            CloseHandle(file);
            return false;
        }
        std::vector<char> bytes;
        try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; CloseHandle(file); return false; }
        DWORD read = 0;
        const BOOL readOk = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
        const DWORD readError = readOk ? ERROR_SUCCESS : GetLastError();
        CloseHandle(file);
        if (!readOk || read != bytes.size())
        {
            error = readError ? readError : ERROR_HANDLE_EOF;
            return false;
        }
        return OpenSidecar::ParseRapportCompanionLinkTxtProfileJson(
            std::string_view(bytes.data(), bytes.size()), profile, error);
    }


    bool LoadPairingSelfInfo(const std::wstring& path,
        OpenSidecar::RapportOpackValue& result, DWORD& error)
    {
        result = {};
        error = ERROR_SUCCESS;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER length{};
        if (!GetFileInformationByHandle(file, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(file, &length) || length.QuadPart <= 0 || length.QuadPart > 4096)
        {
            error = ERROR_INVALID_DATA;
            CloseHandle(file);
            return false;
        }
        std::vector<char> bytes;
        try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; CloseHandle(file); return false; }
        DWORD read = 0;
        const BOOL readOk = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
        const DWORD readError = readOk ? ERROR_SUCCESS : GetLastError();
        CloseHandle(file);
        if (!readOk || read != bytes.size())
        {
            error = readError ? readError : ERROR_HANDLE_EOF;
            return false;
        }
        try
        {
            auto object = winrt::Windows::Data::Json::JsonObject::Parse(
                winrt::to_hstring(std::string(bytes.begin(), bytes.end())));
            using winrt::Windows::Data::Json::JsonValueType;
            if ((object.Size() != 2 && object.Size() != 3) || !object.HasKey(L"name") ||
                !object.HasKey(L"mac") || (object.HasKey(L"wifiMAC") && object.Size() != 3) ||
                (!object.HasKey(L"wifiMAC") && object.Size() != 2) ||
                object.GetNamedValue(L"name").ValueType() != JsonValueType::String ||
                object.GetNamedValue(L"mac").ValueType() != JsonValueType::String ||
                (object.HasKey(L"wifiMAC") && object.GetNamedValue(L"wifiMAC").ValueType() != JsonValueType::String))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            const std::string name = winrt::to_string(object.GetNamedString(L"name"));
            if (name.empty() || name.size() > 128 || std::any_of(name.begin(), name.end(),
                    [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; }))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<uint8_t> mac, wifi;
            if (!ParseMac(winrt::to_string(object.GetNamedString(L"mac")), mac) ||
                (object.HasKey(L"wifiMAC") && !ParseMac(winrt::to_string(object.GetNamedString(L"wifiMAC")), wifi)))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<std::pair<std::string, OpenSidecar::RapportOpackValue>> fields;
            fields.emplace_back("name", OpenSidecar::RapportOpackValue::String(name));
            fields.emplace_back("mac", OpenSidecar::RapportOpackValue::Data(std::move(mac)));
            if (!wifi.empty()) fields.emplace_back("wifiMAC", OpenSidecar::RapportOpackValue::Data(std::move(wifi)));
            result = OpenSidecar::RapportOpackValue::Map(std::move(fields));
            return true;
        }
        catch (const winrt::hresult_error&) { error = ERROR_INVALID_DATA; }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; }
        return false;
    }

    bool LoadHostConfigFiles(const std::wstring& credentialTargetPath,
        const std::wstring& profilePath, const std::wstring& selfInfoPath,
        const std::wstring& actualInstanceId, LoadedHostConfig& config)
    {
        config = {};
        if (!LoadCredentialTarget(credentialTargetPath, actualInstanceId,
                config.UsbBinding, config.Error))
            return false;
        config.CredentialTargetLoaded = true;
        if (!LoadCompanionHostProfile(profilePath, config.Profile, config.Error))
            return false;
        config.ProfileLoaded = true;
        if (!LoadPairingSelfInfo(selfInfoPath, config.SelfInfo, config.Error))
            return false;
        config.SelfInfoLoaded = true;
        return true;
    }

}
