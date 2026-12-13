#include "CompanionCredentialEnrollment.h"

#include "SodiumEd25519.h"

#include <Windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <objbase.h>
#include <sodium.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/base.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <iterator>
#include <limits>
#include <string_view>
#include <vector>

#pragma comment(lib, "crypt32.lib")

namespace OpenSidecar
{
    namespace
    {
        constexpr size_t MaximumRecordBytes = 65536;

        struct BlobWiper
        {
            DATA_BLOB& Value;
            ~BlobWiper()
            {
                if (Value.pbData)
                {
                    if (Value.cbData) SecureZeroMemory(Value.pbData, Value.cbData);
                    LocalFree(Value.pbData);
                }
            }
        };

        bool IsBinding(std::string_view value)
        {
            return value.size() == 64 && std::all_of(value.begin(), value.end(),
                [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
        }

        bool IsUuid(std::string_view value)
        {
            if (value.size() != 36) return false;
            for (size_t i = 0; i < value.size(); ++i)
            {
                if (i == 8 || i == 13 || i == 18 || i == 23)
                {
                    if (value[i] != '-') return false;
                }
                else if (!((value[i] >= '0' && value[i] <= '9') ||
                    (value[i] >= 'a' && value[i] <= 'f'))) return false;
            }
            return true;
        }

        HRESULT Base64(const uint8_t* bytes, size_t size, std::string& encoded)
        {
            encoded.clear();
            if (!bytes || !size || size > std::numeric_limits<DWORD>::max()) return E_INVALIDARG;
            DWORD required = 0;
            if (!CryptBinaryToStringA(bytes, static_cast<DWORD>(size),
                    CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &required) || !required)
                return HRESULT_FROM_WIN32(GetLastError());
            try { encoded.resize(required); }
            catch (...) { return E_OUTOFMEMORY; }
            DWORD actual = required;
            if (!CryptBinaryToStringA(bytes, static_cast<DWORD>(size),
                    CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, encoded.data(), &actual) || !actual)
            {
                SecureZeroMemory(encoded.data(), encoded.size());
                encoded.clear();
                return HRESULT_FROM_WIN32(GetLastError());
            }
            if (encoded.back() == '\0') encoded.pop_back();
            return S_OK;
        }

        HRESULT BuildRecord(const std::string& binding, const CompanionLocalIdentity& identity,
            std::string_view phase, const CompanionPairSetupIdentity* peer,
            uint8_t pairingAuthType, std::string& json)
        {
            json.clear();
            if (!IsBinding(binding) || !IsUuid(identity.Identifier) ||
                (pairingAuthType != 0 && pairingAuthType != 8) ||
                (phase != "pending" && phase != "result") ||
                (phase == "result" && (!peer || !peer->IsVerified() ||
                    peer->VerifiedPeerProofTlv.size() < 4 || peer->VerifiedPeerProofTlv.size() > 4096 ||
                    peer->Identifier.empty() || peer->Identifier.size() > 256)))
                return E_INVALIDARG;
            std::string privateSeed, publicKey, localAltIrk, peerProof;
            HRESULT hr = Base64(identity.PrivateSeed.data(), identity.PrivateSeed.size(), privateSeed);
            if (SUCCEEDED(hr)) hr = Base64(identity.PublicKey.data(), identity.PublicKey.size(), publicKey);
            if (SUCCEEDED(hr) && identity.HasDeviceIrk())
                hr = Base64(identity.DeviceIrk.data(), identity.DeviceIrk.size(), localAltIrk);
            if (SUCCEEDED(hr) && peer) hr = Base64(peer->VerifiedPeerProofTlv.data(),
                peer->VerifiedPeerProofTlv.size(), peerProof);
            if (FAILED(hr))
            {
                if (!privateSeed.empty()) SecureZeroMemory(privateSeed.data(), privateSeed.size());
                if (!publicKey.empty()) SecureZeroMemory(publicKey.data(), publicKey.size());
                if (!localAltIrk.empty()) SecureZeroMemory(localAltIrk.data(), localAltIrk.size());
                if (!peerProof.empty()) SecureZeroMemory(peerProof.data(), peerProof.size());
                return hr;
            }
            try
            {
                using namespace winrt::Windows::Data::Json;
                JsonObject record;
                record.Insert(L"version", JsonValue::CreateNumberValue(1));
                record.Insert(L"usb_binding", JsonValue::CreateStringValue(winrt::to_hstring(binding)));
                record.Insert(L"phase", JsonValue::CreateStringValue(winrt::to_hstring(phase)));
                record.Insert(L"protocol", JsonValue::CreateStringValue(L"companion"));
                record.Insert(L"pairing_auth_type", JsonValue::CreateNumberValue(pairingAuthType));
                record.Insert(L"host_identifier", JsonValue::CreateStringValue(winrt::to_hstring(identity.Identifier)));
                record.Insert(L"host_private_key", JsonValue::CreateStringValue(winrt::to_hstring(privateSeed)));
                record.Insert(L"host_public_key", JsonValue::CreateStringValue(winrt::to_hstring(publicKey)));
                if (!localAltIrk.empty())
                    record.Insert(L"local_alt_irk", JsonValue::CreateStringValue(winrt::to_hstring(localAltIrk)));
                if (phase == "result")
                {
                    record.Insert(L"m6_aead_verified", JsonValue::CreateBooleanValue(true));
                    record.Insert(L"peer_signature_verified", JsonValue::CreateBooleanValue(true));
                    if (pairingAuthType == 8)
                    {
                        record.Insert(L"peer_identity_category", JsonValue::CreateNumberValue(13));
                        record.Insert(L"peer_identity_trusted", JsonValue::CreateBooleanValue(true));
                    }
                    record.Insert(L"peer_proof_tlv", JsonValue::CreateStringValue(winrt::to_hstring(peerProof)));
                }
                const auto hjson = record.Stringify();
                json = winrt::to_string(hjson);
                record.Clear();
            }
            catch (const winrt::hresult_error& error) { hr = error.code(); }
            catch (const std::bad_alloc&) { hr = E_OUTOFMEMORY; }
            catch (...) { hr = E_FAIL; }
            if (!privateSeed.empty()) SecureZeroMemory(privateSeed.data(), privateSeed.size());
            if (!publicKey.empty()) SecureZeroMemory(publicKey.data(), publicKey.size());
            if (!localAltIrk.empty()) SecureZeroMemory(localAltIrk.data(), localAltIrk.size());
            if (!peerProof.empty()) SecureZeroMemory(peerProof.data(), peerProof.size());
            if (FAILED(hr) || json.empty() || json.size() > MaximumRecordBytes)
            {
                if (!json.empty()) SecureZeroMemory(json.data(), json.size());
                json.clear();
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
            }
            return S_OK;
        }

        HRESULT WriteProtectedNewFile(const std::wstring& path, std::string& clearText)
        {
            if (path.empty() || clearText.empty() || clearText.size() > MaximumRecordBytes)
                return E_INVALIDARG;
            const auto separator = path.find_last_of(L"\\/");
            if (separator == std::wstring::npos) return E_INVALIDARG;
            const std::wstring parent = path.substr(0, separator);
            const DWORD attributes = GetFileAttributesW(parent.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return E_ACCESSDENIED;

            DATA_BLOB input{ static_cast<DWORD>(clearText.size()),
                reinterpret_cast<BYTE*>(clearText.data()) };
            DATA_BLOB protectedBlob{};
            if (!CryptProtectData(&input, L"OpenSidecar Companion credential", nullptr,
                    nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &protectedBlob))
                return HRESULT_FROM_WIN32(GetLastError());
            BlobWiper protectedWiper{ protectedBlob };
            if (!protectedBlob.pbData || !protectedBlob.cbData || protectedBlob.cbData > MaximumRecordBytes)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

            DATA_BLOB protectedInput{ protectedBlob.cbData, protectedBlob.pbData };
            DATA_BLOB roundTrip{};
            if (!CryptUnprotectData(&protectedInput, nullptr, nullptr, nullptr, nullptr,
                    CRYPTPROTECT_UI_FORBIDDEN, &roundTrip)) return HRESULT_FROM_WIN32(GetLastError());
            BlobWiper roundTripWiper{ roundTrip };
            if (!roundTrip.pbData || roundTrip.cbData != clearText.size() ||
                std::memcmp(roundTrip.pbData, clearText.data(), clearText.size()) != 0)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

            std::array<wchar_t, 8> randomSuffix{};
            if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(randomSuffix.data()),
                    static_cast<ULONG>(sizeof(randomSuffix)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                return E_FAIL;
            constexpr wchar_t digits[] = L"0123456789abcdef";
            std::wstring temporary = path + L".tmp.";
            for (const uint8_t value : std::array<uint8_t, 4>{
                    static_cast<uint8_t>(randomSuffix[0]), static_cast<uint8_t>(randomSuffix[1]),
                    static_cast<uint8_t>(randomSuffix[2]), static_cast<uint8_t>(randomSuffix[3])})
            {
                temporary.push_back(digits[value >> 4]);
                temporary.push_back(digits[value & 0x0f]);
            }
            SecureZeroMemory(randomSuffix.data(), sizeof(randomSuffix));
            HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY, nullptr);
            if (file == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError());
            HRESULT hr = S_OK;
            DWORD offset = 0;
            while (offset < protectedBlob.cbData)
            {
                DWORD written = 0;
                const DWORD remaining = protectedBlob.cbData - offset;
                if (!WriteFile(file, protectedBlob.pbData + offset, remaining, &written, nullptr) ||
                    written == 0)
                {
                    const DWORD error = GetLastError();
                    hr = HRESULT_FROM_WIN32(error ? error : ERROR_WRITE_FAULT);
                    break;
                }
                offset += written;
            }
            if (SUCCEEDED(hr) && !FlushFileBuffers(file)) hr = HRESULT_FROM_WIN32(GetLastError());
            CloseHandle(file);
            if (SUCCEEDED(hr) && !MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_WRITE_THROUGH))
                hr = HRESULT_FROM_WIN32(GetLastError());
            if (FAILED(hr)) DeleteFileW(temporary.c_str());
            return hr;
        }
    }

    CompanionLocalIdentity::~CompanionLocalIdentity()
    {
        SecureZeroMemory(PrivateSeed.data(), PrivateSeed.size());
        SecureZeroMemory(PublicKey.data(), PublicKey.size());
        SecureZeroMemory(DeviceIrk.data(), DeviceIrk.size());
        if (!Identifier.empty()) SecureZeroMemory(Identifier.data(), Identifier.size());
        if (m_seedLocked) VirtualUnlock(PrivateSeed.data(), PrivateSeed.size());
        if (m_irkLocked) VirtualUnlock(DeviceIrk.data(), DeviceIrk.size());
    }

    HRESULT GenerateCompanionLocalIdentity(CompanionLocalIdentity& identity)
    {
        if (!identity.Identifier.empty() || identity.m_seedLocked || identity.m_irkAvailable)
            return E_UNEXPECTED;
        if (sodium_init() < 0) return E_FAIL;
        if (BCryptGenRandom(nullptr, identity.DeviceIrk.data(),
                static_cast<ULONG>(identity.DeviceIrk.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            return E_FAIL;
        if (!VirtualLock(identity.DeviceIrk.data(), identity.DeviceIrk.size()))
        {
            SecureZeroMemory(identity.DeviceIrk.data(), identity.DeviceIrk.size());
            return HRESULT_FROM_WIN32(GetLastError());
        }
        identity.m_irkLocked = true;
        identity.m_irkAvailable = true;
        if (BCryptGenRandom(nullptr, identity.PrivateSeed.data(),
                static_cast<ULONG>(identity.PrivateSeed.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            return E_FAIL;
        if (!VirtualLock(identity.PrivateSeed.data(), identity.PrivateSeed.size()))
        {
            SecureZeroMemory(identity.PrivateSeed.data(), identity.PrivateSeed.size());
            return HRESULT_FROM_WIN32(GetLastError());
        }
        identity.m_seedLocked = true;
        std::array<uint8_t, crypto_sign_ed25519_SECRETKEYBYTES> secretKey{};
        const int keyStatus = crypto_sign_ed25519_seed_keypair(identity.PublicKey.data(),
            secretKey.data(), identity.PrivateSeed.data());
        sodium_memzero(secretKey.data(), secretKey.size());
        if (keyStatus != 0)
        {
            SecureZeroMemory(identity.PrivateSeed.data(), identity.PrivateSeed.size());
            SecureZeroMemory(identity.PublicKey.data(), identity.PublicKey.size());
            return E_FAIL;
        }
        GUID guid{};
        HRESULT hr = CoCreateGuid(&guid);
        if (FAILED(hr)) return hr;
        wchar_t text[40]{};
        const int written = StringFromGUID2(guid, text, static_cast<int>(std::size(text)));
        SecureZeroMemory(&guid, sizeof(guid));
        if (written != 39) return E_FAIL;
        try
        {
            std::wstring_view view(text + 1, 36);
            identity.Identifier = winrt::to_string(winrt::hstring(view));
            std::transform(identity.Identifier.begin(), identity.Identifier.end(), identity.Identifier.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        }
        catch (...) { return E_FAIL; }
        SecureZeroMemory(text, sizeof(text));
        return IsUuid(identity.Identifier) ? S_OK : E_FAIL;
    }

    HRESULT CreateCompanionLocalIdentitySigner(const CompanionLocalIdentity& identity,
        CompanionIdentitySigner& signer)
    {
        return CreateSodiumEd25519IdentitySigner(identity.PrivateSeed.data(), identity.PrivateSeed.size(),
            identity.PublicKey, signer);
    }

    HRESULT BuildCompanionClientInfoWithAltIrk(const CompanionLocalIdentity& identity,
        const RapportOpackValue& clientInfo, RapportOpackValue& result)
    {
        result = {};
        if (!identity.HasDeviceIrk() || clientInfo.Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;
        for (const auto& entry : clientInfo.Dictionary)
            if (entry.first == "altIRK") return E_INVALIDARG;
        try
        {
            result = clientInfo;
            result.Dictionary.emplace_back("altIRK",
                RapportOpackValue::Data(std::vector<uint8_t>(identity.DeviceIrk.begin(), identity.DeviceIrk.end())));
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            result = {};
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            result = {};
            return E_FAIL;
        }
    }

    HRESULT SaveCompanionPendingCredential(const std::wstring& path,
        const std::string& usbBinding, const CompanionLocalIdentity& identity,
        uint8_t pairingAuthType)
    {
        std::string json;
        HRESULT hr = BuildRecord(usbBinding, identity, "pending", nullptr, pairingAuthType, json);
        if (SUCCEEDED(hr)) hr = WriteProtectedNewFile(path, json);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        return hr;
    }

    HRESULT SaveCompanionResultCredential(const std::wstring& path,
        const std::string& usbBinding, const CompanionLocalIdentity& identity,
        const CompanionPairSetupIdentity& verifiedPeer, uint8_t pairingAuthType)
    {
        std::string json;
        HRESULT hr = BuildRecord(usbBinding, identity, "result", &verifiedPeer, pairingAuthType, json);
        if (SUCCEEDED(hr)) hr = WriteProtectedNewFile(path, json);
        if (!json.empty()) SecureZeroMemory(json.data(), json.size());
        return hr;
    }
}
