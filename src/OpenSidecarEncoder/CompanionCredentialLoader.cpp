#include "CompanionCredentialLoader.h"

#include "SodiumEd25519.h"

#include <Windows.h>
#include <wincrypt.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/base.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <limits>
#include <string>
#include <vector>

#pragma comment(lib, "crypt32.lib")

namespace OpenSidecar
{
    HRESULT ValidateSameUserDpapiWorkerContext() noexcept
    {
        HANDLE threadToken = nullptr;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &threadToken))
        {
            CloseHandle(threadToken);
            return E_ACCESSDENIED;
        }
        const DWORD threadError = GetLastError();
        if (threadError != ERROR_NO_TOKEN)
            return HRESULT_FROM_WIN32(threadError);

        HANDLE processToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &processToken))
            return HRESULT_FROM_WIN32(GetLastError());
        DWORD tokenUserSize = 0;
        if (GetTokenInformation(processToken, TokenUser, nullptr, 0, &tokenUserSize) ||
            GetLastError() != ERROR_INSUFFICIENT_BUFFER || tokenUserSize == 0)
        {
            const DWORD error = GetLastError();
            CloseHandle(processToken);
            return HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
        }
        std::vector<uint8_t> tokenUserStorage;
        try { tokenUserStorage.resize(tokenUserSize); }
        catch (...) { CloseHandle(processToken); return E_OUTOFMEMORY; }
        HRESULT result = E_ACCESSDENIED;
        if (GetTokenInformation(processToken, TokenUser, tokenUserStorage.data(),
                tokenUserSize, &tokenUserSize))
        {
            const auto* user = reinterpret_cast<const TOKEN_USER*>(tokenUserStorage.data());
            const bool serviceIdentity = IsWellKnownSid(user->User.Sid, WinLocalSystemSid) ||
                IsWellKnownSid(user->User.Sid, WinLocalServiceSid) ||
                IsWellKnownSid(user->User.Sid, WinNetworkServiceSid);
            result = serviceIdentity ? E_ACCESSDENIED : S_OK;
        }
        else result = HRESULT_FROM_WIN32(GetLastError());
        CloseHandle(processToken);
        SecureZeroMemory(tokenUserStorage.data(), tokenUserStorage.size());
        return result;
    }

    namespace
    {
        constexpr size_t MaximumCredentialBytes = 65536;
        constexpr size_t MaximumIdentityBytes = 256;

        class SecureBytes final
        {
        public:
            explicit SecureBytes(size_t size) : Bytes(size) {}
            ~SecureBytes()
            {
                if (!Bytes.empty()) SecureZeroMemory(Bytes.data(), Bytes.size());
            }
            std::vector<uint8_t> Bytes;
        };

        class WipeString final
        {
        public:
            explicit WipeString(std::string& value) : Value(value) {}
            ~WipeString()
            {
                if (!Value.empty()) SecureZeroMemory(Value.data(), Value.size());
            }
            std::string& Value;
        };

        class DataBlobGuard final
        {
        public:
            explicit DataBlobGuard(DATA_BLOB& blob) : Blob(blob) {}
            ~DataBlobGuard()
            {
                if (Blob.pbData)
                {
                    if (Blob.cbData) SecureZeroMemory(Blob.pbData, Blob.cbData);
                    LocalFree(Blob.pbData);
                }
            }
            DATA_BLOB& Blob;
        };

        bool IsHexBinding(const std::string& value)
        {
            return value.size() == 64 && std::all_of(value.begin(), value.end(),
                [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
        }

        bool IsUuid(const std::string& value)
        {
            if (value.size() != 36) return false;
            for (size_t index = 0; index < value.size(); ++index)
            {
                if (index == 8 || index == 13 || index == 18 || index == 23)
                {
                    if (value[index] != '-') return false;
                }
                else if (!((value[index] >= '0' && value[index] <= '9') ||
                    (value[index] >= 'a' && value[index] <= 'f'))) return false;
            }
            return true;
        }

        HRESULT ReadProtectedFile(const std::wstring& path, std::vector<uint8_t>& bytes)
        {
            bytes.clear();
            HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (file == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError());

            BY_HANDLE_FILE_INFORMATION information{};
            LARGE_INTEGER length{};
            HRESULT result = S_OK;
            if (!GetFileInformationByHandle(file, &information) ||
                (information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
                !GetFileSizeEx(file, &length) || length.QuadPart <= 0 ||
                length.QuadPart > static_cast<LONGLONG>(MaximumCredentialBytes))
            {
                result = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            else
            {
                try { bytes.resize(static_cast<size_t>(length.QuadPart)); }
                catch (...) { result = E_OUTOFMEMORY; }
            }

            if (SUCCEEDED(result))
            {
                DWORD read = 0;
                const BOOL readOk = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
                const DWORD readError = readOk ? (read == bytes.size() ? ERROR_SUCCESS : ERROR_HANDLE_EOF) : GetLastError();
                if (!readOk || read != bytes.size())
                {
                    SecureZeroMemory(bytes.data(), bytes.size());
                    bytes.clear();
                    result = HRESULT_FROM_WIN32(readError ? readError : ERROR_HANDLE_EOF);
                }
            }
            CloseHandle(file);
            return result;
        }

        HRESULT ReadJsonString(const winrt::Windows::Data::Json::JsonObject& object,
            const wchar_t* name, std::string& value)
        {
            using winrt::Windows::Data::Json::JsonValueType;
            if (!object.HasKey(name)) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const auto jsonValue = object.GetNamedValue(name);
            if (jsonValue.ValueType() != JsonValueType::String)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const auto text = jsonValue.GetString();
            value = winrt::to_string(text);
            return S_OK;
        }

        HRESULT DecodeBase64(const std::string& encoded, size_t expectedSize,
            SecureBytes& decoded)
        {
            if (encoded.empty() || encoded.size() > MaximumCredentialBytes ||
                encoded.size() > std::numeric_limits<DWORD>::max()) return E_INVALIDARG;
            DWORD required = 0;
            if (!CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()),
                    CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, nullptr, &required, nullptr, nullptr) ||
                required != expectedSize || decoded.Bytes.size() != expectedSize)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            DWORD actual = required;
            if (!CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()),
                    CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, decoded.Bytes.data(), &actual, nullptr, nullptr) ||
                actual != expectedSize)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            return S_OK;
        }

        HRESULT ReadVerifiedFlag(const winrt::Windows::Data::Json::JsonObject& object,
            const wchar_t* name)
        {
            using winrt::Windows::Data::Json::JsonValueType;
            if (!object.HasKey(name)) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            const auto value = object.GetNamedValue(name);
            return value.ValueType() == JsonValueType::Boolean && value.GetBoolean()
                ? S_OK : E_ACCESSDENIED;
        }

        HRESULT LoadProtectedRecord(const std::wstring& credentialFile,
            winrt::Windows::Data::Json::JsonObject& record)
        {
            std::vector<uint8_t> protectedBytes;
            HRESULT hr = ReadProtectedFile(credentialFile, protectedBytes);
            if (FAILED(hr)) return hr;

            DATA_BLOB protectedInput{ static_cast<DWORD>(protectedBytes.size()), protectedBytes.data() };
            DATA_BLOB clearBlob{};
            if (!CryptUnprotectData(&protectedInput, nullptr, nullptr, nullptr, nullptr,
                    CRYPTPROTECT_UI_FORBIDDEN, &clearBlob))
            {
                SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
                return HRESULT_FROM_WIN32(GetLastError());
            }
            DataBlobGuard clearGuard(clearBlob);
            if (!clearBlob.pbData || !clearBlob.cbData || clearBlob.cbData > MaximumCredentialBytes)
            {
                SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }

            SecureBytes clear(clearBlob.cbData);
            std::copy_n(clearBlob.pbData, clearBlob.cbData, clear.Bytes.data());
            SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
            try
            {
                std::string json(reinterpret_cast<const char*>(clear.Bytes.data()), clear.Bytes.size());
                WipeString wipeJson(json);
                auto jsonText = winrt::to_hstring(json);
                SecureZeroMemory(json.data(), json.size());
                json.clear();
                record = winrt::Windows::Data::Json::JsonObject::Parse(jsonText);
                jsonText = {};
                return S_OK;
            }
            catch (const winrt::hresult_error& error) { return error.code(); }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }
        }

        template<class PairVerifySession>
        HRESULT ValidateRecord(winrt::Windows::Data::Json::JsonObject& record,
            const std::string& binding, PairVerifySession& session,
            bool allowPublicPairSetup = false)
        {
            using winrt::Windows::Data::Json::JsonValueType;
            if (!record.HasKey(L"version") ||
                record.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                record.GetNamedNumber(L"version") != 1.0 ||
                !record.HasKey(L"phase") ||
                record.GetNamedValue(L"phase").ValueType() != JsonValueType::String ||
                record.GetNamedString(L"phase") != L"result")
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

            std::string value;
            HRESULT hr = ReadJsonString(record, L"usb_binding", value);
            if (FAILED(hr) || value != binding) return E_ACCESSDENIED;
            hr = ReadJsonString(record, L"protocol", value);
            if (FAILED(hr) || value != "companion") return E_ACCESSDENIED;
            if (!record.HasKey(L"pairing_auth_type") ||
                record.GetNamedValue(L"pairing_auth_type").ValueType() != JsonValueType::Number)
                return E_ACCESSDENIED;
            const double pairingAuthType = record.GetNamedNumber(L"pairing_auth_type");
            const bool publicPairSetup = pairingAuthType == 0.0;
            if (pairingAuthType != 8.0 &&
                (!publicPairSetup || !allowPublicPairSetup ||
                    record.HasKey(L"peer_identity_category") ||
                    record.HasKey(L"peer_identity_trusted")))
                return E_ACCESSDENIED;
            if (!publicPairSetup && (!record.HasKey(L"peer_identity_category") ||
                record.GetNamedValue(L"peer_identity_category").ValueType() != JsonValueType::Number ||
                record.GetNamedNumber(L"peer_identity_category") != 13.0))
                return E_ACCESSDENIED;

            const std::vector<const wchar_t*> requiredFlags = publicPairSetup
                ? std::vector<const wchar_t*>{ L"m6_aead_verified", L"peer_signature_verified" }
                : std::vector<const wchar_t*>{ L"m6_aead_verified", L"peer_signature_verified", L"peer_identity_trusted" };
            for (const wchar_t* flag : requiredFlags)
            {
                hr = ReadVerifiedFlag(record, flag);
                if (FAILED(hr)) return hr;
            }

            std::string identity, privateBase64, publicBase64, peerProofBase64;
            WipeString wipePrivate(privateBase64), wipePublic(publicBase64), wipePeerProof(peerProofBase64);
            hr = ReadJsonString(record, L"host_identifier", identity);
            if (FAILED(hr) || identity.empty() || identity.size() > MaximumIdentityBytes) return E_INVALIDARG;
            hr = ReadJsonString(record, L"host_private_key", privateBase64);
            if (FAILED(hr)) return hr;
            hr = ReadJsonString(record, L"host_public_key", publicBase64);
            if (FAILED(hr)) { SecureZeroMemory(privateBase64.data(), privateBase64.size()); return hr; }
            hr = ReadJsonString(record, L"peer_proof_tlv", peerProofBase64);
            if (FAILED(hr))
            {
                SecureZeroMemory(privateBase64.data(), privateBase64.size());
                SecureZeroMemory(publicBase64.data(), publicBase64.size());
                return hr;
            }
            // Release secret-bearing JSON values as soon as their byte copies
            // have been obtained. The decoded seed is separately zeroed below.
            record.Remove(L"host_private_key");
            record.Remove(L"host_public_key");
            record.Remove(L"peer_proof_tlv");
            if (record.HasKey(L"local_alt_irk")) record.Remove(L"local_alt_irk");

            SecureBytes seed(32), publicKeyBytes(32);
            hr = DecodeBase64(privateBase64, seed.Bytes.size(), seed);
            SecureZeroMemory(privateBase64.data(), privateBase64.size());
            if (SUCCEEDED(hr)) hr = DecodeBase64(publicBase64, publicKeyBytes.Bytes.size(), publicKeyBytes);
            SecureZeroMemory(publicBase64.data(), publicBase64.size());
            if (SUCCEEDED(hr))
            {
                SecureBytes decodedProof(0);
                DWORD proofSize = 0;
                if (peerProofBase64.empty() || peerProofBase64.size() > MaximumCredentialBytes ||
                    !CryptStringToBinaryA(peerProofBase64.data(), static_cast<DWORD>(peerProofBase64.size()),
                        CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, nullptr, &proofSize, nullptr, nullptr) ||
                    proofSize < 4 || proofSize > 4096)
                    hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                else
                {
                    decodedProof.Bytes.resize(proofSize);
                    DWORD actual = proofSize;
                    if (!CryptStringToBinaryA(peerProofBase64.data(), static_cast<DWORD>(peerProofBase64.size()),
                            CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, decodedProof.Bytes.data(), &actual, nullptr, nullptr) ||
                        actual != proofSize) hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    else
                    {
                        std::vector<CompanionTlvItem> fields;
                        hr = DecodeCompanionTlv8(decodedProof.Bytes.data(), decodedProof.Bytes.size(), fields);
                        const CompanionTlvItem* peerId = nullptr;
                        const CompanionTlvItem* peerKey = nullptr;
                        const CompanionTlvItem* signature = nullptr;
                        for (const auto& field : fields)
                        {
                            if (field.Tag == 1) { if (peerId) { hr = E_INVALIDARG; break; } peerId = &field; }
                            if (field.Tag == 3) { if (peerKey) { hr = E_INVALIDARG; break; } peerKey = &field; }
                            if (field.Tag == 10) { if (signature) { hr = E_INVALIDARG; break; } signature = &field; }
                        }
                        if (SUCCEEDED(hr) && (!peerId || peerId->Value.empty() || peerId->Value.size() > MaximumIdentityBytes ||
                            !peerKey || peerKey->Value.size() != 32 || !signature || signature->Value.size() != 64))
                            hr = E_INVALIDARG;
                        if (SUCCEEDED(hr))
                        {
                            CompanionSigningPublicKey trustedPeer{}, expectedHostPublic{};
                            std::copy(peerKey->Value.begin(), peerKey->Value.end(), trustedPeer.begin());
                            std::copy(publicKeyBytes.Bytes.begin(), publicKeyBytes.Bytes.end(), expectedHostPublic.begin());
                            CompanionIdentitySigner signer;
                            hr = CreateSodiumEd25519IdentitySigner(seed.Bytes.data(), seed.Bytes.size(),
                                expectedHostPublic, signer);
                            if (SUCCEEDED(hr))
                                hr = session.Initialize(reinterpret_cast<const uint8_t*>(identity.data()), identity.size(),
                                    peerId->Value.data(), peerId->Value.size(), trustedPeer, 8,
                                    std::move(signer), CreateSodiumEd25519PeerVerifier());
                            SecureZeroMemory(trustedPeer.data(), trustedPeer.size());
                            SecureZeroMemory(expectedHostPublic.data(), expectedHostPublic.size());
                        }
                    }
                }
                SecureZeroMemory(peerProofBase64.data(), peerProofBase64.size());
                return hr;
            }
            SecureZeroMemory(peerProofBase64.data(), peerProofBase64.size());
            return hr;
        }

        template<class PairVerifySession>
        HRESULT ValidateImportedRecord(winrt::Windows::Data::Json::JsonObject& record,
            const std::string& binding, PairVerifySession& session)
        {
            // Exact schema: imported pinning is not evidence of Pair Setup M6,
            // peer identity category, or receiver-side trust in this host.
            using winrt::Windows::Data::Json::JsonValueType;
            if (record.Size() != 10 || !record.HasKey(L"version") ||
                record.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                record.GetNamedNumber(L"version") != 1.0)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            for (const auto& field : std::vector<std::pair<const wchar_t*, const char*>>{
                    { L"phase", "operator_import" }, { L"protocol", "companion" },
                    { L"trust_source", "operator_supplied_peer_key" } })
            {
                std::string value;
                const HRESULT hr = ReadJsonString(record, field.first, value);
                if (FAILED(hr) || value != field.second) return E_ACCESSDENIED;
            }
            std::string actualBinding, hostId, peerId, seedText, hostKeyText, peerKeyText;
            WipeString wipeHostId(hostId), wipePeerId(peerId), wipeSeed(seedText),
                wipeHostKey(hostKeyText), wipePeerKey(peerKeyText);
            HRESULT hr = ReadJsonString(record, L"usb_binding", actualBinding);
            if (FAILED(hr) || actualBinding != binding) return E_ACCESSDENIED;
            hr = ReadJsonString(record, L"host_identifier", hostId);
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"peer_identifier", peerId);
            if (FAILED(hr) || hostId.empty() || peerId.empty() ||
                hostId.size() > MaximumIdentityBytes || peerId.size() > MaximumIdentityBytes ||
                hostId.find('\0') != std::string::npos || peerId.find('\0') != std::string::npos)
                return E_INVALIDARG;
            hr = ReadJsonString(record, L"host_private_key", seedText);
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"host_public_key", hostKeyText);
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"peer_public_key", peerKeyText);
            record.Clear();
            if (FAILED(hr)) return hr;
            SecureBytes seed(32), hostKey(32), peerKey(32);
            hr = DecodeBase64(seedText, 32, seed);
            if (SUCCEEDED(hr)) hr = DecodeBase64(hostKeyText, 32, hostKey);
            if (SUCCEEDED(hr)) hr = DecodeBase64(peerKeyText, 32, peerKey);
            if (FAILED(hr)) return hr;
            // Reject malformed points before constructing a usable session.
            if (sodium_init() < 0) return E_FAIL;
            if (crypto_core_ed25519_is_valid_point(hostKey.Bytes.data()) != 1 ||
                crypto_core_ed25519_is_valid_point(peerKey.Bytes.data()) != 1)
                return E_INVALIDARG;
            CompanionSigningPublicKey expectedHost{}, trustedPeer{};
            std::copy(hostKey.Bytes.begin(), hostKey.Bytes.end(), expectedHost.begin());
            std::copy(peerKey.Bytes.begin(), peerKey.Bytes.end(), trustedPeer.begin());
            CompanionIdentitySigner signer;
            hr = CreateSodiumEd25519IdentitySigner(seed.Bytes.data(), seed.Bytes.size(), expectedHost, signer);
            if (SUCCEEDED(hr))
                hr = session.Initialize(reinterpret_cast<const uint8_t*>(hostId.data()), hostId.size(),
                    reinterpret_cast<const uint8_t*>(peerId.data()), peerId.size(), trustedPeer, 8,
                    std::move(signer), CreateSodiumEd25519PeerVerifier());
            SecureZeroMemory(expectedHost.data(), expectedHost.size());
            SecureZeroMemory(trustedPeer.data(), trustedPeer.size());
            return hr;
        }

        template<class PairVerifySession>
        HRESULT InitializePairVerifyFromDpapiFile(const std::wstring& credentialFile,
            const std::string& expectedUsbBinding, PairVerifySession& session)
        {
            if (!IsHexBinding(expectedUsbBinding)) return E_INVALIDARG;
            winrt::Windows::Data::Json::JsonObject record;
            HRESULT hr = LoadProtectedRecord(credentialFile, record);
            if (FAILED(hr)) return hr;
            try
            {
                const HRESULT validation = ValidateRecord(record, expectedUsbBinding, session, true);
                record.Clear();
                return validation;
            }
            catch (const winrt::hresult_error& error) { return error.code(); }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }
        }

        template<class PairVerifySession>
        HRESULT InitializeImportedFromDpapiFile(const std::wstring& credentialFile,
            const std::string& expectedUsbBinding, PairVerifySession& session)
        {
            if (!IsHexBinding(expectedUsbBinding)) return E_INVALIDARG;
            HRESULT hr = ValidateSameUserDpapiWorkerContext();
            if (FAILED(hr)) return hr;
            try
            {
                winrt::Windows::Data::Json::JsonObject record;
                hr = LoadProtectedRecord(credentialFile, record);
                if (SUCCEEDED(hr)) hr = ValidateImportedRecord(record, expectedUsbBinding, session);
                record.Clear();
                return hr;
            }
            catch (const winrt::hresult_error& error) { return error.code(); }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }
        }
    }

    HRESULT InitializeCompanionPairVerifyClientFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionPairVerifyClient& client)
    {
        return InitializePairVerifyFromDpapiFile(credentialFile, expectedUsbBinding, client);
    }

    HRESULT InitializeCompanionPairVerifyServerFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionPairVerifyServer& server)
    {
        return InitializePairVerifyFromDpapiFile(credentialFile, expectedUsbBinding, server);
    }

    HRESULT InitializeCompanionImportedClientFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionPairVerifyClient& client, CompanionM3ProofProfile m3Profile)
    {
        const HRESULT hr = InitializeImportedFromDpapiFile(credentialFile, expectedUsbBinding, client);
        if (SUCCEEDED(hr) && m3Profile != CompanionM3ProofProfile::IdentifierAndSignature)
        {
            const HRESULT profileHr = client.SelectM3Profile(m3Profile);
            if (FAILED(profileHr)) { client.Cancel(); return profileHr; }
        }
        return hr;
    }

    HRESULT InitializeCompanionImportedServerFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionPairVerifyServer& server)
    {
        return InitializeImportedFromDpapiFile(credentialFile, expectedUsbBinding, server);
    }

    HRESULT InitializeCompanionPendingIdentityFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity)
    {
        if (!IsHexBinding(expectedUsbBinding) || !identity.Identifier.empty() || identity.m_seedLocked ||
            identity.m_irkLocked || identity.m_irkAvailable)
            return E_INVALIDARG;
        try
        {
            std::vector<uint8_t> protectedBytes;
            HRESULT hr = ReadProtectedFile(credentialFile, protectedBytes);
            if (FAILED(hr)) return hr;
            DATA_BLOB protectedInput{ static_cast<DWORD>(protectedBytes.size()), protectedBytes.data() };
            DATA_BLOB clearBlob{};
            if (!CryptUnprotectData(&protectedInput, nullptr, nullptr, nullptr, nullptr,
                    CRYPTPROTECT_UI_FORBIDDEN, &clearBlob))
            {
                SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
                return HRESULT_FROM_WIN32(GetLastError());
            }
            DataBlobGuard clearGuard(clearBlob);
            if (!clearBlob.pbData || !clearBlob.cbData || clearBlob.cbData > MaximumCredentialBytes)
            {
                SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            SecureBytes clear(clearBlob.cbData);
            std::copy_n(clearBlob.pbData, clearBlob.cbData, clear.Bytes.data());
            SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
            protectedBytes.clear();

            std::string json(reinterpret_cast<const char*>(clear.Bytes.data()), clear.Bytes.size());
            WipeString wipeJson(json);
            auto jsonText = winrt::to_hstring(json);
            SecureZeroMemory(json.data(), json.size());
            json.clear();
            auto record = winrt::Windows::Data::Json::JsonObject::Parse(jsonText);
            jsonText = {};
            using winrt::Windows::Data::Json::JsonValueType;
            const bool hasLocalAltIrk = record.HasKey(L"local_alt_irk");
            if ((record.Size() != 8 && record.Size() != 9) ||
                (record.Size() == 9) != hasLocalAltIrk || !record.HasKey(L"version") ||
                record.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                record.GetNamedNumber(L"version") != 1.0 || !record.HasKey(L"phase") ||
                record.GetNamedValue(L"phase").ValueType() != JsonValueType::String ||
                record.GetNamedString(L"phase") != L"pending" ||
                !record.HasKey(L"pairing_auth_type") ||
                record.GetNamedValue(L"pairing_auth_type").ValueType() != JsonValueType::Number ||
                (record.GetNamedNumber(L"pairing_auth_type") != 8.0 &&
                    record.GetNamedNumber(L"pairing_auth_type") != 0.0))
            {
                record.Clear();
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            std::string binding, protocol, identifier, privateBase64, publicBase64, localAltIrk;
            WipeString wipePrivate(privateBase64), wipePublic(publicBase64), wipeAltIrk(localAltIrk);
            hr = ReadJsonString(record, L"usb_binding", binding);
            if (SUCCEEDED(hr) && binding != expectedUsbBinding) hr = E_ACCESSDENIED;
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"protocol", protocol);
            if (SUCCEEDED(hr) && protocol != "companion") hr = E_ACCESSDENIED;
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"host_identifier", identifier);
            if (SUCCEEDED(hr) && !IsUuid(identifier)) hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"host_private_key", privateBase64);
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"host_public_key", publicBase64);
            if (SUCCEEDED(hr) && hasLocalAltIrk) hr = ReadJsonString(record, L"local_alt_irk", localAltIrk);
            if (FAILED(hr))
            {
                record.Clear();
                return hr;
            }
            record.Remove(L"host_private_key");
            record.Remove(L"host_public_key");
            if (hasLocalAltIrk) record.Remove(L"local_alt_irk");
            record.Clear();

            SecureBytes seed(32), expectedPublic(32);
            SecureBytes localIrk(hasLocalAltIrk ? 16 : 0);
            hr = DecodeBase64(privateBase64, seed.Bytes.size(), seed);
            SecureZeroMemory(privateBase64.data(), privateBase64.size());
            privateBase64.clear();
            if (SUCCEEDED(hr)) hr = DecodeBase64(publicBase64, expectedPublic.Bytes.size(), expectedPublic);
            SecureZeroMemory(publicBase64.data(), publicBase64.size());
            publicBase64.clear();
            if (SUCCEEDED(hr) && hasLocalAltIrk)
                hr = DecodeBase64(localAltIrk, localIrk.Bytes.size(), localIrk);
            SecureZeroMemory(localAltIrk.data(), localAltIrk.size());
            localAltIrk.clear();
            if (FAILED(hr)) return hr;
            if (sodium_init() < 0) return E_FAIL;
            CompanionSigningPublicKey derivedPublic{};
            std::array<uint8_t, crypto_sign_ed25519_SECRETKEYBYTES> secretKey{};
            const int keyStatus = crypto_sign_ed25519_seed_keypair(derivedPublic.data(),
                secretKey.data(), seed.Bytes.data());
            sodium_memzero(secretKey.data(), secretKey.size());
            if (keyStatus != 0 || !std::equal(derivedPublic.begin(), derivedPublic.end(), expectedPublic.Bytes.begin()))
            {
                SecureZeroMemory(derivedPublic.data(), derivedPublic.size());
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            try { identity.Identifier = std::move(identifier); }
            catch (...) { SecureZeroMemory(derivedPublic.data(), derivedPublic.size()); return E_OUTOFMEMORY; }
            if (!VirtualLock(identity.PrivateSeed.data(), identity.PrivateSeed.size()))
            {
                SecureZeroMemory(identity.Identifier.data(), identity.Identifier.size());
                identity.Identifier.clear();
                SecureZeroMemory(derivedPublic.data(), derivedPublic.size());
                return HRESULT_FROM_WIN32(GetLastError());
            }
            if (hasLocalAltIrk && !VirtualLock(identity.DeviceIrk.data(), identity.DeviceIrk.size()))
            {
                const DWORD lockError = GetLastError();
                VirtualUnlock(identity.PrivateSeed.data(), identity.PrivateSeed.size());
                SecureZeroMemory(identity.Identifier.data(), identity.Identifier.size());
                identity.Identifier.clear();
                SecureZeroMemory(derivedPublic.data(), derivedPublic.size());
                return HRESULT_FROM_WIN32(lockError);
            }
            std::copy(seed.Bytes.begin(), seed.Bytes.end(), identity.PrivateSeed.begin());
            std::copy(expectedPublic.Bytes.begin(), expectedPublic.Bytes.end(), identity.PublicKey.begin());
            identity.m_seedLocked = true;
            if (hasLocalAltIrk)
            {
                std::copy(localIrk.Bytes.begin(), localIrk.Bytes.end(), identity.DeviceIrk.begin());
                identity.m_irkLocked = true;
                identity.m_irkAvailable = true;
            }
            SecureZeroMemory(derivedPublic.data(), derivedPublic.size());
            return S_OK;
        }
        catch (const winrt::hresult_error& error) { return error.code(); }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
    }

    HRESULT InitializeCompanionTrustedIdentityFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity)
    {
        if (!IsHexBinding(expectedUsbBinding) || !identity.Identifier.empty() ||
            identity.m_seedLocked || identity.m_irkLocked || identity.m_irkAvailable)
            return E_INVALIDARG;

        // Validate and extract from the same DPAPI snapshot. Reopening the
        // pathname after Pair-Verify validation would permit a file swap to
        // pair the verified peer with a different unverified IRK.
        winrt::Windows::Data::Json::JsonObject record;
        HRESULT hr = LoadProtectedRecord(credentialFile, record);
        if (FAILED(hr)) return hr;
        if (record.Size() != 14)
        {
            record.Clear();
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::string encodedIrk;
        WipeString wipeIrk(encodedIrk);
        hr = ReadJsonString(record, L"local_alt_irk", encodedIrk);
        if (FAILED(hr)) { record.Clear(); return hr; }
        CompanionPairVerifyServer verified;
        hr = ValidateRecord(record, expectedUsbBinding, verified);
        record.Clear();
        if (FAILED(hr)) return hr;
        SecureBytes irk(16);
        hr = DecodeBase64(encodedIrk, irk.Bytes.size(), irk);
        SecureZeroMemory(encodedIrk.data(), encodedIrk.size());
        if (FAILED(hr)) return hr;
        if (!VirtualLock(identity.DeviceIrk.data(), identity.DeviceIrk.size()))
            return HRESULT_FROM_WIN32(GetLastError());
        std::copy(irk.Bytes.begin(), irk.Bytes.end(), identity.DeviceIrk.begin());
        identity.m_irkLocked = true;
        identity.m_irkAvailable = true;
        return S_OK;
    }

    HRESULT InitializeCompanionImportedIrkFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity)
    {
        if (!IsHexBinding(expectedUsbBinding) || !identity.Identifier.empty() ||
            identity.m_seedLocked || identity.m_irkLocked || identity.m_irkAvailable)
            return E_INVALIDARG;

        HRESULT hr = ValidateSameUserDpapiWorkerContext();
        if (FAILED(hr)) return hr;
        try
        {
            winrt::Windows::Data::Json::JsonObject record;
            hr = LoadProtectedRecord(credentialFile, record);
            if (FAILED(hr)) return hr;
            using winrt::Windows::Data::Json::JsonValueType;
            if (record.Size() != 6 || !record.HasKey(L"version") ||
                record.GetNamedValue(L"version").ValueType() != JsonValueType::Number ||
                record.GetNamedNumber(L"version") != 1.0)
            {
                record.Clear();
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            for (const auto& field : std::vector<std::pair<const wchar_t*, const char*>>{
                    { L"phase", "operator_import_irk" }, { L"protocol", "companion" },
                    { L"trust_source", "operator_supplied_peer_key" } })
            {
                std::string value;
                hr = ReadJsonString(record, field.first, value);
                if (FAILED(hr) || value != field.second)
                {
                    record.Clear();
                    return E_ACCESSDENIED;
                }
            }
            std::string actualBinding, encodedIrk;
            WipeString wipeIrk(encodedIrk);
            hr = ReadJsonString(record, L"usb_binding", actualBinding);
            if (SUCCEEDED(hr) && actualBinding != expectedUsbBinding) hr = E_ACCESSDENIED;
            if (SUCCEEDED(hr)) hr = ReadJsonString(record, L"local_alt_irk", encodedIrk);
            if (record.HasKey(L"local_alt_irk")) record.Remove(L"local_alt_irk");
            record.Clear();
            if (FAILED(hr)) return hr;
            SecureBytes irk(16);
            hr = DecodeBase64(encodedIrk, irk.Bytes.size(), irk);
            SecureZeroMemory(encodedIrk.data(), encodedIrk.size());
            if (FAILED(hr)) return hr;
            if (!VirtualLock(identity.DeviceIrk.data(), identity.DeviceIrk.size()))
                return HRESULT_FROM_WIN32(GetLastError());
            std::copy(irk.Bytes.begin(), irk.Bytes.end(), identity.DeviceIrk.begin());
            identity.m_irkLocked = true;
            identity.m_irkAvailable = true;
            return S_OK;
        }
        catch (const winrt::hresult_error& error) { return error.code(); }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
    }
}
