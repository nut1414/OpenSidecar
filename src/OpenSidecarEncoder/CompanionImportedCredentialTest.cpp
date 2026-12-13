#include "CompanionCredentialLoader.h"
#include <Windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/base.h>
#include <sodium.h>
#include <array>
#include <string>
#include <stdexcept>
#include <vector>

using namespace OpenSidecar;
using namespace winrt::Windows::Data::Json;

namespace
{
    std::string Base64(const uint8_t* data, size_t length)
    {
        DWORD count = 0;
        if (!CryptBinaryToStringA(data, static_cast<DWORD>(length), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                nullptr, &count)) throw std::runtime_error("base64");
        std::string result(count, '\0');
        if (!CryptBinaryToStringA(data, static_cast<DWORD>(length), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                result.data(), &count)) throw std::runtime_error("base64");
        result.resize(count);
        while (!result.empty() && result.back() == '\0') result.pop_back();
        return result;
    }

    JsonObject Record(const std::string& hostId, const std::string& peerId,
        const std::array<uint8_t, 32>& seed, const std::array<uint8_t, 32>& hostKey,
        const std::array<uint8_t, 32>& peerKey)
    {
        JsonObject record;
        record.SetNamedValue(L"version", JsonValue::CreateNumberValue(1));
        for (const auto& field : std::vector<std::pair<const wchar_t*, std::string>>{
                {L"phase", "operator_import"}, {L"protocol", "companion"},
                {L"trust_source", "operator_supplied_peer_key"}, {L"usb_binding", std::string(64, 'a')},
                {L"host_identifier", hostId}, {L"peer_identifier", peerId},
                {L"host_private_key", Base64(seed.data(), seed.size())},
                {L"host_public_key", Base64(hostKey.data(), hostKey.size())},
                {L"peer_public_key", Base64(peerKey.data(), peerKey.size())}})
            record.SetNamedValue(field.first, JsonValue::CreateStringValue(winrt::to_hstring(field.second)));
        return record;
    }

    std::wstring WriteFixture(const std::wstring& folder, unsigned number, const JsonObject& record)
    {
        std::string json = winrt::to_string(record.Stringify());
        DATA_BLOB input{static_cast<DWORD>(json.size()), reinterpret_cast<BYTE*>(json.data())}, output{};
        const BOOL ok = CryptProtectData(&input, L"Synthetic imported identity test", nullptr, nullptr,
            nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output);
        SecureZeroMemory(json.data(), json.size());
        if (!ok) throw std::runtime_error("dpapi");
        const std::wstring path = folder + L"\\fixture-" + std::to_wstring(number) + L".dpapi";
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD written = 0;
        const bool saved = file != INVALID_HANDLE_VALUE &&
            WriteFile(file, output.pbData, output.cbData, &written, nullptr) && written == output.cbData;
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        SecureZeroMemory(output.pbData, output.cbData);
        LocalFree(output.pbData);
        if (!saved) throw std::runtime_error("fixture write");
        return path;
    }
}

bool TestCompanionImportedCredentials()
{
    try
    {
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        struct Apartment final { ~Apartment() { winrt::uninit_apartment(); } } apartment;
        if (sodium_init() < 0) return false;
        // Deterministic synthetic keys only. Fixtures are retained, never deleted.
        std::array<uint8_t, 32> aSeed{}, bSeed{}, aKey{}, bKey{};
        std::array<uint8_t, 64> secret{};
        aSeed.fill(0x41); bSeed.fill(0x42);
        if (crypto_sign_seed_keypair(aKey.data(), secret.data(), aSeed.data()) ||
            crypto_sign_seed_keypair(bKey.data(), secret.data(), bSeed.data())) return false;
        SecureZeroMemory(secret.data(), secret.size());
        GUID guid{};
        wchar_t suffix[40]{};
        if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, suffix, 40)) return false;
        const std::wstring folder = std::wstring(L"build\\imported-credential-test-") + suffix;
        if (!CreateDirectoryW(folder.c_str(), nullptr)) return false;
        unsigned fixture = 0;
        auto a = Record("synthetic-host", "synthetic-peer", aSeed, aKey, bKey);
        auto b = Record("synthetic-peer", "synthetic-host", bSeed, bKey, aKey);
        const auto aPath = WriteFixture(folder, fixture++, a);
        const auto bPath = WriteFixture(folder, fixture++, b);
        const std::string binding(64, 'a');
        CompanionPairVerifyClient client, enrollmentOnly, wrongBinding;
        CompanionPairVerifyServer server;
        if (FAILED(InitializeCompanionImportedClientFromDpapiFile(aPath, binding, client)) ||
            FAILED(InitializeCompanionImportedServerFromDpapiFile(bPath, binding, server)) ||
            SUCCEEDED(InitializeCompanionPairVerifyClientFromDpapiFile(aPath, binding, enrollmentOnly)) ||
            enrollmentOnly.State() != CompanionPairVerifyState::Empty ||
            SUCCEEDED(InitializeCompanionImportedClientFromDpapiFile(aPath, std::string(64, 'b'), wrongBinding)) ||
            wrongBinding.State() != CompanionPairVerifyState::Empty) return false;
        CompanionPairVerifyM1 m1;
        std::vector<uint8_t> m2, m3, m4;
        RapportX25519Key aSend{}, aReceive{}, bSend{}, bReceive{};
        std::array<uint8_t, 64> aProof{}, bProof{};
        if (FAILED(client.Start(m1)) ||
            FAILED(server.ReceiveM1Frame(m1.WireFrame.data(), m1.WireFrame.size(), m2)) ||
            FAILED(client.ReceiveM2Frame(m2.data(), m2.size(), m3)) ||
            FAILED(server.ReceiveM3Frame(m3.data(), m3.size(), m4)) ||
            FAILED(server.FinishM4Write(false, bSend, bReceive, bProof)) ||
            FAILED(client.FinishM4Frame(m4.data(), m4.size(), false, aSend, aReceive, aProof)) ||
            aSend != bReceive || aReceive != bSend ||
            !client.VerifiedPeerSigningKey() || *client.VerifiedPeerSigningKey() != bKey ||
            !server.VerifiedPeerSigningKey() || *server.VerifiedPeerSigningKey() != aKey) return false;
        for (unsigned scenario = 0; scenario < 8; ++scenario)
        {
            auto invalid = Record("synthetic-host", "synthetic-peer", aSeed, aKey, bKey);
            switch (scenario)
            {
            case 0: invalid.SetNamedValue(L"phase", JsonValue::CreateStringValue(L"identity_import")); break;
            case 1: invalid.SetNamedValue(L"host_public_key", JsonValue::CreateStringValue(winrt::to_hstring(Base64(bKey.data(), 32)))); break;
            case 2: invalid.Remove(L"peer_public_key"); break;
            case 3: invalid.SetNamedValue(L"peer_identifier", JsonValue::CreateStringValue(L"")); break;
            case 4: invalid.SetNamedValue(L"m6_aead_verified", JsonValue::CreateBooleanValue(true)); break;
            case 5: invalid.SetNamedValue(L"trust_source", JsonValue::CreateStringValue(L"unknown")); break;
            case 6: invalid.SetNamedValue(L"peer_public_key", JsonValue::CreateStringValue(L"invalid-base64")); break;
            case 7: invalid.SetNamedValue(L"peer_public_key", JsonValue::CreateStringValue(winrt::to_hstring(Base64(std::array<uint8_t, 32>{}.data(), 32)))); break;
            }
            CompanionPairVerifyClient rejected;
            if (SUCCEEDED(InitializeCompanionImportedClientFromDpapiFile(
                    WriteFixture(folder, fixture++, invalid), binding, rejected)) ||
                rejected.State() != CompanionPairVerifyState::Empty) return false;
        }
        // A structurally valid but incorrect pinned key must fail the real M2 signature.
        auto wrongPin = Record("synthetic-host", "synthetic-peer", aSeed, aKey, aKey);
        CompanionPairVerifyClient wrongPeer;
        CompanionPairVerifyServer secondServer;
        if (FAILED(InitializeCompanionImportedClientFromDpapiFile(WriteFixture(folder, fixture++, wrongPin), binding, wrongPeer)) ||
            FAILED(InitializeCompanionImportedServerFromDpapiFile(bPath, binding, secondServer)) ||
            FAILED(wrongPeer.Start(m1)) ||
            FAILED(secondServer.ReceiveM1Frame(m1.WireFrame.data(), m1.WireFrame.size(), m2)) ||
            SUCCEEDED(wrongPeer.ReceiveM2Frame(m2.data(), m2.size(), m3)) ||
            wrongPeer.VerifiedPeerSigningKey()) return false;
        return true;
    }
    catch (...) { return false; }
}
