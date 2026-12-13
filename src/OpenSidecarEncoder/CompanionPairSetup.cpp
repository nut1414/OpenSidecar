#include "CompanionPairSetup.h"

#include "CompanionPairVerify.h"
#include "RapportOpack.h"

#include <algorithm>
#include <cstring>
#include <new>

namespace OpenSidecar
{
    namespace
    {
        struct SecretWipe
        {
            uint8_t* Data;
            size_t Size;
            ~SecretWipe() { if (Data && Size) SecureZeroMemory(Data, Size); }
        };

        struct SecretVectorWipe
        {
            std::vector<uint8_t>& Value;
            ~SecretVectorWipe() { if (!Value.empty()) SecureZeroMemory(Value.data(), Value.size()); }
        };
    }

    HRESULT BuildCompanionPairSetupM1(uint8_t passwordType, uint32_t xid,
        std::vector<uint8_t>& frame)
    {
        frame.clear();
        if (!IsSupportedCompanionPairSetupPasswordType(passwordType) || xid == 0)
            return E_INVALIDARG;

        std::vector<uint8_t> pairingData, payload;
        const std::vector<CompanionTlvItem> fields{
            { 0, { 0x00 } }, // Pair-Setup method
            { 6, { 0x01 } }, // M1 state
        };
        HRESULT hr = EncodeCompanionTlv8(fields, pairingData);
        if (FAILED(hr)) return hr;

        try
        {
            // Native type-0 PairSetup omits both profile keys. The other
            // measured profiles use auth-8 and carry their password type.
            const auto message = passwordType == 0
                ? RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_x", RapportOpackValue::UInt(xid) },
                })
                : RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_auTy", RapportOpackValue::UInt(8) },
                    { "_pwTy", RapportOpackValue::UInt(passwordType) },
                    { "_x", RapportOpackValue::UInt(xid) },
                });
            hr = EncodeRapportOpack(message, payload);
            if (FAILED(hr)) return hr;
            if (payload.empty() || payload.size() > 4092 || payload.size() > 0xFFFFFF)
                return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);

            frame.reserve(payload.size() + 4);
            frame.push_back(0x03);
            const uint32_t length = static_cast<uint32_t>(payload.size());
            frame.push_back(static_cast<uint8_t>(length >> 16));
            frame.push_back(static_cast<uint8_t>(length >> 8));
            frame.push_back(static_cast<uint8_t>(length));
            frame.insert(frame.end(), payload.begin(), payload.end());
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            frame.clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            frame.clear();
            return E_FAIL;
        }
    }

    HRESULT DecodeCompanionPairSetupM1Response(const uint8_t* frame, size_t frameSize,
        CompanionPairSetupChallenge& response)
    {
        response = {};
        if (!frame || frameSize < 5 || frame[0] != 0x04)
            return E_INVALIDARG;
        const size_t payloadSize = (static_cast<size_t>(frame[1]) << 16) |
            (static_cast<size_t>(frame[2]) << 8) | frame[3];
        if (payloadSize == 0 || payloadSize > 4092 || frameSize != payloadSize + 4)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        RapportOpackValue envelope;
        HRESULT hr = DecodeRapportOpack(frame + 4, payloadSize, envelope);
        if (FAILED(hr) || envelope.Kind != RapportOpackValue::Type::Dictionary)
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        try
        {
            CompanionPairSetupChallenge parsed{};
            const RapportOpackValue* pairingData = nullptr;
            for (const auto& entry : envelope.Dictionary)
            {
                if (entry.first == "_pd")
                {
                    if (pairingData || entry.second.Kind != RapportOpackValue::Type::Data)
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    pairingData = &entry.second;
                }
                else if (entry.first == "_ec")
                {
                    if (entry.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                        parsed.EnvelopeError = entry.second.Integer != 0;
                    else if (entry.second.Kind != RapportOpackValue::Type::Null)
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                else if (entry.first == "_em")
                {
                    if (entry.second.Kind != RapportOpackValue::Type::String &&
                        entry.second.Kind != RapportOpackValue::Type::Data)
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    parsed.EnvelopeError = true;
                }
            }
            if (!pairingData || pairingData->Bytes.empty())
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

            std::vector<CompanionTlvItem> fields;
            hr = DecodeCompanionTlv8(pairingData->Bytes.data(), pairingData->Bytes.size(), fields);
            if (FAILED(hr)) return hr;
            for (const auto& field : fields)
            {
                switch (field.Tag)
                {
                case 2: parsed.Salt = field.Value; break;
                case 3: parsed.ServerPublic = field.Value; break;
                case 4: parsed.ServerProof = field.Value; break;
                case 6:
                    if (field.Value.size() != 1) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    parsed.HasState = true;
                    parsed.State = field.Value[0];
                    break;
                case 7:
                    parsed.PairingError = true;
                    if (field.Value.size() == 1)
                    {
                        parsed.PairingErrorCodeValid = true;
                        parsed.PairingErrorCode = field.Value[0];
                    }
                    break;
                case 8:
                    if (parsed.RetryDelayPresent)
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    parsed.RetryDelayPresent = true;
                    parsed.RetryDelayLength = field.Value.size();
                    if (!field.Value.empty() && field.Value.size() <= sizeof(uint32_t))
                    {
                        for (size_t index = 0; index < field.Value.size(); ++index)
                            parsed.RetryDelaySeconds |= static_cast<uint32_t>(field.Value[index]) << (index * 8);
                        parsed.RetryDelaySecondsValid = true;
                    }
                    break;
                default: break;
                }
            }
            response = std::move(parsed);
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            response = {};
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            response = {};
            return E_FAIL;
        }
    }

    bool IsCompanionPairSetupChallenge(const CompanionPairSetupChallenge& response) noexcept
    {
        return !response.EnvelopeError && !response.PairingError && response.HasState &&
            response.State == 2 && response.Salt.size() == 16 && response.ServerPublic.size() == 384;
    }

    HRESULT BuildCompanionPairSetupM3Frame(uint8_t passwordType, uint32_t xid,
        const Companion::Srp3072M3& m3, std::vector<uint8_t>& frame)
    {
        frame.clear();
        if (!IsSupportedCompanionPairSetupPasswordType(passwordType) || xid == 0)
            return E_INVALIDARG;
        try
        {
            std::vector<uint8_t> pairingData, payload;
            const std::vector<CompanionTlvItem> fields{
                { 6, { 0x03 } },
                { 3, std::vector<uint8_t>(m3.publicKey.begin(), m3.publicKey.end()) },
                { 4, std::vector<uint8_t>(m3.proof.begin(), m3.proof.end()) },
            };
            HRESULT hr = EncodeCompanionTlv8(fields, pairingData);
            if (FAILED(hr)) return hr;
            const auto message = passwordType == 0
                ? RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_x", RapportOpackValue::UInt(xid) },
                })
                : RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_auTy", RapportOpackValue::UInt(8) },
                    { "_pwTy", RapportOpackValue::UInt(passwordType) },
                    { "_x", RapportOpackValue::UInt(xid) },
                });
            hr = EncodeRapportOpack(message, payload);
            if (FAILED(hr)) return hr;
            if (payload.empty() || payload.size() > 4092 || payload.size() > 0xFFFFFF)
                return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
            frame.reserve(payload.size() + 4);
            frame.push_back(0x04);
            const uint32_t length = static_cast<uint32_t>(payload.size());
            frame.push_back(static_cast<uint8_t>(length >> 16));
            frame.push_back(static_cast<uint8_t>(length >> 8));
            frame.push_back(static_cast<uint8_t>(length));
            frame.insert(frame.end(), payload.begin(), payload.end());
            return S_OK;
        }
        catch (const std::bad_alloc&) { frame.clear(); return E_OUTOFMEMORY; }
        catch (...) { frame.clear(); return E_FAIL; }
    }

    HRESULT DecodeCompanionPairSetupM4Response(const uint8_t* frame, size_t frameSize,
        CompanionPairSetupChallenge& response)
    {
        response = {};
        if (!frame || frameSize < 5 || frame[0] != 0x04)
            return E_INVALIDARG;
        const size_t payloadSize = (static_cast<size_t>(frame[1]) << 16) |
            (static_cast<size_t>(frame[2]) << 8) | frame[3];
        if (!payloadSize || payloadSize > 4092 || frameSize != payloadSize + 4)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        RapportOpackValue envelope;
        HRESULT hr = DecodeRapportOpack(frame + 4, payloadSize, envelope);
        if (FAILED(hr) || envelope.Kind != RapportOpackValue::Type::Dictionary)
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        try
        {
            CompanionPairSetupChallenge parsed{};
            const RapportOpackValue* pairingData = nullptr;
            for (const auto& entry : envelope.Dictionary)
            {
                if (entry.first == "_pd")
                {
                    if (pairingData || entry.second.Kind != RapportOpackValue::Type::Data)
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    pairingData = &entry.second;
                }
                else if (entry.first == "_ec")
                {
                    if (entry.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                        parsed.EnvelopeError = entry.second.Integer != 0;
                    else if (entry.second.Kind != RapportOpackValue::Type::Null)
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                else if (entry.first == "_em") parsed.EnvelopeError = true;
            }
            if (!pairingData || pairingData->Bytes.empty())
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            std::vector<CompanionTlvItem> fields;
            hr = DecodeCompanionTlv8(pairingData->Bytes.data(), pairingData->Bytes.size(), fields);
            if (FAILED(hr)) return hr;
            for (const auto& field : fields)
            {
                if (field.Tag == 6)
                {
                    if (field.Value.size() != 1) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    parsed.HasState = true;
                    parsed.State = field.Value[0];
                }
                else if (field.Tag == 4) parsed.ServerProof = field.Value;
                else if (field.Tag == 7) parsed.PairingError = true;
            }
            response = std::move(parsed);
            return S_OK;
        }
        catch (const std::bad_alloc&) { response = {}; return E_OUTOFMEMORY; }
        catch (...) { response = {}; return E_FAIL; }
    }

    bool IsCompanionPairSetupM4(const CompanionPairSetupChallenge& response) noexcept
    {
        return !response.EnvelopeError && !response.PairingError && response.HasState &&
            response.State == 4 && response.ServerProof.size() == Companion::Srp3072DigestBytes;
    }

    HRESULT BuildCompanionPairSetupM5Frame(uint8_t passwordType, uint32_t xid,
        const std::array<uint8_t, Companion::Srp3072DigestBytes>& srpSessionKey,
        const uint8_t* clientIdentifier, size_t clientIdentifierSize,
        const CompanionSigningPublicKey& clientPublicKey,
        const RapportOpackValue& encryptedClientInfo,
        const RapportOpackValue& outerPeerInfo,
        const CompanionIdentitySigner& signer,
        std::vector<uint8_t>& frame)
    {
        frame.clear();
        if (!IsSupportedCompanionPairSetupPasswordType(passwordType) || xid == 0 ||
            !clientIdentifier || clientIdentifierSize == 0 || clientIdentifierSize > 256 ||
            encryptedClientInfo.Kind != RapportOpackValue::Type::Dictionary ||
            outerPeerInfo.Kind != RapportOpackValue::Type::Dictionary || !signer)
            return E_INVALIDARG;
        try
        {
            static constexpr char controllerSalt[] = "Pair-Setup-Controller-Sign-Salt";
            static constexpr char controllerInfo[] = "Pair-Setup-Controller-Sign-Info";
            static constexpr char encryptSalt[] = "Pair-Setup-Encrypt-Salt";
            static constexpr char encryptInfo[] = "Pair-Setup-Encrypt-Info";
            static constexpr uint8_t nonce[] = { 0,0,0,0,'P','S','-','M','s','g','0','5' };
            std::array<uint8_t, 32> signingKey{};
            std::array<uint8_t, 32> encryptionKey{};
            std::array<uint8_t, 64> signature{};
            std::vector<uint8_t> signedBytes, infoBytes, outerInfoBytes, encrypted, pairingData, payload;
            SecretWipe signingWipe{ signingKey.data(), signingKey.size() };
            SecretWipe encryptionWipe{ encryptionKey.data(), encryptionKey.size() };
            SecretWipe signatureWipe{ signature.data(), signature.size() };
            SecretVectorWipe signedBytesWipe{ signedBytes };
            SecretVectorWipe infoBytesWipe{ infoBytes };
            SecretVectorWipe outerInfoBytesWipe{ outerInfoBytes };
            SecretVectorWipe pairingDataWipe{ pairingData };
            const auto wipeSigning = [&] { SecureZeroMemory(signingKey.data(), signingKey.size()); };
            const auto wipeEncryption = [&] { SecureZeroMemory(encryptionKey.data(), encryptionKey.size()); };
            HRESULT hr = DeriveRapportHkdfSha512(srpSessionKey.data(), srpSessionKey.size(),
                reinterpret_cast<const uint8_t*>(controllerSalt), sizeof(controllerSalt) - 1,
                reinterpret_cast<const uint8_t*>(controllerInfo), sizeof(controllerInfo) - 1,
                signingKey.data());
            if (SUCCEEDED(hr))
            {
                signedBytes.reserve(signingKey.size() + clientIdentifierSize + clientPublicKey.size());
                signedBytes.insert(signedBytes.end(), signingKey.begin(), signingKey.end());
                signedBytes.insert(signedBytes.end(), clientIdentifier, clientIdentifier + clientIdentifierSize);
                signedBytes.insert(signedBytes.end(), clientPublicKey.begin(), clientPublicKey.end());
                try { hr = signer(signedBytes.data(), signedBytes.size(), signature.data()); }
                catch (...) { hr = E_FAIL; }
            }
            wipeSigning();
            if (!signedBytes.empty()) SecureZeroMemory(signedBytes.data(), signedBytes.size());
            if (FAILED(hr)) { SecureZeroMemory(signature.data(), signature.size()); return hr; }
            hr = EncodeRapportOpack(encryptedClientInfo, infoBytes);
            if (SUCCEEDED(hr)) hr = EncodeRapportOpack(outerPeerInfo, outerInfoBytes);
            if (FAILED(hr) || infoBytes.empty() || outerInfoBytes.empty() ||
                infoBytes.size() > 2048 || outerInfoBytes.size() > 2048)
            {
                SecureZeroMemory(signature.data(), signature.size());
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
            }
            std::vector<CompanionTlvItem> protectedFields{
                { 1, std::vector<uint8_t>(clientIdentifier, clientIdentifier + clientIdentifierSize) },
                { 3, std::vector<uint8_t>(clientPublicKey.begin(), clientPublicKey.end()) },
                { 10, std::vector<uint8_t>(signature.begin(), signature.end()) },
                { 17, std::move(infoBytes) },
            };
            SecretVectorWipe signatureFieldWipe{ protectedFields[2].Value };
            SecretVectorWipe clientInfoFieldWipe{ protectedFields[3].Value };
            SecureZeroMemory(signature.data(), signature.size());
            hr = EncodeCompanionTlv8(protectedFields, pairingData);
            for (auto& field : protectedFields)
                if (field.Tag == 10 && !field.Value.empty()) SecureZeroMemory(field.Value.data(), field.Value.size());
            if (FAILED(hr)) return hr;
            hr = DeriveRapportHkdfSha512(srpSessionKey.data(), srpSessionKey.size(),
                reinterpret_cast<const uint8_t*>(encryptSalt), sizeof(encryptSalt) - 1,
                reinterpret_cast<const uint8_t*>(encryptInfo), sizeof(encryptInfo) - 1,
                encryptionKey.data());
            if (FAILED(hr)) { wipeEncryption(); return hr; }
            ChaCha20Poly1305Key cipher;
            hr = cipher.Initialize(encryptionKey.data(), encryptionKey.size());
            wipeEncryption();
            if (SUCCEEDED(hr)) hr = cipher.Encrypt(nonce, sizeof(nonce), nullptr, 0,
                pairingData.data(), pairingData.size(), encrypted);
            if (!pairingData.empty()) SecureZeroMemory(pairingData.data(), pairingData.size());
            if (FAILED(hr)) return hr;
            const std::vector<CompanionTlvItem> outerFields{
                { 6, { 5 } },
                { 5, std::move(encrypted) },
                { 11, std::move(outerInfoBytes) },
            };
            hr = EncodeCompanionTlv8(outerFields, pairingData);
            if (FAILED(hr)) return hr;
            const auto message = passwordType == 0
                ? RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_x", RapportOpackValue::UInt(xid) },
                })
                : RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_auTy", RapportOpackValue::UInt(8) },
                    { "_pwTy", RapportOpackValue::UInt(passwordType) },
                    { "_x", RapportOpackValue::UInt(xid) },
                });
            hr = EncodeRapportOpack(message, payload);
            if (FAILED(hr)) return hr;
            if (payload.empty() || payload.size() > 4092)
                return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
            frame.reserve(payload.size() + 4);
            frame.push_back(0x04);
            const auto length = static_cast<uint32_t>(payload.size());
            frame.push_back(static_cast<uint8_t>(length >> 16));
            frame.push_back(static_cast<uint8_t>(length >> 8));
            frame.push_back(static_cast<uint8_t>(length));
            frame.insert(frame.end(), payload.begin(), payload.end());
            return S_OK;
        }
        catch (const std::bad_alloc&) { frame.clear(); return E_OUTOFMEMORY; }
        catch (...) { frame.clear(); return E_FAIL; }
    }

    HRESULT DecodeAndVerifyCompanionPairSetupM6(
        const std::array<uint8_t, Companion::Srp3072DigestBytes>& srpSessionKey,
        const uint8_t* frame, size_t frameSize,
        const CompanionPeerSignatureVerifier& verifier,
        CompanionPairSetupIdentity& peerIdentity)
    {
        peerIdentity = {};
        if (!frame || frameSize < 5 || frame[0] != 0x04 || !verifier) return E_INVALIDARG;
        const size_t payloadSize = (static_cast<size_t>(frame[1]) << 16) |
            (static_cast<size_t>(frame[2]) << 8) | frame[3];
        if (!payloadSize || payloadSize > 4092 || frameSize != payloadSize + 4)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        RapportOpackValue envelope;
        HRESULT hr = DecodeRapportOpack(frame + 4, payloadSize, envelope);
        if (FAILED(hr) || envelope.Kind != RapportOpackValue::Type::Dictionary)
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const RapportOpackValue* pairingData = nullptr;
        bool envelopeError = false;
        for (const auto& entry : envelope.Dictionary)
        {
            if (entry.first == "_pd")
            {
                if (pairingData || entry.second.Kind != RapportOpackValue::Type::Data)
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                pairingData = &entry.second;
            }
            else if (entry.first == "_ec")
            {
                if (entry.second.Kind == RapportOpackValue::Type::UnsignedInteger)
                    envelopeError = entry.second.Integer != 0;
                else if (entry.second.Kind != RapportOpackValue::Type::Null)
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            else if (entry.first == "_em") envelopeError = true;
        }
        if (envelopeError || !pairingData || pairingData->Bytes.empty())
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        std::vector<CompanionTlvItem> outerFields;
        hr = DecodeCompanionTlv8(pairingData->Bytes.data(), pairingData->Bytes.size(), outerFields);
        if (FAILED(hr)) return hr;
        const CompanionTlvItem* encrypted = nullptr;
        const CompanionTlvItem* state = nullptr;
        for (const auto& field : outerFields)
        {
            if (field.Tag == 5) { if (encrypted) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); encrypted = &field; }
            else if (field.Tag == 6) { if (state) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); state = &field; }
            else if (field.Tag == 7) return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
        }
        if (!state || state->Value != std::vector<uint8_t>{ 6 } || !encrypted ||
            encrypted->Value.size() < RapportAeadTagSize)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        static constexpr char encryptSalt[] = "Pair-Setup-Encrypt-Salt";
        static constexpr char encryptInfo[] = "Pair-Setup-Encrypt-Info";
        static constexpr char accessorySalt[] = "Pair-Setup-Accessory-Sign-Salt";
        static constexpr char accessoryInfo[] = "Pair-Setup-Accessory-Sign-Info";
        static constexpr uint8_t nonce[] = { 0,0,0,0,'P','S','-','M','s','g','0','6' };
        std::array<uint8_t, 32> encryptionKey{};
        std::array<uint8_t, 32> signingKey{};
        std::vector<uint8_t> plaintext;
        SecretWipe encryptionWipe{ encryptionKey.data(), encryptionKey.size() };
        SecretWipe signingWipe{ signingKey.data(), signingKey.size() };
        SecretVectorWipe plaintextWipe{ plaintext };
        hr = DeriveRapportHkdfSha512(srpSessionKey.data(), srpSessionKey.size(),
            reinterpret_cast<const uint8_t*>(encryptSalt), sizeof(encryptSalt) - 1,
            reinterpret_cast<const uint8_t*>(encryptInfo), sizeof(encryptInfo) - 1,
            encryptionKey.data());
        if (FAILED(hr)) return hr;
        ChaCha20Poly1305Key cipher;
        hr = cipher.Initialize(encryptionKey.data(), encryptionKey.size());
        SecureZeroMemory(encryptionKey.data(), encryptionKey.size());
        if (SUCCEEDED(hr)) hr = cipher.Decrypt(nonce, sizeof(nonce), nullptr, 0,
            encrypted->Value.data(), encrypted->Value.size(), plaintext);
        if (FAILED(hr)) return hr;
        std::vector<CompanionTlvItem> protectedFields;
        hr = DecodeCompanionTlv8(plaintext.data(), plaintext.size(), protectedFields);
        if (FAILED(hr)) { SecureZeroMemory(plaintext.data(), plaintext.size()); return hr; }
        const CompanionTlvItem* identifier = nullptr;
        const CompanionTlvItem* publicKey = nullptr;
        const CompanionTlvItem* signature = nullptr;
        for (const auto& field : protectedFields)
        {
            if (field.Tag == 1) { if (identifier) { hr = E_INVALIDARG; break; } identifier = &field; }
            else if (field.Tag == 3) { if (publicKey) { hr = E_INVALIDARG; break; } publicKey = &field; }
            else if (field.Tag == 10) { if (signature) { hr = E_INVALIDARG; break; } signature = &field; }
        }
        if (FAILED(hr) || !identifier || identifier->Value.empty() || identifier->Value.size() > 256 ||
            !publicKey || publicKey->Value.size() != 32 || !signature || signature->Value.size() != 64)
        {
            SecureZeroMemory(plaintext.data(), plaintext.size());
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        hr = DeriveRapportHkdfSha512(srpSessionKey.data(), srpSessionKey.size(),
            reinterpret_cast<const uint8_t*>(accessorySalt), sizeof(accessorySalt) - 1,
            reinterpret_cast<const uint8_t*>(accessoryInfo), sizeof(accessoryInfo) - 1,
            signingKey.data());
        std::vector<uint8_t> signedBytes;
        SecretVectorWipe signedBytesWipe{ signedBytes };
        if (SUCCEEDED(hr))
        {
            try
            {
                signedBytes.reserve(signingKey.size() + identifier->Value.size() + publicKey->Value.size());
                signedBytes.insert(signedBytes.end(), signingKey.begin(), signingKey.end());
                signedBytes.insert(signedBytes.end(), identifier->Value.begin(), identifier->Value.end());
                signedBytes.insert(signedBytes.end(), publicKey->Value.begin(), publicKey->Value.end());
            }
            catch (const std::bad_alloc&) { hr = E_OUTOFMEMORY; }
        }
        SecureZeroMemory(signingKey.data(), signingKey.size());
        if (SUCCEEDED(hr))
        {
            CompanionSigningPublicKey peerKey{};
            std::copy(publicKey->Value.begin(), publicKey->Value.end(), peerKey.begin());
            try { hr = verifier(peerKey, signedBytes.data(), signedBytes.size(),
                signature->Value.data(), signature->Value.size()); }
            catch (...) { hr = E_FAIL; }
            SecureZeroMemory(peerKey.data(), peerKey.size());
        }
        if (!signedBytes.empty()) SecureZeroMemory(signedBytes.data(), signedBytes.size());
        if (FAILED(hr))
        {
            SecureZeroMemory(plaintext.data(), plaintext.size());
            return E_ACCESSDENIED;
        }
        try
        {
            peerIdentity.Identifier = identifier->Value;
            std::copy(publicKey->Value.begin(), publicKey->Value.end(), peerIdentity.PublicKey.begin());
            peerIdentity.VerifiedPeerProofTlv = plaintext;
            peerIdentity.m_verified = true;
            SecureZeroMemory(plaintext.data(), plaintext.size());
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
            peerIdentity = {};
            return E_OUTOFMEMORY;
        }
    }

    HRESULT CompanionPairSetupSrpClient::Start(uint8_t passwordType, uint32_t xid,
        std::vector<uint8_t>& m1Frame)
    {
        m1Frame.clear();
        if (m_state != CompanionPairSetupSrpState::Fresh) return E_UNEXPECTED;
        const HRESULT hr = BuildCompanionPairSetupM1(passwordType, xid, m1Frame);
        if (FAILED(hr)) { m_state = CompanionPairSetupSrpState::Failed; return hr; }
        m_state = CompanionPairSetupSrpState::WaitingM2;
        return S_OK;
    }

    HRESULT CompanionPairSetupSrpClient::ReceiveM2(std::string_view operatorPassword,
        uint8_t passwordType, uint32_t xid, const uint8_t* m2Frame, size_t m2FrameSize,
        std::vector<uint8_t>& m3Frame)
    {
        return ReceiveM2Core(operatorPassword, passwordType, xid, m2Frame, m2FrameSize,
            nullptr, m3Frame);
    }

#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
    HRESULT CompanionPairSetupSrpClient::ReceiveM2ForTesting(std::string_view syntheticPassword,
        uint8_t passwordType, uint32_t xid, const uint8_t* m2Frame, size_t m2FrameSize,
        const std::array<uint8_t, Companion::Srp3072PrivateBytes>& privateValue,
        std::vector<uint8_t>& m3Frame)
    {
        return ReceiveM2Core(syntheticPassword, passwordType, xid, m2Frame, m2FrameSize,
            &privateValue, m3Frame);
    }
#endif

    HRESULT CompanionPairSetupSrpClient::ReceiveM2Core(std::string_view operatorPassword,
        uint8_t passwordType, uint32_t xid, const uint8_t* m2Frame, size_t m2FrameSize,
        const std::array<uint8_t, Companion::Srp3072PrivateBytes>* testPrivateValue,
        std::vector<uint8_t>& m3Frame)
    {
        m3Frame.clear();
        if (m_state != CompanionPairSetupSrpState::WaitingM2 || !operatorPassword.data() ||
            operatorPassword.empty())
        {
            Cancel();
            return E_UNEXPECTED;
        }
        if (!IsSupportedCompanionPairSetupPasswordType(passwordType) || xid == 0)
        {
            Cancel();
            return E_INVALIDARG;
        }
        CompanionPairSetupChallenge challenge{};
        HRESULT hr = DecodeCompanionPairSetupM1Response(m2Frame, m2FrameSize, challenge);
        if (FAILED(hr) || !IsCompanionPairSetupChallenge(challenge))
        {
            Cancel();
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::array<uint8_t, Companion::Srp3072SaltBytes> salt{};
        std::array<uint8_t, Companion::Srp3072PublicBytes> serverPublic{};
        std::copy(challenge.Salt.begin(), challenge.Salt.end(), salt.begin());
        std::copy(challenge.ServerPublic.begin(), challenge.ServerPublic.end(), serverPublic.begin());
        Companion::Srp3072M3 m3{};
        Companion::Srp3072Status srpStatus;
#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
        const auto passwordKind = passwordType == 0
            ? Companion::Srp3072PasswordKind::FirmwarePublic
            : passwordType == 10 ? Companion::Srp3072PasswordKind::PairingUuid
                                 : Companion::Srp3072PasswordKind::NumericPin;
        srpStatus = testPrivateValue
            ? m_srp.StartForTesting(passwordKind, operatorPassword, salt, serverPublic, *testPrivateValue, m3)
            : m_srp.Start(passwordKind, operatorPassword, salt, serverPublic, m3);
#else
        (void)testPrivateValue;
        const auto passwordKind = passwordType == 0
            ? Companion::Srp3072PasswordKind::FirmwarePublic
            : passwordType == 10 ? Companion::Srp3072PasswordKind::PairingUuid
                                 : Companion::Srp3072PasswordKind::NumericPin;
        srpStatus = m_srp.Start(passwordKind, operatorPassword, salt, serverPublic, m3);
#endif
        SecureZeroMemory(salt.data(), salt.size());
        SecureZeroMemory(serverPublic.data(), serverPublic.size());
        if (srpStatus != Companion::Srp3072Status::Success)
        {
            SecureZeroMemory(&m3, sizeof(m3));
            Cancel();
            return srpStatus == Companion::Srp3072Status::InvalidPassword ? E_INVALIDARG : E_FAIL;
        }
        hr = BuildCompanionPairSetupM3Frame(passwordType, xid, m3, m3Frame);
        SecureZeroMemory(&m3, sizeof(m3));
        if (FAILED(hr))
        {
            m3Frame.clear();
            Cancel();
            return hr;
        }
        m_state = CompanionPairSetupSrpState::WaitingM4;
        return S_OK;
    }

    HRESULT CompanionPairSetupSrpClient::ReceiveM4(const uint8_t* m4Frame, size_t m4FrameSize)
    {
        if (m_state != CompanionPairSetupSrpState::WaitingM4)
        {
            Cancel();
            return E_UNEXPECTED;
        }
        CompanionPairSetupChallenge response{};
        HRESULT hr = DecodeCompanionPairSetupM4Response(m4Frame, m4FrameSize, response);
        if (FAILED(hr) || !IsCompanionPairSetupM4(response))
        {
            Cancel();
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::array<uint8_t, Companion::Srp3072DigestBytes> proof{};
        std::copy(response.ServerProof.begin(), response.ServerProof.end(), proof.begin());
        const auto status = m_srp.VerifyM4(proof);
        SecureZeroMemory(proof.data(), proof.size());
        if (status != Companion::Srp3072Status::Success)
        {
            Cancel();
            return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
        }
        m_state = CompanionPairSetupSrpState::Verified;
        return S_OK;
    }

    bool CompanionPairSetupSrpClient::TakeSessionKey(
        std::array<uint8_t, Companion::Srp3072DigestBytes>& sessionKey) noexcept
    {
        SecureZeroMemory(sessionKey.data(), sessionKey.size());
        if (m_state != CompanionPairSetupSrpState::Verified || !m_srp.TakeSessionKey(sessionKey))
            return false;
        m_state = CompanionPairSetupSrpState::Consumed;
        return true;
    }

    void CompanionPairSetupSrpClient::Cancel() noexcept
    {
        m_srp.Abort();
        if (m_state != CompanionPairSetupSrpState::Consumed)
            m_state = CompanionPairSetupSrpState::Failed;
    }
}
