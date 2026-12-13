#include "CompanionSrp3072.h"
#include "CompanionPairSetup.h"
#include "CompanionPairVerify.h"
#include "RapportOpack.h"
#include "SodiumEd25519.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string_view>

using namespace OpenSidecar::Companion;
using namespace OpenSidecar;

namespace {
bool FromHex(std::string_view text, std::uint8_t* output, std::size_t outputSize) {
    if (text.size() != outputSize * 2) return false;
    auto digit = [](char value) -> int {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < outputSize; ++i) {
        const int hi = digit(text[i * 2]);
        const int lo = digit(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        output[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool Sha256(const std::uint8_t* input, std::size_t length,
    std::array<std::uint8_t, 32>& output) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    ULONG objectSize = 0;
    ULONG returned = 0;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status >= 0) status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &returned, 0);
    std::array<std::uint8_t, 1024> object{};
    if (status >= 0 && (returned != sizeof(objectSize) || objectSize > object.size())) status = static_cast<NTSTATUS>(0xC000000DL);
    if (status >= 0) status = BCryptCreateHash(algorithm, &hash, object.data(), objectSize, nullptr, 0, 0);
    if (status >= 0 && length <= static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())) status = BCryptHashData(hash,
        const_cast<PUCHAR>(input), static_cast<ULONG>(length), 0);
    if (status >= 0) status = BCryptFinishHash(hash, output.data(), static_cast<ULONG>(output.size()), 0);
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(object.data(), object.size());
    return status >= 0;
}

bool HasDigest(const std::uint8_t* input, std::size_t length, std::string_view expectedHex) {
    std::array<std::uint8_t, 32> digest{};
    std::array<std::uint8_t, 32> expected{};
    const bool okay = FromHex(expectedHex, expected.data(), expected.size()) &&
        Sha256(input, length, digest) && std::memcmp(digest.data(), expected.data(), digest.size()) == 0;
    SecureZeroMemory(digest.data(), digest.size());
    SecureZeroMemory(expected.data(), expected.size());
    return okay;
}

bool CreateTestSigner(CompanionSigningPublicKey& publicKey, CompanionIdentitySigner& signer) {
    // Public RFC 8032 test material; never an enrolled device identity.
    std::array<std::uint8_t, 32> seed{};
    if (!FromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed.data(), seed.size()) ||
        !FromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", publicKey.data(), publicKey.size())) return false;
    const HRESULT hr = CreateSodiumEd25519IdentitySigner(seed.data(), seed.size(), publicKey, signer);
    SecureZeroMemory(seed.data(), seed.size());
    return SUCCEEDED(hr);
}

bool BuildSyntheticM6(const std::array<std::uint8_t, Srp3072DigestBytes>& sessionKey,
    std::vector<std::uint8_t>& frame, CompanionPairSetupIdentity& expectedIdentity,
    bool invalidSignature = false) {
    static constexpr char encryptionSalt[] = "Pair-Setup-Encrypt-Salt";
    static constexpr char encryptionInfo[] = "Pair-Setup-Encrypt-Info";
    static constexpr char accessorySalt[] = "Pair-Setup-Accessory-Sign-Salt";
    static constexpr char accessoryInfo[] = "Pair-Setup-Accessory-Sign-Info";
    static constexpr std::uint8_t nonce[] = { 0,0,0,0,'P','S','-','M','s','g','0','6' };
    expectedIdentity.Identifier = { 's','y','n','t','h','e','t','i','c','-','i','P','a','d' };
    CompanionIdentitySigner signer;
    if (!CreateTestSigner(expectedIdentity.PublicKey, signer)) return false;
    std::array<std::uint8_t, 32> encryptionKey{}, signingKey{};
    if (FAILED(DeriveRapportHkdfSha512(sessionKey.data(), sessionKey.size(),
            reinterpret_cast<const std::uint8_t*>(encryptionSalt), sizeof(encryptionSalt) - 1,
            reinterpret_cast<const std::uint8_t*>(encryptionInfo), sizeof(encryptionInfo) - 1,
            encryptionKey.data())) ||
        FAILED(DeriveRapportHkdfSha512(sessionKey.data(), sessionKey.size(),
            reinterpret_cast<const std::uint8_t*>(accessorySalt), sizeof(accessorySalt) - 1,
            reinterpret_cast<const std::uint8_t*>(accessoryInfo), sizeof(accessoryInfo) - 1,
            signingKey.data()))) return false;
    std::vector<std::uint8_t> transcript(signingKey.begin(), signingKey.end());
    transcript.insert(transcript.end(), expectedIdentity.Identifier.begin(), expectedIdentity.Identifier.end());
    transcript.insert(transcript.end(), expectedIdentity.PublicKey.begin(), expectedIdentity.PublicKey.end());
    std::array<std::uint8_t, 64> signature{};
    if (FAILED(signer(transcript.data(), transcript.size(), signature.data()))) return false;
    if (invalidSignature) signature[0] ^= 1;
    SecureZeroMemory(signingKey.data(), signingKey.size());
    std::vector<std::uint8_t> clear, encrypted, inner, payload;
    if (FAILED(EncodeCompanionTlv8({
            { 1, expectedIdentity.Identifier },
            { 3, std::vector<std::uint8_t>(expectedIdentity.PublicKey.begin(), expectedIdentity.PublicKey.end()) },
            { 10, std::vector<std::uint8_t>(signature.begin(), signature.end()) },
        }, clear))) return false;
    SecureZeroMemory(signature.data(), signature.size());
    ChaCha20Poly1305Key cipher;
    if (FAILED(cipher.Initialize(encryptionKey.data(), encryptionKey.size()))) return false;
    SecureZeroMemory(encryptionKey.data(), encryptionKey.size());
    if (FAILED(cipher.Encrypt(nonce, sizeof(nonce), nullptr, 0, clear.data(), clear.size(), encrypted)) ||
        FAILED(EncodeCompanionTlv8({ { 6, { 6 } }, { 5, std::move(encrypted) } }, inner)) ||
        FAILED(EncodeRapportOpack(RapportOpackValue::Map({
            { "_pd", RapportOpackValue::Data(std::move(inner)) },
        }), payload))) return false;
    frame = { 0x04, static_cast<std::uint8_t>(payload.size() >> 16),
        static_cast<std::uint8_t>(payload.size() >> 8), static_cast<std::uint8_t>(payload.size()) };
    frame.insert(frame.end(), payload.begin(), payload.end());
    SecureZeroMemory(clear.data(), clear.size());
    return true;
}
}

#include "CompanionPairVerifyReferenceTest.h"

int wmain(int argc, wchar_t** argv) {
    if ((argc >= 3 && argc <= 5) && std::wstring_view(argv[1]) == L"--pairverify-reference" &&
        (std::wstring_view(argv[2]) == L"4" || std::wstring_view(argv[2]) == L"8"))
    {
        auto profile = CompanionM3ProofProfile::IdentifierAndSignature;
        if (argc >= 4) {
            if (std::wstring_view(argv[3]) == L"signature-only") profile = CompanionM3ProofProfile::SignatureOnly;
            else if (std::wstring_view(argv[3]) != L"ordinary") return 64;
        }
        if (argc == 5 && std::wstring_view(argv[4]) != L"omit" && std::wstring_view(argv[4]) != L"callback-flags1") return 64;
        return RunPairVerifyReferenceTest(static_cast<uint8_t>(argv[2][0] - L'0'), profile, argc == 5, argc == 5 && std::wstring_view(argv[4]) == L"callback-flags1");
    }
    if (argc != 1) return 64;
    constexpr std::string_view serverPublicHex =
        "a141b7499149e0374b485cab4cb3a693232cff64de5a07004147025ccda17fe0c35b64e9b9c8b96c4e9bb93646e839963b54c63ff28075e6f89d639b0bfa76c20f7d5bb050e9fca1117813953c1a0d3c5f4c4b8c96e3aa8360427b36819d30a0740da8549ce812f03e8aa98204f4b2462345bb6250052cef3db4b5485df27bb4a599e6c37c251767c1fe4637a9749cef0df2e8602d0118c2532388e8b3c33b0103e355e07b6fdc19c0e3fcc5d848ee54f1bde7399fa5421da1159d679eb0eaff36d97e36311b65f7f0c3485964307f1909b4a342a30a11eaa7a07f08367d9dd03ce2f74695a6a578b1c46a407b5352cc3963da6a2efd0b425e473468c94b23f7a3a9c3083fcea07ab8e9a08d9568764d966fd4c6fe8b9693b85b7e5ac5d83b7aa47b541ffe8c76c4158ad57571199c9ac7f563d66cd2fdc583acadfc4cfa2b648a8360c714db8edff7949fd87c921d2e3bb1f245d96bd9138eb1211915648b96933342503610f8014264e44622fa9620ffbcb02c246db439f047bd9921b7a1f7";
    constexpr std::string_view serverProofHex =
        "83140ee76acf4c8c5229d0506f8b08394b29719cc169d42163f5ffb1a01d59ac6476d32180fc170329dafe409689bb32071cf40d519dff781d770116ca0d1cb0";
    std::array<std::uint8_t, Srp3072SaltBytes> salt{};
    std::array<std::uint8_t, Srp3072PublicBytes> serverPublic{};
    std::array<std::uint8_t, Srp3072PrivateBytes> privateValue{};
    std::array<std::uint8_t, Srp3072DigestBytes> serverProof{};
    for (std::size_t i = 0; i < salt.size(); ++i) salt[i] = static_cast<std::uint8_t>(0x20 + i);
    for (std::size_t i = 0; i < privateValue.size(); ++i) privateValue[i] = static_cast<std::uint8_t>(i + 1);
    if (!FromHex(serverPublicHex, serverPublic.data(), serverPublic.size()) ||
        !FromHex(serverProofHex, serverProof.data(), serverProof.size())) return 1;

    CompanionSrp3072Client client;
    Srp3072M3 m3{};
    if (client.StartForTesting(Srp3072PasswordKind::NumericPin, "731942", salt, serverPublic, privateValue, m3) != Srp3072Status::Success) {
        std::fwprintf(stderr, L"Synthetic PairSetup M3 calculation failed.\n");
        return 2;
    }
    if (!HasDigest(m3.publicKey.data(), m3.publicKey.size(),
            "7f03c7c69567e4cfd421ffecf9e7eacfb0ba31682b66736d3eb58133c8b76ece") ||
        !HasDigest(m3.proof.data(), m3.proof.size(),
            "cc61b8d1d929a9a95bb1dbcfa107ee7dcdf50368134bab119737c74edb7540d1")) {
        std::fwprintf(stderr, L"Client public value or M3 proof does not match the independent Python vector.\n");
        return 3;
    }
    CompanionSrp3072Client uuidPasswordClient;
    Srp3072M3 uuidPasswordM3{};
    constexpr std::string_view syntheticPairingUuid = "550E8400-E29B-41D4-A716-446655440000";
    if (uuidPasswordClient.StartForTesting(Srp3072PasswordKind::PairingUuid,
            syntheticPairingUuid, salt, serverPublic, privateValue, uuidPasswordM3) != Srp3072Status::Success ||
        !HasDigest(uuidPasswordM3.publicKey.data(), uuidPasswordM3.publicKey.size(),
            "7f03c7c69567e4cfd421ffecf9e7eacfb0ba31682b66736d3eb58133c8b76ece") ||
        !HasDigest(uuidPasswordM3.proof.data(), uuidPasswordM3.proof.size(),
            "8ce2620e4eb398520b62f52cfe550d17eb0ed34f84b3f5708e2f4ce473c4d4c0")) {
        std::fwprintf(stderr, L"Profile-10 UUIDString SRP password validation failed.\n");
        return 24;
    }
    CompanionSrp3072Client publicProfileClient;
    Srp3072M3 publicProfileM3{};
    if (publicProfileClient.StartForTesting(Srp3072PasswordKind::FirmwarePublic, "public",
            salt, serverPublic, privateValue, publicProfileM3) != Srp3072Status::Success) {
        std::fwprintf(stderr, L"Firmware public PairSetup SRP profile was rejected.\n");
        return 27;
    }
    CompanionSrp3072Client publicProfileRejectsOtherText;
    Srp3072M3 publicProfileRejectedM3{};
    if (publicProfileRejectsOtherText.StartForTesting(Srp3072PasswordKind::FirmwarePublic, "Public",
            salt, serverPublic, privateValue, publicProfileRejectedM3) != Srp3072Status::InvalidPassword) {
        std::fwprintf(stderr, L"Firmware public PairSetup profile accepted a different string.\n");
        return 28;
    }
    CompanionSrp3072Client uuidRejectedByPinProfile;
    Srp3072M3 invalidProfileM3{};
    if (uuidRejectedByPinProfile.StartForTesting(Srp3072PasswordKind::NumericPin,
            syntheticPairingUuid, salt, serverPublic, privateValue, invalidProfileM3) != Srp3072Status::InvalidPassword) {
        std::fwprintf(stderr, L"Numeric PairSetup profile accepted a UUIDString password.\n");
        return 25;
    }
    CompanionSrp3072Client pinRejectedByUuidProfile;
    if (pinRejectedByUuidProfile.StartForTesting(Srp3072PasswordKind::PairingUuid, "731942",
            salt, serverPublic, privateValue, invalidProfileM3) != Srp3072Status::InvalidPassword) {
        std::fwprintf(stderr, L"Profile-10 PairSetup accepted a numeric PIN.\n");
        return 26;
    }
    if (client.VerifyM4(serverProof) != Srp3072Status::Success) {
        std::fwprintf(stderr, L"Synthetic M4 server proof did not verify.\n");
        return 4;
    }
    std::array<std::uint8_t, Srp3072DigestBytes> sessionKey{};
    std::array<std::uint8_t, Srp3072DigestBytes> secondSessionKey{};
    if (!client.TakeSessionKey(sessionKey) || client.TakeSessionKey(secondSessionKey)) {
        std::fwprintf(stderr, L"Verified SRP key was not consumable exactly once.\n");
        return 5;
    }

    std::vector<std::uint8_t> m2Tlv, m2Payload, m2Frame;
    if (FAILED(EncodeCompanionTlv8({
            { 6, { 2 } },
            { 2, std::vector<std::uint8_t>(salt.begin(), salt.end()) },
            { 3, std::vector<std::uint8_t>(serverPublic.begin(), serverPublic.end()) },
        }, m2Tlv)) ||
        FAILED(EncodeRapportOpack(RapportOpackValue::Map({
            { "_pd", RapportOpackValue::Data(m2Tlv) },
            { "_x", RapportOpackValue::UInt(1) },
        }), m2Payload))) {
        std::fwprintf(stderr, L"Could not create the synthetic Pair-Setup M2 fixture.\n");
        return 8;
    }
    m2Frame = { 0x04, static_cast<std::uint8_t>(m2Payload.size() >> 16),
        static_cast<std::uint8_t>(m2Payload.size() >> 8), static_cast<std::uint8_t>(m2Payload.size()) };
    m2Frame.insert(m2Frame.end(), m2Payload.begin(), m2Payload.end());
    CompanionPairSetupSrpClient transcript;
    std::vector<std::uint8_t> m1Frame, transcriptM3;
    if (FAILED(transcript.Start(3, 1, m1Frame)) ||
        transcript.State() != CompanionPairSetupSrpState::WaitingM2 ||
        FAILED(transcript.ReceiveM2ForTesting("731942", 3, 2, m2Frame.data(), m2Frame.size(),
            privateValue, transcriptM3))) {
        std::fwprintf(stderr, L"Combined native M1/M2/M3 transcript failed.\n");
        return 9;
    }
    RapportOpackValue transcriptM3Envelope;
    std::vector<CompanionTlvItem> transcriptM3Fields;
    if (FAILED(DecodeRapportOpack(transcriptM3.data() + 4, transcriptM3.size() - 4,
            transcriptM3Envelope)) || transcriptM3Envelope.Kind != RapportOpackValue::Type::Dictionary ||
        transcriptM3Envelope.Dictionary[2].second.Integer != 3 ||
        FAILED(DecodeCompanionTlv8(transcriptM3Envelope.Dictionary[0].second.Bytes.data(),
            transcriptM3Envelope.Dictionary[0].second.Bytes.size(), transcriptM3Fields)) ||
        transcriptM3Fields.size() != 3 || transcriptM3Fields[1].Value.size() != m3.publicKey.size() ||
        std::memcmp(transcriptM3Fields[1].Value.data(), m3.publicKey.data(), m3.publicKey.size()) != 0 ||
        transcriptM3Fields[2].Value.size() != m3.proof.size() ||
        std::memcmp(transcriptM3Fields[2].Value.data(), m3.proof.data(), m3.proof.size()) != 0) {
        std::fwprintf(stderr, L"Integrated M3 wire payload differs from the tested SRP vector.\n");
        return 10;
    }
    std::vector<std::uint8_t> m4Tlv, m4Payload, m4Frame;
    if (FAILED(EncodeCompanionTlv8({
            { 6, { 4 } },
            { 4, std::vector<std::uint8_t>(serverProof.begin(), serverProof.end()) },
        }, m4Tlv)) ||
        FAILED(EncodeRapportOpack(RapportOpackValue::Map({
            { "_pd", RapportOpackValue::Data(m4Tlv) },
        }), m4Payload))) return 11;
    m4Frame = { 0x04, static_cast<std::uint8_t>(m4Payload.size() >> 16),
        static_cast<std::uint8_t>(m4Payload.size() >> 8), static_cast<std::uint8_t>(m4Payload.size()) };
    m4Frame.insert(m4Frame.end(), m4Payload.begin(), m4Payload.end());
    std::array<std::uint8_t, Srp3072DigestBytes> transcriptKey{};
    const HRESULT m4Hr = transcript.ReceiveM4(m4Frame.data(), m4Frame.size());
    const bool m4Verified = transcript.State() == CompanionPairSetupSrpState::Verified;
    const bool keyTaken = transcript.TakeSessionKey(transcriptKey);
    const bool keyMatches = std::memcmp(transcriptKey.data(), sessionKey.data(), sessionKey.size()) == 0;
    std::array<std::uint8_t, Srp3072DigestBytes> secondTranscriptKey{};
    const bool keyWasOneShot = !transcript.TakeSessionKey(secondTranscriptKey);
    if (FAILED(m4Hr) || !m4Verified || !keyTaken ||
        transcript.State() != CompanionPairSetupSrpState::Consumed || !keyMatches || !keyWasOneShot) {
        std::fwprintf(stderr, L"Integrated M4 failed: hr=0x%08lX verified=%u key=%u match=%u one-shot=%u state=%u.\n",
            static_cast<unsigned long>(m4Hr), m4Verified, keyTaken, keyMatches, keyWasOneShot,
            static_cast<unsigned>(transcript.State()));
        return 12;
    }
    SecureZeroMemory(transcriptKey.data(), transcriptKey.size());
    SecureZeroMemory(secondTranscriptKey.data(), secondTranscriptKey.size());

    std::array<std::uint8_t, 32> clientPublicKey{};
    CompanionIdentitySigner signer;
    if (!RunSodiumEd25519KnownAnswerTest() || !CreateTestSigner(clientPublicKey, signer)) return 13;
    const std::vector<std::uint8_t> clientIdentifier{ 'w','i','n','d','o','w','s','-','h','o','s','t' };
    std::vector<std::uint8_t> m5Frame;
    if (FAILED(BuildCompanionPairSetupM5Frame(3, 3, sessionKey,
            clientIdentifier.data(), clientIdentifier.size(), clientPublicKey,
            RapportOpackValue::Map({ { "name", RapportOpackValue::String("synthetic-host") } }),
            RapportOpackValue::Map({ { "name", RapportOpackValue::String("synthetic-host") } }),
            signer, m5Frame))) {
        std::fwprintf(stderr, L"Native Pair-Setup M5 creation failed.\n");
        return 13;
    }
    RapportOpackValue m5Envelope;
    std::vector<CompanionTlvItem> m5OuterFields;
    if (FAILED(DecodeRapportOpack(m5Frame.data() + 4, m5Frame.size() - 4, m5Envelope)) ||
        m5Envelope.Kind != RapportOpackValue::Type::Dictionary || m5Envelope.Dictionary[1].second.Integer != 8 ||
        m5Envelope.Dictionary[2].second.Integer != 3 ||
        FAILED(DecodeCompanionTlv8(m5Envelope.Dictionary[0].second.Bytes.data(),
            m5Envelope.Dictionary[0].second.Bytes.size(), m5OuterFields))) return 14;
    std::vector<std::uint8_t> type10M5Frame;
    RapportOpackValue type10M5Envelope;
    if (FAILED(BuildCompanionPairSetupM5Frame(10, 4, sessionKey,
            clientIdentifier.data(), clientIdentifier.size(), clientPublicKey,
            RapportOpackValue::Map({ { "name", RapportOpackValue::String("synthetic-host") } }),
            RapportOpackValue::Map({ { "name", RapportOpackValue::String("synthetic-host") } }),
            signer, type10M5Frame)) || type10M5Frame.size() < 5 ||
        FAILED(DecodeRapportOpack(type10M5Frame.data() + 4, type10M5Frame.size() - 4, type10M5Envelope)) ||
        type10M5Envelope.Kind != RapportOpackValue::Type::Dictionary ||
        type10M5Envelope.Dictionary.size() != 4 || type10M5Envelope.Dictionary[1].second.Integer != 8 ||
        type10M5Envelope.Dictionary[2].second.Integer != 10) {
        std::fwprintf(stderr, L"Native Pair-Setup type-10 M5 serialization failed.\n");
        return 14;
    }
    std::vector<std::uint8_t> m5EncryptedBytes;
    for (const auto& field : m5OuterFields) {
        if (field.Tag == 6 && field.Value != std::vector<std::uint8_t>{ 5 }) return 15;
        if (field.Tag == 5) m5EncryptedBytes = field.Value;
        if (field.Tag == 11 && field.Value.empty()) return 16;
    }
    static constexpr char setupEncryptSalt[] = "Pair-Setup-Encrypt-Salt";
    static constexpr char setupEncryptInfo[] = "Pair-Setup-Encrypt-Info";
    static constexpr std::uint8_t m5Nonce[] = { 0,0,0,0,'P','S','-','M','s','g','0','5' };
    std::array<std::uint8_t, 32> setupEncryptKey{};
    std::vector<std::uint8_t> m5Clear;
    if (m5EncryptedBytes.empty() || FAILED(DeriveRapportHkdfSha512(sessionKey.data(), sessionKey.size(),
            reinterpret_cast<const std::uint8_t*>(setupEncryptSalt), sizeof(setupEncryptSalt) - 1,
            reinterpret_cast<const std::uint8_t*>(setupEncryptInfo), sizeof(setupEncryptInfo) - 1,
            setupEncryptKey.data()))) return 17;
    ChaCha20Poly1305Key m5Cipher;
    if (FAILED(m5Cipher.Initialize(setupEncryptKey.data(), setupEncryptKey.size()))) return 18;
    SecureZeroMemory(setupEncryptKey.data(), setupEncryptKey.size());
    if (FAILED(m5Cipher.Decrypt(m5Nonce, sizeof(m5Nonce), nullptr, 0,
            m5EncryptedBytes.data(), m5EncryptedBytes.size(), m5Clear))) return 19;
    std::vector<CompanionTlvItem> m5ProtectedFields;
    if (FAILED(DecodeCompanionTlv8(m5Clear.data(), m5Clear.size(), m5ProtectedFields)) ||
        m5ProtectedFields.size() != 4 || m5ProtectedFields[0].Tag != 1 ||
        m5ProtectedFields[0].Value != clientIdentifier || m5ProtectedFields[1].Tag != 3 ||
        m5ProtectedFields[1].Value != std::vector<std::uint8_t>(clientPublicKey.begin(), clientPublicKey.end()) ||
        m5ProtectedFields[2].Tag != 10 || m5ProtectedFields[2].Value.size() != 64 ||
        m5ProtectedFields[3].Tag != 17) return 20;
    SecureZeroMemory(m5Clear.data(), m5Clear.size());

    std::vector<std::uint8_t> m6Frame;
    CompanionPairSetupIdentity expectedPeerIdentity{}, actualPeerIdentity{};
    if (!BuildSyntheticM6(sessionKey, m6Frame, expectedPeerIdentity)) return 21;
    const auto verifier = CreateSodiumEd25519PeerVerifier();
    if (!verifier) return 22;
    if (FAILED(DecodeAndVerifyCompanionPairSetupM6(sessionKey, m6Frame.data(), m6Frame.size(),
            verifier, actualPeerIdentity)) ||
        actualPeerIdentity.Identifier != expectedPeerIdentity.Identifier ||
        actualPeerIdentity.PublicKey != expectedPeerIdentity.PublicKey ||
        actualPeerIdentity.VerifiedPeerProofTlv.empty() || !actualPeerIdentity.IsVerified()) {
        std::fwprintf(stderr, L"Native Pair-Setup M6 decrypt/signature verification failed.\n");
        return 22;
    }
    auto tamperedM6 = m6Frame;
    tamperedM6.back() ^= 0x40;
    if (SUCCEEDED(DecodeAndVerifyCompanionPairSetupM6(sessionKey, tamperedM6.data(),
            tamperedM6.size(), verifier, actualPeerIdentity)) ||
        !actualPeerIdentity.Identifier.empty() || actualPeerIdentity.IsVerified()) {
        std::fwprintf(stderr, L"Tampered Pair-Setup M6 produced a peer identity.\n");
        return 23;
    }
    // Valid AEAD authentication must not hide a bad peer identity signature.
    std::vector<std::uint8_t> invalidSignatureM6;
    if (!BuildSyntheticM6(sessionKey, invalidSignatureM6, expectedPeerIdentity, true) ||
        SUCCEEDED(DecodeAndVerifyCompanionPairSetupM6(sessionKey, invalidSignatureM6.data(),
            invalidSignatureM6.size(), verifier, actualPeerIdentity)) ||
        !actualPeerIdentity.Identifier.empty() || actualPeerIdentity.IsVerified()) {
        std::fwprintf(stderr, L"Invalid Ed25519 signature in authenticated M6 produced a peer identity.\n");
        return 24;
    }
    SecureZeroMemory(expectedPeerIdentity.PublicKey.data(), expectedPeerIdentity.PublicKey.size());
    SecureZeroMemory(actualPeerIdentity.PublicKey.data(), actualPeerIdentity.PublicKey.size());
    SecureZeroMemory(actualPeerIdentity.VerifiedPeerProofTlv.data(), actualPeerIdentity.VerifiedPeerProofTlv.size());
    SecureZeroMemory(sessionKey.data(), sessionKey.size());
    SecureZeroMemory(secondSessionKey.data(), secondSessionKey.size());

    CompanionSrp3072Client rejected;
    if (rejected.StartForTesting(Srp3072PasswordKind::NumericPin, "731942", salt, serverPublic, privateValue, m3) != Srp3072Status::Success) return 6;
    auto altered = serverProof;
    altered[0] ^= 0x80;
    if (rejected.VerifyM4(altered) != Srp3072Status::ServerProofMismatch ||
        rejected.TakeSessionKey(sessionKey)) {
        std::fwprintf(stderr, L"Tampered M4 produced a usable SRP session key.\n");
        return 7;
    }
    SecureZeroMemory(sessionKey.data(), sessionKey.size());
    SecureZeroMemory(m3.publicKey.data(), m3.publicKey.size());
    SecureZeroMemory(m3.proof.data(), m3.proof.size());
    SecureZeroMemory(altered.data(), altered.size());
    std::wprintf(L"PASS native Pair-Setup M1-M6 SRP, encryption, signature and key-handoff transcript. Synthetic offline crypto fixtures only.\n");
    return 0;
}
