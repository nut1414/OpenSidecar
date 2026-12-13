#include "SodiumEd25519.h"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <memory>
#include <new>

namespace OpenSidecar
{
    namespace
    {
        struct LockedSecretKey
        {
            std::array<uint8_t, crypto_sign_ed25519_SECRETKEYBYTES> Bytes{};
            bool Locked = false;
            ~LockedSecretKey()
            {
                sodium_memzero(Bytes.data(), Bytes.size());
                if (Locked) VirtualUnlock(Bytes.data(), Bytes.size());
            }
        };

        bool ParseHex(const char* text, uint8_t* output, size_t size)
        {
            auto digit = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            for (size_t i = 0; i < size; ++i)
            {
                const int hi = digit(text[i * 2]), lo = digit(text[i * 2 + 1]);
                if (hi < 0 || lo < 0) return false;
                output[i] = static_cast<uint8_t>((hi << 4) | lo);
            }
            return text[size * 2] == '\0';
        }
    }

    HRESULT CreateSodiumEd25519IdentitySigner(const uint8_t* seed, size_t seedSize,
        const CompanionSigningPublicKey& expectedPublicKey, CompanionIdentitySigner& signer)
    {
        signer = {};
        if (!seed || seedSize != crypto_sign_ed25519_SEEDBYTES) return E_INVALIDARG;
        if (sodium_init() < 0) return E_FAIL;
        std::shared_ptr<LockedSecretKey> secret;
        try { secret = std::make_shared<LockedSecretKey>(); }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        if (!VirtualLock(secret->Bytes.data(), secret->Bytes.size())) return HRESULT_FROM_WIN32(GetLastError());
        secret->Locked = true;
        CompanionSigningPublicKey derivedPublic{};
        if (crypto_sign_ed25519_seed_keypair(derivedPublic.data(), secret->Bytes.data(), seed) != 0 ||
            sodium_memcmp(derivedPublic.data(), expectedPublicKey.data(), expectedPublicKey.size()) != 0)
        {
            sodium_memzero(derivedPublic.data(), derivedPublic.size());
            return E_ACCESSDENIED;
        }
        sodium_memzero(derivedPublic.data(), derivedPublic.size());
        try
        {
            signer = [secret = std::move(secret)](const uint8_t* message, size_t messageSize,
                uint8_t signature[64]) -> HRESULT {
                if ((!message && messageSize) || !signature) return E_INVALIDARG;
                unsigned long long signatureSize = 0;
                if (crypto_sign_ed25519_detached(signature, &signatureSize, message,
                        static_cast<unsigned long long>(messageSize), secret->Bytes.data()) != 0 ||
                    signatureSize != crypto_sign_ed25519_BYTES)
                {
                    sodium_memzero(signature, crypto_sign_ed25519_BYTES);
                    return E_FAIL;
                }
                return S_OK;
            };
            return S_OK;
        }
        catch (const std::bad_alloc&) { signer = {}; return E_OUTOFMEMORY; }
    }

    CompanionPeerSignatureVerifier CreateSodiumEd25519PeerVerifier()
    {
        if (sodium_init() < 0) return {};
        return [](const CompanionSigningPublicKey& trustedPeerKey,
            const uint8_t* message, size_t messageSize,
            const uint8_t* signature, size_t signatureSize) -> HRESULT {
            if ((!message && messageSize) || !signature || signatureSize != crypto_sign_ed25519_BYTES)
                return E_INVALIDARG;
            return crypto_sign_ed25519_verify_detached(signature, message,
                static_cast<unsigned long long>(messageSize), trustedPeerKey.data()) == 0
                ? S_OK : E_ACCESSDENIED;
        };
    }

    bool RunSodiumEd25519KnownAnswerTest()
    {
        static constexpr char seedHex[] = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        static constexpr char publicHex[] = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        static constexpr char signatureHex[] = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" \
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        std::array<uint8_t, 32> seed{}, publicKey{};
        std::array<uint8_t, 64> expectedSignature{}, signature{};
        if (sodium_init() < 0 || !ParseHex(seedHex, seed.data(), seed.size()) ||
            !ParseHex(publicHex, publicKey.data(), publicKey.size()) ||
            !ParseHex(signatureHex, expectedSignature.data(), expectedSignature.size())) return false;
        CompanionSigningPublicKey expected{};
        std::copy(publicKey.begin(), publicKey.end(), expected.begin());
        CompanionIdentitySigner signer;
        const uint8_t emptyMessage = 0;
        if (FAILED(CreateSodiumEd25519IdentitySigner(seed.data(), seed.size(), expected, signer)) ||
            FAILED(signer(&emptyMessage, 0, signature.data())) || signature != expectedSignature ||
            crypto_sign_ed25519_verify_detached(signature.data(), &emptyMessage, 0, publicKey.data()) != 0)
            return false;
        auto verifier = CreateSodiumEd25519PeerVerifier();
        if (!verifier || FAILED(verifier(expected, &emptyMessage, 0, signature.data(), signature.size()))) return false;
        signature[0] ^= 1;
        const bool rejected = crypto_sign_ed25519_verify_detached(
            signature.data(), &emptyMessage, 0, publicKey.data()) != 0 &&
            verifier(expected, &emptyMessage, 0, signature.data(), signature.size()) == E_ACCESSDENIED;
        sodium_memzero(seed.data(), seed.size());
        sodium_memzero(signature.data(), signature.size());
        sodium_memzero(expectedSignature.data(), expectedSignature.size());
        return rejected;
    }
}
