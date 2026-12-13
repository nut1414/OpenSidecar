#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <cstddef>
#include <string_view>

namespace OpenSidecar
{
    using RapportX25519Key = std::array<uint8_t, 32>;
    using RapportStreamPsk = std::array<uint8_t, 32>;

    // Keeps the private key inside a CNG key handle for the lifetime of a stream.
    // Only the public key is exported; callers must destroy the object at session end.
    class RapportX25519KeyPair final
    {
    public:
        RapportX25519KeyPair() noexcept = default;
        ~RapportX25519KeyPair();
        RapportX25519KeyPair(const RapportX25519KeyPair&) = delete;
        RapportX25519KeyPair& operator=(const RapportX25519KeyPair&) = delete;

        HRESULT Initialize();
        void Clear() noexcept { Reset(); }
        const RapportX25519Key& PublicKey() const noexcept { return m_publicKey; }
        HRESULT DeriveSharedSecret(const RapportX25519Key& peerPublicKey,
            RapportX25519Key& sharedSecret) const;

    private:
        void Reset() noexcept;
        BCRYPT_ALG_HANDLE m_algorithm = nullptr;
        BCRYPT_KEY_HANDLE m_privateKey = nullptr;
        RapportX25519Key m_publicKey{};
    };

    HRESULT DeriveRapportStreamPsk(
        const RapportX25519Key& sharedSecret,
        RapportStreamPsk& psk);

    HRESULT DeriveRapportHkdfSha512(
        const uint8_t* inputKey, size_t inputKeySize,
        const uint8_t* salt, size_t saltSize,
        const uint8_t* info, size_t infoSize,
        uint8_t output[32]);

    HRESULT DeriveRapportDirectionalKeys(
        const RapportStreamPsk& psk,
        std::string_view streamName,
        bool isClient,
        RapportX25519Key& sendKey,
        RapportX25519Key& receiveKey);
}
