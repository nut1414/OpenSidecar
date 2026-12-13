#pragma once

#include <windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace OpenSidecar
{
    constexpr size_t RapportAeadKeySize = 32;
    constexpr size_t RapportAeadNonceSize = 12;
    constexpr size_t RapportAeadTagSize = 16;

    class ChaCha20Poly1305Key
    {
    public:
        ChaCha20Poly1305Key();
        ~ChaCha20Poly1305Key();
        ChaCha20Poly1305Key(ChaCha20Poly1305Key&&) noexcept;
        ChaCha20Poly1305Key& operator=(ChaCha20Poly1305Key&&) noexcept;
        ChaCha20Poly1305Key(const ChaCha20Poly1305Key&) = delete;
        ChaCha20Poly1305Key& operator=(const ChaCha20Poly1305Key&) = delete;

        HRESULT Initialize(const uint8_t* Key, size_t KeySize);
        HRESULT Encrypt(
            const uint8_t* Nonce, size_t NonceSize,
            const uint8_t* Aad, size_t AadSize,
            const uint8_t* Plaintext, size_t PlaintextSize,
            std::vector<uint8_t>& CiphertextAndTag) const;
        HRESULT Decrypt(
            const uint8_t* Nonce, size_t NonceSize,
            const uint8_t* Aad, size_t AadSize,
            const uint8_t* CiphertextAndTag, size_t CiphertextAndTagSize,
            std::vector<uint8_t>& Plaintext) const;

    private:
        struct Impl;
        std::unique_ptr<Impl> m_Impl;
    };

    // One serial Rapport direction pair. Encrypt and decrypt counters are
    // independent zero-initialized 96-bit little-endian values, advanced after
    // each attempted AEAD call as observed in iPadOS CUPairingStream.
    class RapportAeadStream
    {
    public:
        RapportAeadStream();
        HRESULT Initialize(const uint8_t* SendKey, const uint8_t* ReceiveKey, size_t KeySize);
        void Clear() noexcept;
        HRESULT EncryptFrame(uint8_t Tag, const uint8_t* Plaintext, size_t PlaintextSize,
            std::vector<uint8_t>& Frame);
        HRESULT DecryptFrame(const uint8_t* Frame, size_t FrameSize,
            uint8_t& Tag, std::vector<uint8_t>& Plaintext);
        const std::array<uint8_t, RapportAeadNonceSize>& SendNonce() const { return m_SendNonce; }
        const std::array<uint8_t, RapportAeadNonceSize>& ReceiveNonce() const { return m_ReceiveNonce; }

    private:
        static void Increment(std::array<uint8_t, RapportAeadNonceSize>& Nonce);
        ChaCha20Poly1305Key m_Send;
        ChaCha20Poly1305Key m_Receive;
        std::array<uint8_t, RapportAeadNonceSize> m_SendNonce{};
        std::array<uint8_t, RapportAeadNonceSize> m_ReceiveNonce{};
        bool m_Initialized = false;
    };
}
