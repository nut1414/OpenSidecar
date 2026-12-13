#include "RapportAead.h"

#include "RapportFraming.h"

#include <bcrypt.h>
#include <algorithm>
#include <limits>
#include <new>

namespace OpenSidecar
{
    struct ChaCha20Poly1305Key::Impl
    {
        BCRYPT_ALG_HANDLE Algorithm = nullptr;
        BCRYPT_KEY_HANDLE Key = nullptr;
        std::vector<uint8_t> KeyObject;

        ~Impl()
        {
            if (Key) { BCryptDestroyKey(Key); }
            if (Algorithm) { BCryptCloseAlgorithmProvider(Algorithm, 0); }
            if (!KeyObject.empty()) { SecureZeroMemory(KeyObject.data(), KeyObject.size()); }
        }
    };

    ChaCha20Poly1305Key::ChaCha20Poly1305Key() = default;
    ChaCha20Poly1305Key::~ChaCha20Poly1305Key() = default;
    ChaCha20Poly1305Key::ChaCha20Poly1305Key(ChaCha20Poly1305Key&&) noexcept = default;
    ChaCha20Poly1305Key& ChaCha20Poly1305Key::operator=(ChaCha20Poly1305Key&&) noexcept = default;

    HRESULT ChaCha20Poly1305Key::Initialize(const uint8_t* key, size_t keySize)
    {
        if (m_Impl || !key || keySize != RapportAeadKeySize) { return E_INVALIDARG; }
        try
        {
            auto impl = std::make_unique<Impl>();
            NTSTATUS status = BCryptOpenAlgorithmProvider(
                &impl->Algorithm, BCRYPT_CHACHA20_POLY1305_ALGORITHM, nullptr, 0);
            if (status < 0) { return HRESULT_FROM_NT(status); }

            BCRYPT_KEY_LENGTHS_STRUCT tagLengths{};
            ULONG resultSize = 0;
            status = BCryptGetProperty(
                impl->Algorithm, BCRYPT_AUTH_TAG_LENGTH,
                reinterpret_cast<PUCHAR>(&tagLengths), sizeof(tagLengths), &resultSize, 0);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            if (resultSize != sizeof(tagLengths) || tagLengths.dwMinLength > RapportAeadTagSize ||
                tagLengths.dwMaxLength < RapportAeadTagSize ||
                (tagLengths.dwMinLength != tagLengths.dwMaxLength &&
                 (tagLengths.dwIncrement == 0 ||
                  (RapportAeadTagSize - tagLengths.dwMinLength) % tagLengths.dwIncrement != 0)))
            {
                return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            }

            ULONG objectSize = 0;
            status = BCryptGetProperty(
                impl->Algorithm, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &resultSize, 0);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            if (resultSize != sizeof(objectSize) || objectSize == 0)
            {
                return E_UNEXPECTED;
            }
            impl->KeyObject.resize(objectSize);
            status = BCryptGenerateSymmetricKey(
                impl->Algorithm, &impl->Key, impl->KeyObject.data(), objectSize,
                const_cast<PUCHAR>(key), static_cast<ULONG>(keySize), 0);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            m_Impl = std::move(impl);
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            return E_FAIL;
        }
    }

    HRESULT ChaCha20Poly1305Key::Encrypt(
        const uint8_t* nonce, size_t nonceSize,
        const uint8_t* aad, size_t aadSize,
        const uint8_t* plaintext, size_t plaintextSize,
        std::vector<uint8_t>& output) const
    {
        output.clear();
        if (!m_Impl || !m_Impl->Key || !nonce || nonceSize != RapportAeadNonceSize ||
            (aadSize != 0 && !aad) || (plaintextSize != 0 && !plaintext) ||
            plaintextSize > static_cast<size_t>((std::numeric_limits<ULONG>::max)()) ||
            aadSize > static_cast<size_t>((std::numeric_limits<ULONG>::max)()))
        {
            return E_INVALIDARG;
        }
        try
        {
            std::vector<uint8_t> ciphertext(plaintextSize);
            std::array<uint8_t, RapportAeadTagSize> tag{};
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
            BCRYPT_INIT_AUTH_MODE_INFO(info);
            info.pbNonce = const_cast<PUCHAR>(nonce);
            info.cbNonce = static_cast<ULONG>(nonceSize);
            info.pbAuthData = const_cast<PUCHAR>(aad);
            info.cbAuthData = static_cast<ULONG>(aadSize);
            info.pbTag = tag.data();
            info.cbTag = static_cast<ULONG>(tag.size());

            ULONG written = 0;
            const NTSTATUS status = BCryptEncrypt(
                m_Impl->Key,
                const_cast<PUCHAR>(plaintext), static_cast<ULONG>(plaintextSize),
                &info, nullptr, 0,
                ciphertext.data(), static_cast<ULONG>(ciphertext.size()), &written, 0);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            if (written != ciphertext.size()) { return E_UNEXPECTED; }
            ciphertext.insert(ciphertext.end(), tag.begin(), tag.end());
            output.swap(ciphertext);
            SecureZeroMemory(tag.data(), tag.size());
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            return E_FAIL;
        }
    }

    HRESULT ChaCha20Poly1305Key::Decrypt(
        const uint8_t* nonce, size_t nonceSize,
        const uint8_t* aad, size_t aadSize,
        const uint8_t* ciphertextAndTag, size_t ciphertextAndTagSize,
        std::vector<uint8_t>& plaintext) const
    {
        plaintext.clear();
        if (!m_Impl || !m_Impl->Key || !nonce || nonceSize != RapportAeadNonceSize ||
            (aadSize != 0 && !aad) || !ciphertextAndTag ||
            ciphertextAndTagSize < RapportAeadTagSize ||
            ciphertextAndTagSize - RapportAeadTagSize > static_cast<size_t>((std::numeric_limits<ULONG>::max)()) ||
            aadSize > static_cast<size_t>((std::numeric_limits<ULONG>::max)()))
        {
            return E_INVALIDARG;
        }
        try
        {
            const size_t ciphertextSize = ciphertextAndTagSize - RapportAeadTagSize;
            std::vector<uint8_t> clear(ciphertextSize);
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
            BCRYPT_INIT_AUTH_MODE_INFO(info);
            info.pbNonce = const_cast<PUCHAR>(nonce);
            info.cbNonce = static_cast<ULONG>(nonceSize);
            info.pbAuthData = const_cast<PUCHAR>(aad);
            info.cbAuthData = static_cast<ULONG>(aadSize);
            info.pbTag = const_cast<PUCHAR>(ciphertextAndTag + ciphertextSize);
            info.cbTag = static_cast<ULONG>(RapportAeadTagSize);

            ULONG written = 0;
            const NTSTATUS status = BCryptDecrypt(
                m_Impl->Key, const_cast<PUCHAR>(ciphertextAndTag),
                static_cast<ULONG>(ciphertextSize), &info, nullptr, 0,
                clear.data(), static_cast<ULONG>(clear.size()), &written, 0);
            if (status < 0)
            {
                SecureZeroMemory(clear.data(), clear.size());
                return HRESULT_FROM_NT(status);
            }
            if (written != clear.size())
            {
                SecureZeroMemory(clear.data(), clear.size());
                return E_UNEXPECTED;
            }
            plaintext.swap(clear);
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            return E_FAIL;
        }
    }

    RapportAeadStream::RapportAeadStream() = default;

    void RapportAeadStream::Clear() noexcept
    {
        m_Send = ChaCha20Poly1305Key{};
        m_Receive = ChaCha20Poly1305Key{};
        SecureZeroMemory(m_SendNonce.data(), m_SendNonce.size());
        SecureZeroMemory(m_ReceiveNonce.data(), m_ReceiveNonce.size());
        m_Initialized = false;
    }

    HRESULT RapportAeadStream::Initialize(
        const uint8_t* sendKey, const uint8_t* receiveKey, size_t keySize)
    {
        if (m_Initialized || !sendKey || !receiveKey || keySize != RapportAeadKeySize)
        {
            return E_INVALIDARG;
        }
        HRESULT hr = m_Send.Initialize(sendKey, keySize);
        if (SUCCEEDED(hr)) { hr = m_Receive.Initialize(receiveKey, keySize); }
        if (SUCCEEDED(hr)) { m_Initialized = true; }
        return hr;
    }

    void RapportAeadStream::Increment(std::array<uint8_t, RapportAeadNonceSize>& nonce)
    {
        for (uint8_t& byte : nonce)
        {
            if (++byte != 0) { break; }
        }
    }

    HRESULT RapportAeadStream::EncryptFrame(
        uint8_t tag, const uint8_t* plaintext, size_t plaintextSize,
        std::vector<uint8_t>& frame)
    {
        frame.clear();
        if (!m_Initialized || (tag != 0x08 && tag != 0x0C) ||
            (plaintextSize != 0 && !plaintext) ||
            plaintextSize > RapportMaximumFrameBody - RapportAeadTagSize)
        {
            return E_INVALIDARG;
        }
        const uint32_t encryptedSize = static_cast<uint32_t>(plaintextSize + RapportAeadTagSize);
        const uint8_t header[4] = {
            tag,
            static_cast<uint8_t>(encryptedSize >> 16),
            static_cast<uint8_t>(encryptedSize >> 8),
            static_cast<uint8_t>(encryptedSize),
        };
        std::vector<uint8_t> encrypted;
        HRESULT hr = m_Send.Encrypt(
            m_SendNonce.data(), m_SendNonce.size(), header, sizeof(header),
            plaintext, plaintextSize, encrypted);
        Increment(m_SendNonce);
        if (FAILED(hr)) { return hr; }
        try
        {
            frame.insert(frame.end(), std::begin(header), std::end(header));
            frame.insert(frame.end(), encrypted.begin(), encrypted.end());
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            frame.clear();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT RapportAeadStream::DecryptFrame(
        const uint8_t* frame, size_t frameSize, uint8_t& tag,
        std::vector<uint8_t>& plaintext)
    {
        plaintext.clear();
        if (!m_Initialized || !frame || frameSize < RapportFrameHeaderSize + RapportAeadTagSize)
        {
            return E_INVALIDARG;
        }
        uint32_t bodySize = 0;
        if (!DecodeRapportFrameHeader(frame, RapportFrameHeaderSize, tag, bodySize) ||
            (tag != 0x08 && tag != 0x0C) || bodySize != frameSize - RapportFrameHeaderSize ||
            bodySize < RapportAeadTagSize)
        {
            return E_INVALIDARG;
        }
        const HRESULT hr = m_Receive.Decrypt(
            m_ReceiveNonce.data(), m_ReceiveNonce.size(), frame, RapportFrameHeaderSize,
            frame + RapportFrameHeaderSize, bodySize, plaintext);
        Increment(m_ReceiveNonce);
        return hr;
    }
}
