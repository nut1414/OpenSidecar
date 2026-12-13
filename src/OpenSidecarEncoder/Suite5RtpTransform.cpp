#include "Suite5RtpTransform.h"

#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <vector>

namespace OpenSidecar
{
    namespace
    {
        constexpr size_t AesBlockSize = 16;
        constexpr size_t MasterKeySize = 32;
        constexpr size_t MasterSaltSize = 14;
        constexpr size_t ContextSize = MasterKeySize + MasterSaltSize;

        class AesEcb
        {
        public:
            ~AesEcb()
            {
                if (m_Key) { BCryptDestroyKey(m_Key); }
                if (m_Algorithm) { BCryptCloseAlgorithmProvider(m_Algorithm, 0); }
                if (!m_KeyObject.empty()) { SecureZeroMemory(m_KeyObject.data(), m_KeyObject.size()); }
            }

            HRESULT Open(const uint8_t* key, size_t keySize)
            {
                if (!key || (keySize != 16 && keySize != 24 && keySize != 32))
                {
                    return E_INVALIDARG;
                }
                NTSTATUS status = BCryptOpenAlgorithmProvider(
                    &m_Algorithm, BCRYPT_AES_ALGORITHM, nullptr, 0);
                if (status < 0) { return HRESULT_FROM_NT(status); }
                status = BCryptSetProperty(
                    m_Algorithm,
                    BCRYPT_CHAINING_MODE,
                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                    static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_ECB)),
                    0);
                if (status < 0) { return HRESULT_FROM_NT(status); }

                ULONG objectSize = 0;
                ULONG resultSize = 0;
                status = BCryptGetProperty(
                    m_Algorithm, BCRYPT_OBJECT_LENGTH,
                    reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize),
                    &resultSize, 0);
                if (status < 0 || resultSize != sizeof(objectSize) || objectSize == 0)
                {
                    return status < 0 ? HRESULT_FROM_NT(status) : E_UNEXPECTED;
                }
                m_KeyObject.resize(objectSize);

                status = BCryptGenerateSymmetricKey(
                    m_Algorithm, &m_Key, m_KeyObject.data(), objectSize,
                    const_cast<PUCHAR>(key), static_cast<ULONG>(keySize), 0);
                if (status < 0) { return HRESULT_FROM_NT(status); }
                return S_OK;
            }

            HRESULT EncryptBlock(const uint8_t input[AesBlockSize], uint8_t output[AesBlockSize]) const
            {
                if (!m_Key || !input || !output) { return E_INVALIDARG; }
                ULONG written = 0;
                const NTSTATUS status = BCryptEncrypt(
                    m_Key, const_cast<PUCHAR>(input), static_cast<ULONG>(AesBlockSize),
                    nullptr, nullptr, 0, output, static_cast<ULONG>(AesBlockSize),
                    &written, 0);
                if (status < 0) { return HRESULT_FROM_NT(status); }
                return written == AesBlockSize ? S_OK : E_UNEXPECTED;
            }

        private:
            BCRYPT_ALG_HANDLE m_Algorithm = nullptr;
            BCRYPT_KEY_HANDLE m_Key = nullptr;
            std::vector<uint8_t> m_KeyObject;
        };

        HRESULT DeriveLabel(
            const AesEcb& aes,
            const uint8_t masterSalt[MasterSaltSize],
            uint8_t label,
            uint8_t* output,
            size_t outputSize)
        {
            if (!masterSalt || !output || outputSize == 0 ||
                outputSize > static_cast<size_t>((std::numeric_limits<ULONG>::max)()))
            {
                return E_INVALIDARG;
            }
            const size_t blockCount = (outputSize + AesBlockSize - 1) / AesBlockSize;
            std::vector<uint8_t> counters(blockCount * AesBlockSize, 0);
            std::vector<uint8_t> derived(blockCount * AesBlockSize, 0);
            for (size_t blockIndex = 0; blockIndex < blockCount; ++blockIndex)
            {
                uint8_t* block = counters.data() + blockIndex * AesBlockSize;
                std::copy(masterSalt, masterSalt + MasterSaltSize, block);
                block[7] ^= label;
                block[15] = static_cast<uint8_t>(blockIndex);
                const HRESULT hr = aes.EncryptBlock(block, derived.data() + blockIndex * AesBlockSize);
                if (FAILED(hr))
                {
                    SecureZeroMemory(counters.data(), counters.size());
                    SecureZeroMemory(derived.data(), derived.size());
                    return hr;
                }
            }
            std::copy(derived.begin(), derived.begin() + outputSize, output);
            SecureZeroMemory(counters.data(), counters.size());
            SecureZeroMemory(derived.data(), derived.size());
            return S_OK;
        }

        void BuildCounter(
            const Suite5SessionSalt& salt,
            uint32_t ssrc,
            uint64_t packetIndex,
            uint8_t counter[AesBlockSize])
        {
            std::array<uint8_t, AesBlockSize> mask{};
            mask[4] = static_cast<uint8_t>(ssrc >> 24);
            mask[5] = static_cast<uint8_t>(ssrc >> 16);
            mask[6] = static_cast<uint8_t>(ssrc >> 8);
            mask[7] = static_cast<uint8_t>(ssrc);
            for (size_t index = 0; index < 6; ++index)
            {
                mask[13 - index] = static_cast<uint8_t>(packetIndex >> (index * 8));
            }
            for (size_t index = 0; index < salt.size(); ++index)
            {
                counter[index] = static_cast<uint8_t>(salt[index] ^ mask[index]);
            }
            counter[14] = mask[14];
            counter[15] = mask[15];
        }

        void IncrementCounter(uint8_t counter[AesBlockSize])
        {
            for (size_t index = AesBlockSize; index > 0; --index)
            {
                if (++counter[index - 1] != 0) { break; }
            }
        }

        HRESULT TransformSuffix(
            const AesEcb& aes,
            const Suite5SessionSalt& salt,
            uint32_t ssrc,
            uint64_t packetIndex,
            const uint8_t* packet,
            size_t packetSize,
            size_t clearPrefixLength,
            size_t minimumPacketSize,
            size_t minimumClearPrefix,
            std::vector<uint8_t>& transformedPacket)
        {
            transformedPacket.clear();
            if (!packet || packetSize < minimumPacketSize ||
                packetSize > (std::numeric_limits<ULONG>::max)() ||
                clearPrefixLength < minimumClearPrefix ||
                clearPrefixLength > packetSize ||
                packetIndex > 0xFFFFFFFFFFFFull)
            {
                return E_INVALIDARG;
            }
            try
            {
                std::vector<uint8_t> result(packet, packet + packetSize);
                uint8_t counter[AesBlockSize]{};
                uint8_t keystream[AesBlockSize]{};
                BuildCounter(salt, ssrc, packetIndex, counter);
                size_t offset = clearPrefixLength;
                while (offset < packetSize)
                {
                    const HRESULT hr = aes.EncryptBlock(counter, keystream);
                    if (FAILED(hr))
                    {
                        SecureZeroMemory(counter, sizeof(counter));
                        SecureZeroMemory(keystream, sizeof(keystream));
                        return hr;
                    }
                    const size_t count = (std::min)(AesBlockSize, packetSize - offset);
                    for (size_t index = 0; index < count; ++index)
                    {
                        result[offset + index] ^= keystream[index];
                    }
                    offset += count;
                    IncrementCounter(counter);
                }
                SecureZeroMemory(counter, sizeof(counter));
                SecureZeroMemory(keystream, sizeof(keystream));
                transformedPacket.swap(result);
                return S_OK;
            }
            catch (const std::bad_alloc&)
            {
                transformedPacket.clear();
                return E_OUTOFMEMORY;
            }
            catch (...)
            {
                transformedPacket.clear();
                return E_FAIL;
            }
        }

        constexpr size_t HmacSha1DigestSize = 20;

        // HMAC-SHA1 over the concatenation of up to two input spans, using a
        // transient Windows CNG keyed-hash. Output is the full 20-byte digest;
        // the caller truncates to the SRTP tag length.
        HRESULT HmacSha1(
            const uint8_t* key, size_t keySize,
            const uint8_t* data1, size_t size1,
            const uint8_t* data2, size_t size2,
            uint8_t output[HmacSha1DigestSize])
        {
            if (!key || keySize == 0 || keySize > (std::numeric_limits<ULONG>::max)() ||
                size1 > (std::numeric_limits<ULONG>::max)() ||
                size2 > (std::numeric_limits<ULONG>::max)())
            {
                return E_INVALIDARG;
            }
            BCRYPT_ALG_HANDLE alg = nullptr;
            NTSTATUS status = BCryptOpenAlgorithmProvider(
                &alg, BCRYPT_SHA1_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            BCRYPT_HASH_HANDLE hash = nullptr;
            HRESULT hr = S_OK;
            status = BCryptCreateHash(alg, &hash, nullptr, 0,
                const_cast<PUCHAR>(key), static_cast<ULONG>(keySize), 0);
            if (status < 0) { hr = HRESULT_FROM_NT(status); }
            if (SUCCEEDED(hr) && data1 && size1)
            {
                status = BCryptHashData(hash, const_cast<PUCHAR>(data1),
                    static_cast<ULONG>(size1), 0);
                if (status < 0) { hr = HRESULT_FROM_NT(status); }
            }
            if (SUCCEEDED(hr) && data2 && size2)
            {
                status = BCryptHashData(hash, const_cast<PUCHAR>(data2),
                    static_cast<ULONG>(size2), 0);
                if (status < 0) { hr = HRESULT_FROM_NT(status); }
            }
            if (SUCCEEDED(hr))
            {
                status = BCryptFinishHash(hash, output,
                    static_cast<ULONG>(HmacSha1DigestSize), 0);
                if (status < 0) { hr = HRESULT_FROM_NT(status); }
            }
            if (hash) { BCryptDestroyHash(hash); }
            BCryptCloseAlgorithmProvider(alg, 0);
            return hr;
        }
    }

    HRESULT ParseSidecarSessionId(std::string_view uuidText, SidecarSessionId& sessionId)
    {
        sessionId.fill(0);
        if (uuidText.size() != 36) return E_INVALIDARG;

        auto hexValue = [](char ch) -> int
        {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        };
        size_t byteIndex = 0;
        int highNibble = -1;
        for (size_t index = 0; index < uuidText.size(); ++index)
        {
            const bool separator = index == 8 || index == 13 || index == 18 || index == 23;
            if (separator)
            {
                if (uuidText[index] != '-')
                {
                    sessionId.fill(0);
                    return E_INVALIDARG;
                }
                continue;
            }

            const int nibble = hexValue(uuidText[index]);
            if (nibble < 0)
            {
                sessionId.fill(0);
                return E_INVALIDARG;
            }
            if (highNibble < 0) highNibble = nibble;
            else
            {
                if (byteIndex >= sessionId.size())
                {
                    sessionId.fill(0);
                    return E_INVALIDARG;
                }
                sessionId[byteIndex++] = static_cast<uint8_t>((highNibble << 4) | nibble);
                highNibble = -1;
            }
        }
        if (byteIndex != sessionId.size() || highNibble >= 0)
        {
            sessionId.fill(0);
            return E_INVALIDARG;
        }
        return S_OK;
    }

    HRESULT CallerSuppliedSidecarSessionId::Parse(
        std::string_view uuidText,
        CallerSuppliedSidecarSessionId& id)
    {
        SidecarSessionId bytes{};
        const HRESULT hr = ParseSidecarSessionId(uuidText, bytes);
        if (FAILED(hr)) return hr;
        return FromBytes(bytes, id);
    }

    HRESULT CallerSuppliedSidecarSessionId::FromBytes(
        const SidecarSessionId& bytes,
        CallerSuppliedSidecarSessionId& id)
    {
        if (std::none_of(bytes.begin(), bytes.end(),
                [](uint8_t value) { return value != 0; }))
        {
            return E_INVALIDARG;
        }
        id = CallerSuppliedSidecarSessionId(bytes);
        return S_OK;
    }

    HRESULT BuildSidecarMediaKey(
        const uint8_t* streamKey,
        size_t streamKeySize,
        const SidecarSessionId& sessionId,
        SidecarMediaKey& mediaKey)
    {
        mediaKey.fill(0);
        if (!streamKey || streamKeySize != Suite5SessionKey{}.size())
        {
            return E_INVALIDARG;
        }
        if (std::none_of(sessionId.begin(), sessionId.end(),
                [](uint8_t value) { return value != 0; }))
        {
            return E_INVALIDARG;
        }
        std::copy(streamKey, streamKey + Suite5SessionKey{}.size(), mediaKey.begin());
        std::copy(sessionId.begin(), sessionId.begin() + Suite5SessionSalt{}.size(),
            mediaKey.begin() + Suite5SessionKey{}.size());
        return S_OK;
    }

    HRESULT DeriveSuite5SessionMaterial(
        const uint8_t* mediaKeyContext,
        size_t mediaKeyContextSize,
        Suite5SessionKey& sessionKey,
        Suite5SessionSalt& sessionSalt,
        uint8_t cipherKeyLabel,
        uint8_t saltKeyLabel)
    {
        sessionKey.fill(0);
        sessionSalt.fill(0);
        if (!mediaKeyContext || mediaKeyContextSize != ContextSize)
        {
            return E_INVALIDARG;
        }

        try
        {
            AesEcb aes;
            HRESULT hr = aes.Open(mediaKeyContext, MasterKeySize);
            if (FAILED(hr)) { return hr; }
            const uint8_t* masterSalt = mediaKeyContext + MasterKeySize;
            hr = DeriveLabel(aes, masterSalt, cipherKeyLabel, sessionKey.data(), sessionKey.size());
            if (SUCCEEDED(hr))
            {
                hr = DeriveLabel(aes, masterSalt, saltKeyLabel, sessionSalt.data(), sessionSalt.size());
            }
            if (FAILED(hr))
            {
                sessionKey.fill(0);
                sessionSalt.fill(0);
            }
            return hr;
        }
        catch (const std::bad_alloc&)
        {
            sessionKey.fill(0);
            sessionSalt.fill(0);
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            sessionKey.fill(0);
            sessionSalt.fill(0);
            return E_FAIL;
        }
    }

    HRESULT DeriveSuite5AuthKey(
        const uint8_t* mediaKeyContext,
        size_t mediaKeyContextSize,
        uint8_t label,
        Suite5AuthKey& authKey)
    {
        authKey.fill(0);
        if (!mediaKeyContext || mediaKeyContextSize != ContextSize)
        {
            return E_INVALIDARG;
        }
        try
        {
            AesEcb aes;
            HRESULT hr = aes.Open(mediaKeyContext, MasterKeySize);
            if (FAILED(hr)) { return hr; }
            const uint8_t* masterSalt = mediaKeyContext + MasterKeySize;
            hr = DeriveLabel(aes, masterSalt, label, authKey.data(), authKey.size());
            if (FAILED(hr)) { authKey.fill(0); }
            return hr;
        }
        catch (const std::bad_alloc&)
        {
            authKey.fill(0);
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            authKey.fill(0);
            return E_FAIL;
        }
    }

    struct Suite5RtpCipher::Impl
    {
        AesEcb Aes;
        Suite5SessionSalt Salt{};
        Suite5AuthKey AuthKey{};
        size_t AuthTagLen = 0;
        bool AuthEnabled = false;
        bool Initialized = false;

        ~Impl()
        {
            SecureZeroMemory(Salt.data(), Salt.size());
            SecureZeroMemory(AuthKey.data(), AuthKey.size());
        }
    };

    Suite5RtpCipher::Suite5RtpCipher()
        : m_Impl(std::make_unique<Impl>())
    {
    }

    Suite5RtpCipher::~Suite5RtpCipher() = default;
    Suite5RtpCipher::Suite5RtpCipher(Suite5RtpCipher&&) noexcept = default;
    Suite5RtpCipher& Suite5RtpCipher::operator=(Suite5RtpCipher&&) noexcept = default;

    HRESULT Suite5RtpCipher::Initialize(
        const Suite5SessionKey& sessionKey,
        const Suite5SessionSalt& sessionSalt)
    {
        if (!m_Impl || m_Impl->Initialized) { return E_UNEXPECTED; }
        HRESULT hr = S_OK;
        try
        {
            hr = m_Impl->Aes.Open(sessionKey.data(), sessionKey.size());
        }
        catch (const std::bad_alloc&)
        {
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            return E_FAIL;
        }
        if (FAILED(hr)) { return hr; }
        m_Impl->Salt = sessionSalt;
        m_Impl->Initialized = true;
        return S_OK;
    }

    HRESULT Suite5RtpCipher::EnableAuthentication(
        const Suite5AuthKey& authKey, size_t tagLength)
    {
        if (!m_Impl || !m_Impl->Initialized) { return E_UNEXPECTED; }
        if (tagLength == 0 || tagLength > HmacSha1DigestSize) { return E_INVALIDARG; }
        m_Impl->AuthKey = authKey;
        m_Impl->AuthTagLen = tagLength;
        m_Impl->AuthEnabled = true;
        return S_OK;
    }

    size_t Suite5RtpCipher::AuthTagLength() const noexcept
    {
        return (m_Impl && m_Impl->AuthEnabled) ? m_Impl->AuthTagLen : 0;
    }

    HRESULT Suite5RtpCipher::AppendAuthTag(
        uint32_t ssrc, uint64_t packetIndex, std::vector<uint8_t>& packet) const
    {
        (void)ssrc; // SSRC is already part of the authenticated RTP header.
        if (!m_Impl || !m_Impl->Initialized || !m_Impl->AuthEnabled) { return E_UNEXPECTED; }
        if (packet.empty() || packetIndex > 0xFFFFFFFFFFFFull) { return E_INVALIDARG; }
        const uint32_t roc = static_cast<uint32_t>(packetIndex >> 16);
        const uint8_t rocBe[4] = {
            static_cast<uint8_t>(roc >> 24), static_cast<uint8_t>(roc >> 16),
            static_cast<uint8_t>(roc >> 8), static_cast<uint8_t>(roc) };
        uint8_t digest[HmacSha1DigestSize]{};
        const HRESULT hr = HmacSha1(
            m_Impl->AuthKey.data(), m_Impl->AuthKey.size(),
            packet.data(), packet.size(), rocBe, sizeof(rocBe), digest);
        if (FAILED(hr)) { SecureZeroMemory(digest, sizeof(digest)); return hr; }
        try { packet.insert(packet.end(), digest, digest + m_Impl->AuthTagLen); }
        catch (const std::bad_alloc&) { SecureZeroMemory(digest, sizeof(digest)); return E_OUTOFMEMORY; }
        SecureZeroMemory(digest, sizeof(digest));
        return S_OK;
    }

    HRESULT Suite5RtpCipher::VerifyAndStripAuthTag(
        uint32_t ssrc, uint64_t packetIndex, std::vector<uint8_t>& packet) const
    {
        (void)ssrc;
        if (!m_Impl || !m_Impl->Initialized || !m_Impl->AuthEnabled) { return E_UNEXPECTED; }
        if (packet.size() < m_Impl->AuthTagLen || packetIndex > 0xFFFFFFFFFFFFull)
        {
            return E_INVALIDARG;
        }
        const size_t bodySize = packet.size() - m_Impl->AuthTagLen;
        const uint32_t roc = static_cast<uint32_t>(packetIndex >> 16);
        const uint8_t rocBe[4] = {
            static_cast<uint8_t>(roc >> 24), static_cast<uint8_t>(roc >> 16),
            static_cast<uint8_t>(roc >> 8), static_cast<uint8_t>(roc) };
        uint8_t digest[HmacSha1DigestSize]{};
        const HRESULT hr = HmacSha1(
            m_Impl->AuthKey.data(), m_Impl->AuthKey.size(),
            packet.data(), bodySize, rocBe, sizeof(rocBe), digest);
        if (FAILED(hr)) { SecureZeroMemory(digest, sizeof(digest)); return hr; }
        // Constant-time comparison of the truncated tag.
        uint8_t diff = 0;
        for (size_t index = 0; index < m_Impl->AuthTagLen; ++index)
        {
            diff |= static_cast<uint8_t>(digest[index] ^ packet[bodySize + index]);
        }
        SecureZeroMemory(digest, sizeof(digest));
        if (diff != 0) { return E_FAIL; }
        packet.resize(bodySize);
        return S_OK;
    }

    HRESULT Suite5RtpCipher::AppendSrtcpAuthTag(std::vector<uint8_t>& packet) const
    {
        if (!m_Impl || !m_Impl->Initialized || !m_Impl->AuthEnabled) { return E_UNEXPECTED; }
        if (packet.size() < 8) { return E_INVALIDARG; }
        uint8_t digest[HmacSha1DigestSize]{};
        const HRESULT hr = HmacSha1(
            m_Impl->AuthKey.data(), m_Impl->AuthKey.size(),
            packet.data(), packet.size(), nullptr, 0, digest);
        if (FAILED(hr)) { SecureZeroMemory(digest, sizeof(digest)); return hr; }
        try { packet.insert(packet.end(), digest, digest + m_Impl->AuthTagLen); }
        catch (const std::bad_alloc&) { SecureZeroMemory(digest, sizeof(digest)); return E_OUTOFMEMORY; }
        SecureZeroMemory(digest, sizeof(digest));
        return S_OK;
    }

    HRESULT Suite5RtpCipher::VerifyAndStripSrtcpAuthTag(std::vector<uint8_t>& packet) const
    {
        if (!m_Impl || !m_Impl->Initialized || !m_Impl->AuthEnabled) { return E_UNEXPECTED; }
        if (packet.size() < 8 + m_Impl->AuthTagLen) { return E_INVALIDARG; }
        const size_t bodySize = packet.size() - m_Impl->AuthTagLen;
        uint8_t digest[HmacSha1DigestSize]{};
        const HRESULT hr = HmacSha1(
            m_Impl->AuthKey.data(), m_Impl->AuthKey.size(),
            packet.data(), bodySize, nullptr, 0, digest);
        if (FAILED(hr)) { SecureZeroMemory(digest, sizeof(digest)); return hr; }
        // Constant-time comparison of the truncated tag.
        uint8_t diff = 0;
        for (size_t index = 0; index < m_Impl->AuthTagLen; ++index)
        {
            diff |= static_cast<uint8_t>(digest[index] ^ packet[bodySize + index]);
        }
        SecureZeroMemory(digest, sizeof(digest));
        if (diff != 0) { return E_FAIL; }
        packet.resize(bodySize);
        return S_OK;
    }

    HRESULT Suite5RtpCipher::TransformRtpPacket(
        uint32_t ssrc,
        uint64_t packetIndex,
        const uint8_t* packet,
        size_t packetSize,
        size_t clearPrefixLength,
        std::vector<uint8_t>& transformedPacket) const
    {
        transformedPacket.clear();
        if (!m_Impl || !m_Impl->Initialized) { return E_UNEXPECTED; }
        return TransformSuffix(
            m_Impl->Aes, m_Impl->Salt, ssrc, packetIndex,
            packet, packetSize, clearPrefixLength, 12, 12, transformedPacket);
    }

    HRESULT Suite5RtpCipher::EncryptSrtcpPacket(
        uint32_t packetIndex,
        const uint8_t* packet,
        size_t packetSize,
        std::vector<uint8_t>& encryptedPacket) const
    {
        encryptedPacket.clear();
        if (!m_Impl || !m_Impl->Initialized) { return E_UNEXPECTED; }
        if (!packet || packetSize < 8 || packetIndex > 0x7FFFFFFEu ||
            packetSize > (std::numeric_limits<ULONG>::max)() - 4)
        {
            return E_INVALIDARG;
        }
        const uint32_t ssrc = (static_cast<uint32_t>(packet[4]) << 24) |
            (static_cast<uint32_t>(packet[5]) << 16) |
            (static_cast<uint32_t>(packet[6]) << 8) |
            static_cast<uint32_t>(packet[7]);
        HRESULT hr = TransformSuffix(
            m_Impl->Aes, m_Impl->Salt, ssrc, packetIndex,
            packet, packetSize, 8, 8, 8, encryptedPacket);
        if (FAILED(hr)) { return hr; }
        try
        {
            const uint32_t indexWord = packetIndex | 0x80000000u;
            encryptedPacket.push_back(static_cast<uint8_t>(indexWord >> 24));
            encryptedPacket.push_back(static_cast<uint8_t>(indexWord >> 16));
            encryptedPacket.push_back(static_cast<uint8_t>(indexWord >> 8));
            encryptedPacket.push_back(static_cast<uint8_t>(indexWord));
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            encryptedPacket.clear();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT Suite5RtpCipher::DecryptSrtcpPacket(
        const uint8_t* packet,
        size_t packetSize,
        std::vector<uint8_t>& clearPacket,
        uint32_t& packetIndex,
        bool& wasEncrypted) const
    {
        clearPacket.clear();
        packetIndex = 0;
        wasEncrypted = false;
        if (!m_Impl || !m_Impl->Initialized) { return E_UNEXPECTED; }
        if (!packet || packetSize < 12) { return E_INVALIDARG; }
        const size_t indexOffset = packetSize - 4;
        const uint32_t indexWord = (static_cast<uint32_t>(packet[indexOffset]) << 24) |
            (static_cast<uint32_t>(packet[indexOffset + 1]) << 16) |
            (static_cast<uint32_t>(packet[indexOffset + 2]) << 8) |
            static_cast<uint32_t>(packet[indexOffset + 3]);
        const uint32_t index = indexWord & 0x7FFFFFFFu;
        const bool encrypted = (indexWord & 0x80000000u) != 0;
        if (index > 0x7FFFFFFEu) { return E_INVALIDARG; }
        const size_t bodySize = packetSize - 4;
        if (bodySize < 8) { return E_INVALIDARG; }
        const uint32_t ssrc = (static_cast<uint32_t>(packet[4]) << 24) |
            (static_cast<uint32_t>(packet[5]) << 16) |
            (static_cast<uint32_t>(packet[6]) << 8) |
            static_cast<uint32_t>(packet[7]);

        HRESULT hr = S_OK;
        if (encrypted)
        {
            hr = TransformSuffix(
                m_Impl->Aes, m_Impl->Salt, ssrc, index,
                packet, bodySize, 8, 8, 8, clearPacket);
            if (FAILED(hr)) { return hr; }
        }
        else
        {
            try { clearPacket.assign(packet, packet + bodySize); }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        }
        packetIndex = index;
        wasEncrypted = encrypted;
        return S_OK;
    }

    HRESULT TransformSuite5RtpPacket(
        const Suite5SessionKey& sessionKey,
        const Suite5SessionSalt& sessionSalt,
        uint32_t ssrc,
        uint64_t packetIndex,
        const uint8_t* packet,
        size_t packetSize,
        size_t clearPrefixLength,
        std::vector<uint8_t>& transformedPacket)
    {
        Suite5RtpCipher cipher;
        const HRESULT hr = cipher.Initialize(sessionKey, sessionSalt);
        if (FAILED(hr)) { transformedPacket.clear(); return hr; }
        return cipher.TransformRtpPacket(
            ssrc, packetIndex, packet, packetSize, clearPrefixLength, transformedPacket);
    }
}
