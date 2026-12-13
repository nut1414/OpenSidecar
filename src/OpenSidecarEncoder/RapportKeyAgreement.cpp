#include "RapportKeyAgreement.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    namespace
    {
        constexpr ULONG Curve25519Bits = 255;
        constexpr ULONG Curve25519KeyBytes = 32;
        constexpr size_t EccBlobHeaderSize = sizeof(BCRYPT_ECCKEY_BLOB);

        HRESULT OpenCurve25519(BCRYPT_ALG_HANDLE& algorithm)
        {
            algorithm = nullptr;
            NTSTATUS status = BCryptOpenAlgorithmProvider(
                &algorithm, BCRYPT_ECDH_ALGORITHM, nullptr, 0);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            status = BCryptSetProperty(algorithm, BCRYPT_ECC_CURVE_NAME,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_ECC_CURVE_25519)),
                static_cast<ULONG>(sizeof(BCRYPT_ECC_CURVE_25519)), 0);
            if (status < 0)
            {
                BCryptCloseAlgorithmProvider(algorithm, 0);
                algorithm = nullptr;
                return HRESULT_FROM_NT(status);
            }
            return S_OK;
        }

        HRESULT HmacSha512(const uint8_t* key, size_t keySize,
            const uint8_t* first, size_t firstSize,
            const uint8_t* second, size_t secondSize,
            const uint8_t* third, size_t thirdSize,
            std::array<uint8_t, 64>& digest)
        {
            digest.fill(0);
            constexpr size_t maxUlong = (std::numeric_limits<ULONG>::max)();
            if ((!key && keySize) || (!first && firstSize) || (!second && secondSize) ||
                (!third && thirdSize) || keySize > maxUlong || firstSize > maxUlong ||
                secondSize > maxUlong || thirdSize > maxUlong)
            {
                return E_INVALIDARG;
            }

            BCRYPT_ALG_HANDLE algorithm = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            std::vector<uint8_t> keyObject;
            HRESULT hr = E_FAIL;
            NTSTATUS status = BCryptOpenAlgorithmProvider(
                &algorithm, BCRYPT_SHA512_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
            if (status < 0) { return HRESULT_FROM_NT(status); }
            do
            {
                ULONG objectSize = 0, resultSize = 0;
                status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                    reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &resultSize, 0);
                if (status < 0) { hr = HRESULT_FROM_NT(status); break; }
                if (resultSize != sizeof(objectSize) || objectSize == 0)
                {
                    hr = E_UNEXPECTED;
                    break;
                }
                try { keyObject.resize(objectSize); }
                catch (const std::bad_alloc&) { hr = E_OUTOFMEMORY; break; }
                status = BCryptCreateHash(algorithm, &hash, keyObject.data(), objectSize,
                    const_cast<PUCHAR>(key), static_cast<ULONG>(keySize), 0);
                if (status < 0) { hr = HRESULT_FROM_NT(status); break; }

                hr = S_OK;
                for (const auto& part : { std::pair<const uint8_t*, size_t>{first, firstSize},
                                          {second, secondSize}, {third, thirdSize} })
                {
                    if (part.second == 0) { continue; }
                    status = BCryptHashData(hash, const_cast<PUCHAR>(part.first),
                        static_cast<ULONG>(part.second), 0);
                    if (status < 0) { hr = HRESULT_FROM_NT(status); break; }
                }
                if (FAILED(hr)) { break; }
                status = BCryptFinishHash(hash, digest.data(),
                    static_cast<ULONG>(digest.size()), 0);
                hr = status < 0 ? HRESULT_FROM_NT(status) : S_OK;
            } while (false);

            if (hash) { BCryptDestroyHash(hash); }
            if (!keyObject.empty()) { SecureZeroMemory(keyObject.data(), keyObject.size()); }
            BCryptCloseAlgorithmProvider(algorithm, 0);
            if (FAILED(hr)) { SecureZeroMemory(digest.data(), digest.size()); }
            return hr;
        }

        HRESULT HkdfSha512(const uint8_t* inputKey, size_t inputKeySize,
            const uint8_t* salt, size_t saltSize,
            const uint8_t* info, size_t infoSize, uint8_t output[32])
        {
            if (!inputKey || inputKeySize == 0 || (!salt && saltSize) ||
                (!info && infoSize) || !output ||
                infoSize > (std::numeric_limits<ULONG>::max)() - 1)
            {
                return E_INVALIDARG;
            }
            std::array<uint8_t, 64> zeroSalt{}, prk{}, block{};
            const uint8_t* actualSalt = saltSize ? salt : zeroSalt.data();
            const size_t actualSaltSize = saltSize ? saltSize : zeroSalt.size();
            HRESULT hr = HmacSha512(actualSalt, actualSaltSize,
                inputKey, inputKeySize, nullptr, 0, nullptr, 0, prk);
            if (SUCCEEDED(hr))
            {
                const uint8_t counter = 1;
                hr = HmacSha512(prk.data(), prk.size(), info, infoSize,
                    &counter, 1, nullptr, 0, block);
            }
            if (SUCCEEDED(hr)) { std::copy_n(block.begin(), 32, output); }
            else { SecureZeroMemory(output, 32); }
            SecureZeroMemory(zeroSalt.data(), zeroSalt.size());
            SecureZeroMemory(prk.data(), prk.size());
            SecureZeroMemory(block.data(), block.size());
            return hr;
        }
    }

    HRESULT DeriveRapportHkdfSha512(const uint8_t* inputKey, size_t inputKeySize,
        const uint8_t* salt, size_t saltSize, const uint8_t* info, size_t infoSize,
        uint8_t output[32])
    {
        return HkdfSha512(inputKey, inputKeySize, salt, saltSize, info, infoSize, output);
    }

    RapportX25519KeyPair::~RapportX25519KeyPair() { Reset(); }

    void RapportX25519KeyPair::Reset() noexcept
    {
        if (m_privateKey) { BCryptDestroyKey(m_privateKey); m_privateKey = nullptr; }
        if (m_algorithm) { BCryptCloseAlgorithmProvider(m_algorithm, 0); m_algorithm = nullptr; }
        SecureZeroMemory(m_publicKey.data(), m_publicKey.size());
    }

    HRESULT RapportX25519KeyPair::Initialize()
    {
        Reset();
        HRESULT hr = OpenCurve25519(m_algorithm);
        if (FAILED(hr)) { return hr; }
        NTSTATUS status = BCryptGenerateKeyPair(m_algorithm, &m_privateKey, Curve25519Bits, 0);
        if (status >= 0) { status = BCryptFinalizeKeyPair(m_privateKey, 0); }
        if (status < 0) { hr = HRESULT_FROM_NT(status); }

        ULONG blobSize = 0;
        if (SUCCEEDED(hr))
        {
            status = BCryptExportKey(m_privateKey, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                nullptr, 0, &blobSize, 0);
            if (status < 0) { hr = HRESULT_FROM_NT(status); }
        }
        if (SUCCEEDED(hr) && blobSize != EccBlobHeaderSize + 2 * Curve25519KeyBytes)
        {
            hr = E_UNEXPECTED;
        }

        std::vector<uint8_t> publicBlob;
        if (SUCCEEDED(hr))
        {
            try { publicBlob.resize(blobSize); }
            catch (const std::bad_alloc&) { hr = E_OUTOFMEMORY; }
        }
        if (SUCCEEDED(hr))
        {
            ULONG written = 0;
            status = BCryptExportKey(m_privateKey, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                publicBlob.data(), blobSize, &written, 0);
            if (status < 0) { hr = HRESULT_FROM_NT(status); }
            else if (written != blobSize) { hr = E_UNEXPECTED; }
        }
        if (SUCCEEDED(hr))
        {
            BCRYPT_ECCKEY_BLOB header{};
            std::memcpy(&header, publicBlob.data(), sizeof(header));
            if (header.dwMagic != BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC ||
                header.cbKey != Curve25519KeyBytes ||
                std::any_of(publicBlob.begin() + EccBlobHeaderSize + Curve25519KeyBytes,
                    publicBlob.end(), [](uint8_t value) { return value != 0; }))
            {
                hr = E_UNEXPECTED;
            }
            else
            {
                std::copy_n(publicBlob.begin() + EccBlobHeaderSize,
                    m_publicKey.size(), m_publicKey.begin());
            }
        }
        if (FAILED(hr)) { Reset(); }
        return hr;
    }

    HRESULT RapportX25519KeyPair::DeriveSharedSecret(
        const RapportX25519Key& peerPublicKey,
        RapportX25519Key& sharedSecret) const
    {
        sharedSecret.fill(0);
        if (!m_algorithm || !m_privateKey) { return E_UNEXPECTED; }

        std::array<uint8_t, EccBlobHeaderSize + 2 * Curve25519KeyBytes> publicBlob{};
        const BCRYPT_ECCKEY_BLOB header{ BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC, Curve25519KeyBytes };
        std::memcpy(publicBlob.data(), &header, sizeof(header));
        std::copy(peerPublicKey.begin(), peerPublicKey.end(), publicBlob.begin() + EccBlobHeaderSize);

        BCRYPT_KEY_HANDLE peerKey = nullptr;
        BCRYPT_SECRET_HANDLE secret = nullptr;
        NTSTATUS status = BCryptImportKeyPair(m_algorithm, nullptr, BCRYPT_ECCPUBLIC_BLOB,
            &peerKey, publicBlob.data(), static_cast<ULONG>(publicBlob.size()), 0);
        if (status >= 0) { status = BCryptSecretAgreement(m_privateKey, peerKey, &secret, 0); }
        if (status >= 0)
        {
            ULONG written = 0;
            status = BCryptDeriveKey(secret, BCRYPT_KDF_RAW_SECRET, nullptr,
                sharedSecret.data(), static_cast<ULONG>(sharedSecret.size()), &written, 0);
            if (status >= 0 && written != sharedSecret.size()) { status = NTE_BAD_DATA; }
        }
        if (secret) { BCryptDestroySecret(secret); }
        if (peerKey) { BCryptDestroyKey(peerKey); }
        if (status < 0) { SecureZeroMemory(sharedSecret.data(), sharedSecret.size()); return HRESULT_FROM_NT(status); }
        // Windows CNG's BCRYPT_KDF_RAW_SECRET returns the X25519 shared secret in
        // reversed (little-endian) byte order relative to RFC 7748, which every
        // interoperating peer (libsodium, Python cryptography, and the iPad's
        // Rapport/Companion Pair-Verify) uses. Reverse it to the standard order.
        // Confirmed offline against libsodium crypto_scalarmult via the probe's
        // --x25519-interop-self-test (secret_reversed_match=true).
        std::reverse(sharedSecret.begin(), sharedSecret.end());
        if (std::all_of(sharedSecret.begin(), sharedSecret.end(),
            [](uint8_t value) { return value == 0; }))
        {
            SecureZeroMemory(sharedSecret.data(), sharedSecret.size());
            return NTE_BAD_DATA;
        }
        return S_OK;
    }

    HRESULT DeriveRapportStreamPsk(const RapportX25519Key& sharedSecret, RapportStreamPsk& psk)
    {
        static constexpr uint8_t salt[] = { 'S', 'a', 'l', 't' };
        static constexpr uint8_t info[] = { 'I', 'n', 'f', 'o' };
        return HkdfSha512(sharedSecret.data(), sharedSecret.size(),
            salt, sizeof(salt), info, sizeof(info), psk.data());
    }

    HRESULT DeriveRapportDirectionalKeys(const RapportStreamPsk& psk,
        std::string_view streamName, bool isClient,
        RapportX25519Key& sendKey, RapportX25519Key& receiveKey)
    {
        sendKey.fill(0);
        receiveKey.fill(0);
        if (streamName.empty() || streamName.size() > 1024) { return E_INVALIDARG; }
        try
        {
            const std::string_view sendPrefix = isClient ? "ClientEncrypt-" : "ServerEncrypt-";
            const std::string_view receivePrefix = isClient ? "ServerEncrypt-" : "ClientEncrypt-";
            std::vector<uint8_t> sendInfo, receiveInfo;
            sendInfo.reserve(sendPrefix.size() + streamName.size());
            receiveInfo.reserve(receivePrefix.size() + streamName.size());
            sendInfo.insert(sendInfo.end(), sendPrefix.begin(), sendPrefix.end());
            sendInfo.insert(sendInfo.end(), streamName.begin(), streamName.end());
            receiveInfo.insert(receiveInfo.end(), receivePrefix.begin(), receivePrefix.end());
            receiveInfo.insert(receiveInfo.end(), streamName.begin(), streamName.end());
            HRESULT hr = HkdfSha512(psk.data(), psk.size(), nullptr, 0,
                sendInfo.data(), sendInfo.size(), sendKey.data());
            if (SUCCEEDED(hr))
            {
                hr = HkdfSha512(psk.data(), psk.size(), nullptr, 0,
                    receiveInfo.data(), receiveInfo.size(), receiveKey.data());
            }
            SecureZeroMemory(sendInfo.data(), sendInfo.size());
            SecureZeroMemory(receiveInfo.data(), receiveInfo.size());
            if (FAILED(hr)) { sendKey.fill(0); receiveKey.fill(0); }
            return hr;
        }
        catch (const std::bad_alloc&)
        {
            sendKey.fill(0); receiveKey.fill(0); return E_OUTOFMEMORY;
        }
        catch (...)
        {
            sendKey.fill(0); receiveKey.fill(0); return E_FAIL;
        }
    }
}
