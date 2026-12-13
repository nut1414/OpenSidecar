#pragma once

#include "RapportAead.h"
#include "RapportFraming.h"
#include "RapportKeyAgreement.h"

#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct HidRelayTcpMessage
    {
        uint8_t Tag = 0;
        std::vector<uint8_t> Payload;

        HidRelayTcpMessage() = default;
        HidRelayTcpMessage(const HidRelayTcpMessage&) = delete;
        HidRelayTcpMessage& operator=(const HidRelayTcpMessage&) = delete;

        HidRelayTcpMessage(HidRelayTcpMessage&& other) noexcept
            : Tag(other.Tag), Payload(std::move(other.Payload))
        {
            other.Tag = 0;
        }

        HidRelayTcpMessage& operator=(HidRelayTcpMessage&& other) noexcept
        {
            if (this != &other)
            {
                Clear();
                Tag = other.Tag;
                Payload = std::move(other.Payload);
                other.Tag = 0;
            }
            return *this;
        }

        ~HidRelayTcpMessage() { Clear(); }

        void Clear() noexcept
        {
            if (!Payload.empty())
                SecureZeroMemory(Payload.data(), Payload.size());
            Payload.clear();
            Tag = 0;
        }
    };

    // Incremental encrypted-object codec for an established type-2 TCP flow.
    // The native stream name is supplied explicitly because the exact name
    // used by the HIDRelay caller has not yet been confirmed on the wire.
    // This class does not implement HIDRelay's decrypted message schema.
    class HidRelayEncryptedTcpStream final
    {
    public:
        HRESULT Initialize(const RapportStreamPsk& psk,
            std::string_view streamName, bool isClient)
        {
            Clear();
            RapportX25519Key sendKey{}, receiveKey{};
            HRESULT hr = DeriveRapportDirectionalKeys(psk, streamName,
                isClient, sendKey, receiveKey);
            if (SUCCEEDED(hr)) hr = m_Aead.Initialize(
                sendKey.data(), receiveKey.data(), sendKey.size());
            SecureZeroMemory(sendKey.data(), sendKey.size());
            SecureZeroMemory(receiveKey.data(), receiveKey.size());
            if (FAILED(hr))
            {
                m_Aead.Clear();
                return hr;
            }
            m_Initialized = true;
            return S_OK;
        }

        HRESULT Encrypt(uint8_t tag, const uint8_t* payload, size_t payloadSize,
            std::vector<uint8_t>& tcpBytes)
        {
            tcpBytes.clear();
            if (!m_Initialized || m_Failed || (!payload && payloadSize))
                return E_INVALIDARG;
            const HRESULT hr = m_Aead.EncryptFrame(tag, payload, payloadSize, tcpBytes);
            if (FAILED(hr))
            {
                m_Failed = true;
                if (!tcpBytes.empty()) SecureZeroMemory(tcpBytes.data(), tcpBytes.size());
                tcpBytes.clear();
            }
            return hr;
        }

        bool FeedTcpBytes(const uint8_t* bytes, size_t size,
            std::vector<HidRelayTcpMessage>& messages)
        {
            // A caller may reuse its output vector. Erase any prior plaintext
            // before dropping those message objects.
            messages.clear();
            if (!m_Initialized || m_Failed || (!bytes && size)) return false;
            std::vector<std::vector<uint8_t>> frames;
            if (m_Decoder.Feed(bytes, size, frames) != RapportFrameFeedResult::Accepted)
                return Fail(messages);
            try
            {
                for (const auto& frame : frames)
                {
                    HidRelayTcpMessage message{};
                    if (FAILED(m_Aead.DecryptFrame(frame.data(), frame.size(),
                            message.Tag, message.Payload)))
                        return Fail(messages);
                    messages.push_back(std::move(message));
                }
                return true;
            }
            catch (...)
            {
                return Fail(messages);
            }
        }

        void Clear() noexcept
        {
            m_Aead.Clear();
            m_Decoder.Reset();
            m_Initialized = false;
            m_Failed = false;
        }

        bool IsUsable() const noexcept { return m_Initialized && !m_Failed; }

    private:
        bool Fail(std::vector<HidRelayTcpMessage>& messages) noexcept
        {
            messages.clear();
            m_Failed = true;
            m_Aead.Clear();
            m_Decoder.Reset();
            return false;
        }

        RapportAeadStream m_Aead;
        RapportFrameDecoder m_Decoder{ 2 * 1024 * 1024 };
        bool m_Initialized = false;
        bool m_Failed = false;
    };
}
