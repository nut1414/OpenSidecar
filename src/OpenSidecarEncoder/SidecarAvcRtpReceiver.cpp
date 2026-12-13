#include "SidecarAvcRtpReceiver.h"

#include <new>

namespace OpenSidecar
{
    namespace
    {
        constexpr uint64_t MaxPacketIndex = 0xFFFFFFFFFFFFull;
        constexpr uint64_t ReplayWindowSize = 64;
    }

    SidecarAvcRtpReceiver::SidecarAvcRtpReceiver(
        const SidecarAvcRtpReceiverConfig& config)
        : m_Config(config),
          m_Depacketizer({ config.PayloadType, config.Ssrc, config.MaxAccessUnitSize })
    {
    }

    HRESULT SidecarAvcRtpReceiver::Initialize(
        const uint8_t* mediaKeyContext,
        size_t mediaKeyContextSize)
    {
        if (m_Initialized || !mediaKeyContext || mediaKeyContextSize != 46 ||
            m_Config.PayloadType > 0x7F)
        {
            return E_INVALIDARG;
        }

        Suite5SessionKey sessionKey{};
        Suite5SessionSalt sessionSalt{};
        HRESULT hr = DeriveSuite5SessionMaterial(
            mediaKeyContext, mediaKeyContextSize, sessionKey, sessionSalt);
        if (SUCCEEDED(hr)) hr = m_Cipher.Initialize(sessionKey, sessionSalt);
        SecureZeroMemory(sessionKey.data(), sessionKey.size());
        SecureZeroMemory(sessionSalt.data(), sessionSalt.size());
        if (FAILED(hr)) return hr;

        m_Initialized = true;
        return S_OK;
    }

    HRESULT SidecarAvcRtpReceiver::InitializeForSidecarSession(
        const uint8_t* streamKey,
        size_t streamKeySize,
        const SidecarSessionId& sessionId)
    {
        SidecarMediaKey mediaKey{};
        const HRESULT hr = BuildSidecarMediaKey(
            streamKey, streamKeySize, sessionId, mediaKey);
        const HRESULT initializeResult = SUCCEEDED(hr)
            ? Initialize(mediaKey.data(), mediaKey.size())
            : hr;
        SecureZeroMemory(mediaKey.data(), mediaKey.size());
        return initializeResult;
    }

    HRESULT SidecarAvcRtpReceiver::EstimatePacketIndex(
        uint16_t sequence,
        uint64_t& packetIndex) const
    {
        packetIndex = 0;
        uint32_t rolloverCounter = m_Config.InitialRolloverCounter;
        if (m_HavePacketIndex)
        {
            rolloverCounter = static_cast<uint32_t>(m_HighestPacketIndex >> 16);
            const uint16_t highestSequence = static_cast<uint16_t>(m_HighestPacketIndex);

            // RFC 3711 Appendix A rollover estimate. Keep adjacent older-ROC
            // packets addressable for a small reorder window around wrap.
            if (highestSequence < 0x8000 && sequence > highestSequence &&
                static_cast<uint16_t>(sequence - highestSequence) > 0x8000)
            {
                if (rolloverCounter == 0) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                --rolloverCounter;
            }
            else if (highestSequence >= 0x8000 && sequence < highestSequence &&
                static_cast<uint16_t>(highestSequence - sequence) > 0x8000)
            {
                if (rolloverCounter == 0xFFFFFFFF) return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
                ++rolloverCounter;
            }
        }

        packetIndex = (static_cast<uint64_t>(rolloverCounter) << 16) | sequence;
        if (packetIndex > MaxPacketIndex) return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);

        if (m_HavePacketIndex)
        {
            if (packetIndex > m_HighestPacketIndex) return S_OK;
            const uint64_t age = m_HighestPacketIndex - packetIndex;
            if (age >= ReplayWindowSize || ((m_ReplayBitmap >> age) & 1) != 0)
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        return S_OK;
    }

    void SidecarAvcRtpReceiver::CommitPacketIndex(uint64_t packetIndex)
    {
        if (!m_HavePacketIndex)
        {
            m_HighestPacketIndex = packetIndex;
            m_ReplayBitmap = 1;
            m_HavePacketIndex = true;
            return;
        }
        if (packetIndex > m_HighestPacketIndex)
        {
            const uint64_t advance = packetIndex - m_HighestPacketIndex;
            m_ReplayBitmap = advance >= ReplayWindowSize
                ? 1
                : (m_ReplayBitmap << advance) | 1;
            m_HighestPacketIndex = packetIndex;
        }
        else
        {
            m_ReplayBitmap |= uint64_t{ 1 } << (m_HighestPacketIndex - packetIndex);
        }
    }

    HRESULT SidecarAvcRtpReceiver::ProcessEncryptedRtpPacket(
        const uint8_t* packet,
        size_t packetSize,
        bool& accessUnitComplete,
        std::vector<uint8_t>& annexB,
        uint32_t* accessUnitTimestamp)
    {
        accessUnitComplete = false;
        annexB.clear();
        if (accessUnitTimestamp) *accessUnitTimestamp = 0;
        const auto reject = [this](HRESULT hr)
        {
            ++m_Stats.PacketsRejected;
            return hr;
        };
        if (!m_Initialized) return reject(E_UNEXPECTED);
        if (!packet || packetSize < 13 || (packet[0] >> 6) != 2 ||
            (packet[0] & 0x3F) != 0 || (packet[1] & 0x7F) != m_Config.PayloadType)
        {
            return reject(E_INVALIDARG);
        }

        const uint32_t ssrc =
            (static_cast<uint32_t>(packet[8]) << 24) |
            (static_cast<uint32_t>(packet[9]) << 16) |
            (static_cast<uint32_t>(packet[10]) << 8) |
            static_cast<uint32_t>(packet[11]);
        if (ssrc != m_Config.Ssrc) return reject(E_INVALIDARG);

        const uint16_t sequence = static_cast<uint16_t>(
            (static_cast<uint16_t>(packet[2]) << 8) | packet[3]);
        uint64_t packetIndex = 0;
        HRESULT hr = EstimatePacketIndex(sequence, packetIndex);
        if (FAILED(hr)) return reject(hr);

        std::vector<uint8_t> clearPacket;
        hr = m_Cipher.TransformRtpPacket(
            m_Config.Ssrc, packetIndex, packet, packetSize, 12, clearPacket);
        if (FAILED(hr)) return reject(hr);

        hr = m_Depacketizer.FeedRtpPacket(
            clearPacket.data(), clearPacket.size(), accessUnitComplete, annexB,
            accessUnitTimestamp);
        if (FAILED(hr))
        {
            accessUnitComplete = false;
            annexB.clear();
            return reject(hr);
        }

        CommitPacketIndex(packetIndex);
        ++m_Stats.PacketsAccepted;
        if (accessUnitComplete) ++m_Stats.AccessUnitsCompleted;
        return S_OK;
    }

    void SidecarAvcRtpReceiver::Reset()
    {
        m_Depacketizer.Reset();
        m_Stats = {};
        m_HighestPacketIndex = 0;
        m_ReplayBitmap = 0;
        m_HavePacketIndex = false;
    }
}
