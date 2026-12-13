#include "AvcRtpPipeline.h"

#include <new>

namespace OpenSidecar
{
    AvcRtpPipeline::AvcRtpPipeline(
        const H264RtpPacketizerConfig& packetizerConfig,
        size_t rtpClearPrefixLength)
        : m_Config(packetizerConfig),
          m_ClearPrefixLength(rtpClearPrefixLength),
          m_Packetizer(packetizerConfig)
    {
    }

    HRESULT AvcRtpPipeline::Initialize(
        const uint8_t* mediaKeyContext,
        size_t mediaKeyContextSize,
        EncryptedRtpPacketSink sink,
        void* sinkContext)
    {
        // The suite-5 clear prefix is the 12-byte RTP base header, plus the
        // 8-byte Apple RTP header extension when it is emitted (SRTP leaves the
        // header and extension in the clear and encrypts the payload after it).
        const size_t requiredClearPrefix = m_Config.EmitAppleRtpExtension ? 20u : 12u;
        if (m_Initialized || !sink || !mediaKeyContext ||
            mediaKeyContextSize != 46 || m_Config.PayloadType > 0x7F ||
            m_Config.MaxPacketSize < 15 || m_ClearPrefixLength != requiredClearPrefix)
        {
            return E_INVALIDARG;
        }

        Suite5SessionKey sessionKey{};
        Suite5SessionSalt sessionSalt{};
        HRESULT hr = DeriveSuite5SessionMaterial(
            mediaKeyContext, mediaKeyContextSize, sessionKey, sessionSalt,
            m_Config.SrtpCipherKeyLabel);
        if (SUCCEEDED(hr))
        {
            hr = m_Cipher.Initialize(sessionKey, sessionSalt);
        }
        SecureZeroMemory(sessionKey.data(), sessionKey.size());
        SecureZeroMemory(sessionSalt.data(), sessionSalt.size());
        if (FAILED(hr)) { return hr; }

        // Optional SRTP authentication (suite 7 on the live device requires it).
        if (m_Config.SrtpAuthTagLength != 0)
        {
            Suite5AuthKey authKey{};
            hr = DeriveSuite5AuthKey(mediaKeyContext, mediaKeyContextSize,
                m_Config.SrtpAuthKeyLabel, authKey);
            if (SUCCEEDED(hr))
            {
                hr = m_Cipher.EnableAuthentication(authKey, m_Config.SrtpAuthTagLength);
            }
            SecureZeroMemory(authKey.data(), authKey.size());
            if (FAILED(hr)) { return hr; }
        }

        // The live iPad derives a dedicated SRTCP key set: encryption at KDF
        // label 3, authentication at label 4 and salt at label 5. A captured
        // receiver report decrypts and authenticates only with those labels;
        // the RTP set (0/1/2) is rejected for RTCP.
        Suite5SessionKey rtcpKey{};
        Suite5SessionSalt rtcpSalt{};
        hr = DeriveSuite5SessionMaterial(mediaKeyContext, mediaKeyContextSize,
            rtcpKey, rtcpSalt, 3, 5);
        if (SUCCEEDED(hr)) { hr = m_RtcpCipher.Initialize(rtcpKey, rtcpSalt); }
        SecureZeroMemory(rtcpKey.data(), rtcpKey.size());
        SecureZeroMemory(rtcpSalt.data(), rtcpSalt.size());
        if (FAILED(hr)) { return hr; }
        if (m_Config.SrtpAuthTagLength != 0)
        {
            Suite5AuthKey rtcpAuthKey{};
            hr = DeriveSuite5AuthKey(mediaKeyContext, mediaKeyContextSize, 4, rtcpAuthKey);
            if (SUCCEEDED(hr))
            {
                hr = m_RtcpCipher.EnableAuthentication(
                    rtcpAuthKey, m_Config.SrtpAuthTagLength);
            }
            SecureZeroMemory(rtcpAuthKey.data(), rtcpAuthKey.size());
            if (FAILED(hr)) { return hr; }
        }

        m_Sink = sink;
        m_SinkContext = sinkContext;
        m_Initialized = true;
        return S_OK;
    }

    HRESULT AvcRtpPipeline::InitializeWithCallerSuppliedSessionId(
        const uint8_t* streamKey,
        size_t streamKeySize,
        const CallerSuppliedSidecarSessionId& sessionId,
        EncryptedRtpPacketSink sink,
        void* sinkContext)
    {
        SidecarMediaKey mediaKey{};
        HRESULT hr = BuildSidecarMediaKey(
            streamKey, streamKeySize, sessionId.Bytes(), mediaKey);
        if (SUCCEEDED(hr))
        {
            hr = Initialize(mediaKey.data(), mediaKey.size(), sink, sinkContext);
        }
        SecureZeroMemory(mediaKey.data(), mediaKey.size());
        return hr;
    }

    HRESULT AvcRtpPipeline::SendAccessUnit(
        const uint8_t* annexB,
        size_t size,
        int64_t timeHns)
    {
        if (!m_Initialized || m_Failed) { return E_UNEXPECTED; }
        if (!annexB || size == 0 || timeHns < 0) { return E_INVALIDARG; }

        // The caller's 100 ns timeline is converted at the configured RTP
        // clock rate (24 kHz for the Sidecar receiver; 90 kHz for RFC 6184).
        const uint32_t timestamp = AvcRtpTimestampForHns(timeHns, m_Config.RtpClockRateHz);
        std::vector<H264RtpPacket> packets;
        HRESULT hr = m_Packetizer.PacketizeAccessUnit(
            annexB, size, timestamp, packets);
        if (FAILED(hr)) { return hr; }
        if (packets.empty()) { return E_UNEXPECTED; }

        size_t markerCount = 0;
        size_t groupCount = 1;
        for (size_t index = 0; index < packets.size(); ++index)
        {
            const H264RtpPacket& packet = packets[index];
            if (index != 0 && packets[index - 1].Timestamp != packet.Timestamp)
            {
                ++groupCount;
            }
            // The marker closes the packet group it belongs to. An access unit
            // usually maps to one group, but the imgdesc travels in its own
            // group one timestamp below the frame, so mid-AU markers are valid
            // exactly at a timestamp boundary.
            const bool lastOfGroup =
                (index + 1 == packets.size()) ||
                packets[index + 1].Timestamp != packet.Timestamp;
            markerCount += packet.Marker;
            if (packet.Bytes.size() > m_Config.MaxPacketSize ||
                packet.Bytes.size() < m_ClearPrefixLength ||
                packet.Marker != lastOfGroup)
            {
                m_Failed = true;
                return E_UNEXPECTED;
            }

            std::vector<uint8_t> encrypted;
            hr = m_Cipher.TransformRtpPacket(
                m_Config.Ssrc, packet.PacketIndex,
                packet.Bytes.data(), packet.Bytes.size(),
                m_ClearPrefixLength, encrypted);
            if (FAILED(hr))
            {
                m_Failed = true;
                return hr;
            }
            if (m_Cipher.AuthTagLength() != 0)
            {
                hr = m_Cipher.AppendAuthTag(m_Config.Ssrc, packet.PacketIndex, encrypted);
                if (FAILED(hr))
                {
                    m_Failed = true;
                    return hr;
                }
            }
            try
            {
                hr = m_Sink(
                    encrypted.data(), encrypted.size(), packet, m_SinkContext);
            }
            catch (const std::bad_alloc&)
            {
                hr = E_OUTOFMEMORY;
            }
            catch (...)
            {
                hr = E_FAIL;
            }
            if (hr != S_OK)
            {
                // Packetizer sequence state has advanced for the complete AU.
                // A partial transmission, or a sink decline (S_FALSE), cannot
                // safely continue this stream. Treat nonfailure success codes
                // as an aborted send rather than counting a dropped packet.
                m_Failed = true;
                return FAILED(hr) ? hr : E_ABORT;
            }
            ++m_Stats.PacketsAcceptedBySink;
            m_Stats.PayloadOctetsAcceptedBySink +=
                packet.Bytes.size() - m_ClearPrefixLength;
        }
        if (markerCount != groupCount)
        {
            m_Failed = true;
            return E_UNEXPECTED;
        }
        ++m_Stats.AccessUnitsAccepted;
        return S_OK;
    }

    HRESULT AvcRtpPipeline::EncryptRtcpPacket(
        uint32_t index,
        const uint8_t* packet,
        size_t size,
        std::vector<uint8_t>& out)
    {
        if (!m_Initialized || m_Failed) { return E_UNEXPECTED; }

        // EncryptSrtcpPacket validates the 8-byte RTCP minimum, the 31-bit
        // index, the E-bit/index suffix and the AES-CM length limits. Suite 7
        // also requires the SRTCP auth tag after the index word (the live
        // receiver drops untagged SRTCP before parsing the report).
        HRESULT hr = m_RtcpCipher.EncryptSrtcpPacket(index, packet, size, out);
        if (SUCCEEDED(hr) && m_RtcpCipher.AuthTagLength() != 0)
        {
            hr = m_RtcpCipher.AppendSrtcpAuthTag(out);
        }
        if (FAILED(hr)) { out.clear(); }
        return hr;
    }
}
