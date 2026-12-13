#pragma once

#include "AvcRtpPipeline.h"
#include "NativeRapportRequestPump.h"
#include "NativeSidecarLinkHandoff.h"
#include "NcmIpv6UdpRtpNtbSink.h"
#include "SidecarMediaTransport.h"

#include <array>
#include <memory>
#include <new>
#include <string_view>

namespace OpenSidecar
{
    // Owns the Windows media-side composition after authenticated type-3
    // negotiation and native session UUID acquisition. Both client- and
    // responder-role initializers are supported; the caller owns the USB
    // channel and callback context for this object's entire lifetime.
    class NativeSidecarAvcNcmSession final
    {
    public:
        HRESULT InitializeFromCallerSuppliedSessionUuid(
            const NativeUdpNwPathStreamStartReport& streamStart,
            std::string_view nativeSessionUuid,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress,
            const std::array<uint8_t, 6>& observedPeerMac,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Ready || !streamStart.IsComplete() || streamStart.Request.Xid == 0 ||
                !writer)
                return E_INVALIDARG;

            NcmIpv6UdpRtpConfig transport{};
            HRESULT hr = BuildSidecarMediaNcmConfig(streamStart.Response,
                localPort, localMac, localAddress, observedPeerMac, ncm, transport);
            if (FAILED(hr)) return hr;

            return InitializeCore(streamStart.Response.StreamKey, nativeSessionUuid,
                packetizer, rtpClearPrefixLength, transport, initialNtbSequence,
                writer, writerContext);
        }

        // Prefer the canonical 16-byte UUID representation when it is
        // obtained directly from the authenticated native session handoff.
        // The caller must preserve NSUUID getUUIDBytes ordering; do not pass
        // the raw in-memory bytes of a Windows GUID.
        HRESULT InitializeWithCallerSuppliedSessionId(
            const NativeUdpNwPathStreamStartReport& streamStart,
            const CallerSuppliedSidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress,
            const std::array<uint8_t, 6>& observedPeerMac,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Ready || !streamStart.IsComplete() || streamStart.Request.Xid == 0 ||
                !writer)
                return E_INVALIDARG;

            NcmIpv6UdpRtpConfig transport{};
            HRESULT hr = BuildSidecarMediaNcmConfig(streamStart.Response,
                localPort, localMac, localAddress, observedPeerMac, ncm, transport);
            if (FAILED(hr)) return hr;

            return InitializeCore(streamStart.Response.StreamKey, nativeSessionId.Bytes(),
                packetizer, rtpClearPrefixLength, transport, initialNtbSequence,
                writer, writerContext);
        }

        // Initialize only after binding the negotiated media route to the
        // authenticated Companion/RDLink handoff. The media session UUID is a
        // separate same-session input; this method does not infer or validate
        // its provenance from Companion counters or peer identity.
        HRESULT InitializeFromAuthenticatedHandoffWithCallerSuppliedSessionId(
            const NativeUdpNwPathStreamStartReport& streamStart,
            const NativeNcmSidecarLinkHandoff& handoff,
            const CallerSuppliedSidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Ready || !streamStart.IsComplete() || streamStart.Request.Xid == 0 ||
                !writer)
                return E_INVALIDARG;

            NcmIpv6UdpRtpConfig transport{};
            const HRESULT hr = BuildNativeNcmSidecarMediaConfig(
                handoff, streamStart.Response, localPort, ncm, transport);
            if (FAILED(hr)) return hr;

            return InitializeCore(streamStart.Response.StreamKey, nativeSessionId.Bytes(),
                packetizer, rtpClearPrefixLength, transport, initialNtbSequence,
                writer, writerContext);
        }

        // Initialize the Windows sender after responding to an authenticated
        // iPad-originated type-3 request. `localStreamKey` must be the fresh
        // key placed in the encrypted Rapport response; peer endpoint fields
        // come from that request or current-link NDP evidence.
        HRESULT InitializeAsResponderFromCallerSuppliedSessionUuid(
            const UdpNwPathStreamStartRequest& streamRequest,
            const std::array<uint8_t, 32>& localStreamKey,
            std::string_view nativeSessionUuid,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress,
            const std::array<uint8_t, 16>& observedPeerAddress,
            const std::array<uint8_t, 6>& observedPeerMac,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Ready || !writer) return E_INVALIDARG;
            NcmIpv6UdpRtpConfig transport{};
            const HRESULT hr = BuildSidecarMediaNcmConfigForRequest(streamRequest,
                observedPeerAddress, localPort, localMac, localAddress,
                observedPeerMac, ncm, transport);
            if (FAILED(hr)) return hr;
            return InitializeCore(localStreamKey, nativeSessionUuid, packetizer,
                rtpClearPrefixLength, transport, initialNtbSequence, writer, writerContext);
        }

        HRESULT InitializeAsResponderWithCallerSuppliedSessionId(
            const UdpNwPathStreamStartRequest& streamRequest,
            const std::array<uint8_t, 32>& localStreamKey,
            const CallerSuppliedSidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress,
            const std::array<uint8_t, 16>& observedPeerAddress,
            const std::array<uint8_t, 6>& observedPeerMac,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Ready || !writer) return E_INVALIDARG;
            NcmIpv6UdpRtpConfig transport{};
            const HRESULT hr = BuildSidecarMediaNcmConfigForRequest(streamRequest,
                observedPeerAddress, localPort, localMac, localAddress,
                observedPeerMac, ncm, transport);
            if (FAILED(hr)) return hr;
            return InitializeCore(localStreamKey, nativeSessionId.Bytes(), packetizer,
                rtpClearPrefixLength, transport, initialNtbSequence, writer, writerContext);
        }

        HRESULT SendAccessUnit(const uint8_t* annexB, size_t size, int64_t timeHns)
        {
            if (!m_Ready || !m_Pipeline) return E_UNEXPECTED;
            return m_Pipeline->SendAccessUnit(annexB, size, timeHns);
        }

        // Send an RTCP sender report (PT=200, 28 bytes, no report blocks)
        // encrypted with the suite-5 SRTCP transform. The NTP timestamp
        // anchors the RTP timestamp to wall clock so the receiver can schedule
        // playout instead of waiting for a timestamp it cannot place.
        // packetCount/octetCount are the RTP sender totals since the stream
        // started and wrap as 32-bit values, as RFC 3550 specifies.
        HRESULT SendRtcpSenderReport(uint32_t rtpTimestamp, uint32_t packetCount,
            uint32_t octetCount)
        {
            if (!m_Ready || !m_Pipeline || !m_Sink) return E_UNEXPECTED;
            // EncryptSrtcpPacket uses the index word's top bit for the E flag,
            // so the usable 31-bit SRTCP index space ends at 0x7FFFFFFE.
            if (m_NextSrtcpIndex > 0x7FFFFFFEu) return E_UNEXPECTED;

            FILETIME fileTime{};
            ::GetSystemTimePreciseAsFileTime(&fileTime);
            const uint64_t ticks =
                (static_cast<uint64_t>(fileTime.dwHighDateTime) << 32) |
                static_cast<uint64_t>(fileTime.dwLowDateTime);
            // FILETIME counts 100 ns intervals from 1601-01-01. The NTP epoch
            // is 1900-01-01: subtract the 1601 -> 1970 offset, then add the
            // 1900 -> 1970 offset (2208988800 s). The result wraps as a
            // 32-bit NTP second count, per RFC 5905.
            constexpr uint64_t ticksPerSecond = 10000000ull;
            constexpr uint64_t unixEpochOffsetSeconds = 11644473600ull;
            constexpr uint64_t ntpEpochOffsetSeconds = 2208988800ull;
            const uint64_t fileTimeSeconds = ticks / ticksPerSecond;
            if (fileTimeSeconds < unixEpochOffsetSeconds) return E_UNEXPECTED;
            const uint64_t ntpSeconds =
                fileTimeSeconds - unixEpochOffsetSeconds + ntpEpochOffsetSeconds;
            const uint64_t ntpFraction =
                ((ticks % ticksPerSecond) << 32) / ticksPerSecond;

            std::array<uint8_t, 28> report{};
            report[0] = 0x80; // V=2, P=0, RC=0: no report blocks
            report[1] = 200;  // PT=SR
            report[2] = 0;
            report[3] = 6;    // length in 32-bit words minus one: (28 / 4) - 1
            const auto writeBigEndian32 = [&report](size_t offset, uint32_t value)
            {
                report[offset] = static_cast<uint8_t>(value >> 24);
                report[offset + 1] = static_cast<uint8_t>(value >> 16);
                report[offset + 2] = static_cast<uint8_t>(value >> 8);
                report[offset + 3] = static_cast<uint8_t>(value);
            };
            writeBigEndian32(4, m_Ssrc);
            writeBigEndian32(8, static_cast<uint32_t>(ntpSeconds));
            writeBigEndian32(12, static_cast<uint32_t>(ntpFraction));
            writeBigEndian32(16, rtpTimestamp);
            writeBigEndian32(20, packetCount);
            writeBigEndian32(24, octetCount);

            std::vector<uint8_t> encrypted;
            const HRESULT hr = m_Pipeline->EncryptRtcpPacket(
                m_NextSrtcpIndex, report.data(), report.size(), encrypted);
            if (FAILED(hr)) return hr;

            if (!m_Sink->WriteRtcpDatagram(encrypted.data(), encrypted.size()))
            {
                const DWORD error = m_Sink->LastWriteError();
                return error != ERROR_SUCCESS ? HRESULT_FROM_WIN32(error) : E_FAIL;
            }

            ++m_NextSrtcpIndex;
            return S_OK;
        }

        bool IsReady() const noexcept { return m_Ready; }
        bool Failed() const noexcept
        {
            return (m_Pipeline && m_Pipeline->Failed()) || (m_Sink && m_Sink->Failed());
        }
        DWORD LastWriteError() const noexcept
        {
            return m_Sink ? m_Sink->LastWriteError() : ERROR_INVALID_STATE;
        }
        uint16_t NextNtbSequence() const noexcept
        {
            return m_Sink ? m_Sink->NextNtbSequence() : 0;
        }
        uint64_t PacketsWritten() const noexcept
        {
            return m_Sink ? m_Sink->PacketsWritten() : 0;
        }
        uint64_t RtcpPacketsWritten() const noexcept
        {
            return m_Sink ? m_Sink->RtcpPacketsWritten() : 0;
        }
        uint32_t NextSrtcpIndex() const noexcept { return m_NextSrtcpIndex; }
        NcmIpv6UdpRtpNtbSink::BatchTiming TakeBatchTiming() noexcept
        {
            return m_Sink ? m_Sink->TakeBatchTiming() : NcmIpv6UdpRtpNtbSink::BatchTiming{};
        }
        const AvcRtpPipelineStats* Stats() const noexcept
        {
            return m_Pipeline ? &m_Pipeline->Stats() : nullptr;
        }
        const NcmIpv6UdpRtpConfig* TransportConfig() const noexcept
        {
            return m_Ready ? &m_Transport : nullptr;
        }

    private:
        HRESULT InitializeCore(
            const std::array<uint8_t, 32>& streamKey,
            std::string_view nativeSessionUuid,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            const NcmIpv6UdpRtpConfig& transport,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            SidecarSessionId sessionId{};
            const HRESULT parseHr = ParseSidecarSessionId(nativeSessionUuid, sessionId);
            if (FAILED(parseHr)) return parseHr;
            const HRESULT hr = InitializeCore(streamKey, sessionId, packetizer,
                rtpClearPrefixLength, transport, initialNtbSequence, writer, writerContext);
            SecureZeroMemory(sessionId.data(), sessionId.size());
            return hr;
        }

        HRESULT InitializeCore(
            const std::array<uint8_t, 32>& streamKey,
            const SidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            const NcmIpv6UdpRtpConfig& transport,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            // MaxFrame applies to the complete Ethernet datagram accepted by
            // the NCM codec. Each RTP packet adds Ethernet, IPv6, and UDP
            // headers before that limit is checked by the sink. Reject an
            // impossible profile now, before packetization advances RTP state
            // or any packet of an access unit can be written.
            constexpr size_t ethernetIpv6UdpOverhead = 14 + 40 + 8;
            if (transport.Ncm.MaxFrame < ethernetIpv6UdpOverhead ||
                packetizer.MaxPacketSize >
                    static_cast<size_t>(transport.Ncm.MaxFrame) - ethernetIpv6UdpOverhead)
            {
                return E_INVALIDARG;
            }

            HRESULT hr = S_OK;

            try
            {
                m_Sink = std::make_unique<NcmIpv6UdpRtpNtbSink>(
                    transport, initialNtbSequence, writer, writerContext);
                m_Pipeline = std::make_unique<AvcRtpPipeline>(
                    packetizer, rtpClearPrefixLength);
            }
            catch (const std::bad_alloc&)
            {
                m_Sink.reset();
                m_Pipeline.reset();
                return E_OUTOFMEMORY;
            }
            catch (...)
            {
                m_Sink.reset();
                m_Pipeline.reset();
                return E_FAIL;
            }

            CallerSuppliedSidecarSessionId callerSuppliedSessionId{};
            hr = CallerSuppliedSidecarSessionId::FromBytes(nativeSessionId,
                callerSuppliedSessionId);
            if (SUCCEEDED(hr)) hr = m_Pipeline->InitializeWithCallerSuppliedSessionId(
                streamKey.data(), streamKey.size(),
                callerSuppliedSessionId, NcmIpv6UdpRtpNtbSink::WriteEncryptedPacket, m_Sink.get());
            if (FAILED(hr))
            {
                m_Sink.reset();
                m_Pipeline.reset();
                return hr;
            }

            m_Transport = transport;
            m_Ssrc = packetizer.Ssrc;
            m_NextSrtcpIndex = 0;
            m_Ready = true;
            return S_OK;
        }
        std::unique_ptr<NcmIpv6UdpRtpNtbSink> m_Sink;
        std::unique_ptr<AvcRtpPipeline> m_Pipeline;
        NcmIpv6UdpRtpConfig m_Transport{};
        uint32_t m_Ssrc = 0;
        uint32_t m_NextSrtcpIndex = 0;
        bool m_Ready = false;
    };
}
