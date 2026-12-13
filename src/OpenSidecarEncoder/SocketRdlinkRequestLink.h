#pragma once

#include "NcmNtb16.h" // NcmNtb16Receiver / NcmNtb16Limits (CloneInputReceiver return type)

#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    // A TcpLink adapter for CompanionNcmPairVerifyImpl<TcpLink> that treats the
    // transport as a plain reliable byte stream (an OS TCP socket) instead of the
    // hand-rolled TCP-in-NCM link (NcmIpv6TcpRequestStream). The actual send/recv
    // is performed by NativeSocketByteChannel; this link only buffers payload
    // bytes. The Pair-Verify driver already owns the Rapport application framing
    // (its m_FrameDecoder), so no framing happens here.
    //
    // Intended use: the socket is connected by the caller (OS TCP), then the
    // driver is started with StartOnEstablishedTcp() -- IsConnected() is true from
    // the start, so the driver proceeds directly to Companion/RDLink M1. OS TCP
    // owns retransmission and reassembly, so PrepareRetransmission is a no-op and
    // ReadCompleted simply accumulates received payload.
    //
    // Scope: single-flow client path only. The NCM dual-flow "alongside" path
    // (CloneInputReceiver) is intentionally unsupported and not provided; it is
    // never odr-used by RunNativeCompanionPairVerify on this link.
    class SocketRdlinkRequestLink
    {
    public:
        explicit SocketRdlinkRequestLink(bool connected = true) noexcept
            : m_Connected(connected) {}

        bool IsConnected() const noexcept { return m_Connected && !m_PeerClosed; }
        bool IsPeerClosed() const noexcept { return m_PeerClosed; }
        void MarkConnected(bool connected) noexcept { m_Connected = connected; }

        // Driver -> transport: the application bytes to send become outputNtb,
        // which the channel writes to the socket verbatim (no NCM wrapping).
        bool AppendRequest(const uint8_t* bytes, size_t size, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (!m_Connected || m_PeerClosed) return false;
            if (size != 0 && bytes != nullptr) outputNtb.assign(bytes, bytes + size);
            return true;
        }

        // Fresh-connection (SYN) path: unused here because the socket is already
        // connected. Provided so the driver's generic Start() compiles if invoked;
        // it writes nothing and reports success while connected.
        bool Start(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            return m_Connected && !m_PeerClosed;
        }

        // transport -> driver: received payload bytes from one socket recv. A
        // zero-length completion flagged short marks a peer FIN (recv() == 0).
        bool ReadCompleted(const uint8_t* bytes, size_t size, bool peerClosed,
            std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (size != 0 && bytes != nullptr)
                m_Received.insert(m_Received.end(), bytes, bytes + size);
            else if (peerClosed)
                m_PeerClosed = true;
            return true;
        }

        void DrainResponse(std::vector<uint8_t>& output)
        {
            if (m_Received.empty()) return;
            output.insert(output.end(), m_Received.begin(), m_Received.end());
            m_Received.clear();
        }

        // OS TCP owns retransmission; there is nothing for the app layer to replay.
        bool PrepareRetransmission(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            return false;
        }

        void OutputWriteCompleted() noexcept {}

        // Present only to satisfy the TcpLink interface; the single-flow socket
        // client never clones NCM receiver state (there is none). Returns an empty
        // receiver with default limits.
        NcmNtb16Receiver CloneInputReceiver() const { return NcmNtb16Receiver(NcmNtb16Limits{}); }

    private:
        std::vector<uint8_t> m_Received;
        bool m_Connected = true;
        bool m_PeerClosed = false;
    };
}
