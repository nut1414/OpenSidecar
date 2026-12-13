#pragma once

#include "Ipv6TcpEthernet.h"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    // Full-duplex IPv6/TCP byte stream for NCM callers. An active open uses
    // the existing Ethernet builder; an accepted connection supplies the
    // already-observed four-tuple and sequence state from its SYN handshake.
    // This class does not listen, discover endpoints, or authenticate peers.
    class Ipv6TcpDuplexStream final
    {
    public:
        enum class State { Idle, SynPrepared, SynSent, Connected, Failed };

        struct AcceptedFlow
        {
            Ipv6TcpEthernetConfig Config{};
            uint32_t SendNext = 0;
            uint32_t ReceiveNext = 0;
            uint16_t PeerWindow = 0;
            uint16_t PeerMss = 1200;
        };

        explicit Ipv6TcpDuplexStream(const Ipv6TcpEthernetConfig& config,
            uint32_t initialSequence, size_t maximumBufferedBytes = 1024u * 1024u)
            : m_Config(config), m_SendNext(initialSequence),
              m_MaximumBufferedBytes(maximumBufferedBytes) {}

        static bool CreateAccepted(const AcceptedFlow& flow,
            Ipv6TcpDuplexStream& output)
        {
            output = Ipv6TcpDuplexStream(flow.Config, flow.SendNext);
            output.m_ReceiveNext = flow.ReceiveNext;
            output.m_PeerWindow = flow.PeerWindow;
            output.m_PeerMss = flow.PeerMss;
            output.m_State = State::Connected;
            return true;
        }

        State CurrentState() const noexcept { return m_State; }
        const Ipv6TcpEthernetConfig& NetworkConfig() const noexcept { return m_Config; }
        uint32_t SendNext() const noexcept { return m_SendNext; }
        uint32_t ReceiveNext() const noexcept { return m_ReceiveNext; }
        bool SynResetReceived() const noexcept { return m_SynResetReceived; }

        bool Start(std::vector<uint8_t>& ethernetFrame)
        {
            ethernetFrame.clear();
            if (m_State != State::Idle || m_MaximumBufferedBytes == 0 ||
                m_MaximumBufferedBytes > 16u * 1024u * 1024u) return false;
            const uint8_t mss[] = { 2, 4, 0x04, 0xB0 };
            if (!BuildIpv6TcpEthernetFrame(m_Config, m_SendNext, 0,
                    Ipv6TcpSyn, 4096, mss, sizeof(mss), nullptr, 0, ethernetFrame))
                return Fail();
            m_TrackedFrame = ethernetFrame;
            m_State = State::SynPrepared;
            return true;
        }

        bool FrameSent(const std::vector<uint8_t>& ethernetFrame)
        {
            if (m_State == State::SynPrepared && ethernetFrame == m_TrackedFrame)
            {
                ++m_SendNext;
                m_LastSentFrame = ethernetFrame;
                m_RetryCount = 0;
                m_TrackedFrame.clear();
                m_State = State::SynSent;
                return true;
            }
            if (m_State == State::Connected && !m_TrackedFrame.empty() &&
                ethernetFrame == m_TrackedFrame)
            {
                m_SendNext += static_cast<uint32_t>(m_TrackedPayloadSize);
                m_Queued.erase(m_Queued.begin(), m_Queued.begin() +
                    static_cast<ptrdiff_t>(m_TrackedPayloadSize));
                m_LastSentFrame = ethernetFrame;
                m_RetryCount = 0;
                m_TrackedFrame.clear();
                m_TrackedPayloadSize = 0;
                m_AwaitingAck = true;
                return true;
            }
            return false;
        }

        bool Append(const uint8_t* bytes, size_t size,
            std::vector<std::vector<uint8_t>>& outgoing)
        {
            outgoing.clear();
            if (m_State != State::Connected || (!bytes && size) ||
                size > m_MaximumBufferedBytes - m_Queued.size() || m_AwaitingAck)
                return false;
            try { if (size) m_Queued.insert(m_Queued.end(), bytes, bytes + size); }
            catch (...) { return Fail(); }
            return PrepareData(outgoing);
        }

        bool Feed(const uint8_t* frame, size_t frameSize,
            std::vector<std::vector<uint8_t>>& outgoing)
        {
            outgoing.clear();
            if (m_State != State::SynSent && m_State != State::Connected) return false;
            Ipv6TcpSegment segment{};
            if (!ParseIpv6TcpEthernetFrame(m_Config, frame, frameSize, segment)) return false;
            if (m_State == State::SynSent)
            {
                // A reset acknowledging our SYN is a refused connect, not
                // unrelated traffic to ignore until the retransmit deadline.
                // Ignore stale ACKs and unacknowledged resets in SYN-SENT.
                if (segment.Flags == (Ipv6TcpRst | Ipv6TcpAck) &&
                    segment.Acknowledgment == m_SendNext && segment.Payload.empty())
                {
                    m_SynResetReceived = true;
                    return Fail();
                }
                if (segment.Flags != (Ipv6TcpSyn | Ipv6TcpAck) ||
                    segment.Acknowledgment != m_SendNext) return false;
                m_ReceiveNext = segment.Sequence + 1;
                m_PeerWindow = segment.Window;
                m_PeerMss = ParsePeerMss(segment.Options);
                if (m_PeerMss < 64) return Fail();
                m_LastSentFrame.clear();
                m_RetryCount = 0;
                m_State = State::Connected;
                return BuildAck(outgoing);
            }
            if ((segment.Flags & Ipv6TcpRst) || !(segment.Flags & Ipv6TcpAck) ||
                segment.Sequence != m_ReceiveNext || segment.Acknowledgment != m_SendNext)
                return false;
            m_PeerWindow = segment.Window;
            if (m_AwaitingAck)
            {
                m_AwaitingAck = false;
                m_LastSentFrame.clear();
                m_RetryCount = 0;
            }
            if (!segment.Payload.empty())
            {
                if (segment.Payload.size() > m_MaximumBufferedBytes - m_Received.size())
                    return Fail();
                try { m_Received.insert(m_Received.end(), segment.Payload.begin(), segment.Payload.end()); }
                catch (...) { return Fail(); }
                m_ReceiveNext += static_cast<uint32_t>(segment.Payload.size());
                if (!BuildAck(outgoing)) return Fail();
            }
            if (segment.Flags & Ipv6TcpFin)
            {
                ++m_ReceiveNext;
                if (outgoing.empty() && !BuildAck(outgoing)) return Fail();
                m_PeerClosed = true;
            }
            if (outgoing.empty() && !PrepareData(outgoing)) return Fail();
            return true;
        }

        void DrainReceived(std::vector<uint8_t>& bytes) { bytes.swap(m_Received); }
        bool PeerClosed() const noexcept { return m_PeerClosed; }
        bool IsConnected() const noexcept { return m_State == State::Connected; }
        bool CanAppend() const noexcept { return m_State == State::Connected && !m_AwaitingAck; }

        bool PrepareRetransmission(std::vector<uint8_t>& frame)
        {
            frame.clear();
            if (m_RetryPending || m_LastSentFrame.empty() || m_RetryCount >= 4 ||
                (m_State != State::SynSent && !m_AwaitingAck)) return false;
            frame = m_LastSentFrame;
            m_RetryPending = true;
            return true;
        }

        void RetryFrameSent(const std::vector<uint8_t>& frame)
        {
            if (m_RetryPending && frame == m_LastSentFrame)
            {
                ++m_RetryCount;
                m_RetryPending = false;
            }
        }

        // Splits application writes to the negotiated peer MSS. Caller marks
        // each emitted frame with FrameSent only after the NCM write succeeds.
        bool PrepareData(std::vector<std::vector<uint8_t>>& outgoing)
        {
            outgoing.clear();
            if (m_State != State::Connected || !m_TrackedFrame.empty() || m_Queued.empty())
                return true;
            if (m_PeerWindow == 0) return true;
            const size_t count = std::min({m_Queued.size(), static_cast<size_t>(m_PeerMss),
                static_cast<size_t>(m_PeerWindow), m_MaximumBufferedBytes});
            if (count == 0) return true;
            std::vector<uint8_t> frame;
            if (!BuildIpv6TcpEthernetFrame(m_Config, m_SendNext, m_ReceiveNext,
                    Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                    m_Queued.data(), count, frame)) return Fail();
            m_TrackedPayloadSize = count;
            m_TrackedFrame = frame;
            try { outgoing.push_back(std::move(frame)); }
            catch (...) { return Fail(); }
            return true;
        }

    private:
        static uint16_t ParsePeerMss(const std::vector<uint8_t>& options)
        {
            size_t pos = 0;
            while (pos < options.size())
            {
                const uint8_t kind = options[pos];
                if (kind == 0) break;
                if (kind == 1) { ++pos; continue; }
                if (pos + 1 >= options.size() || options[pos + 1] < 2 ||
                    options[pos + 1] > options.size() - pos) return 0;
                const size_t length = options[pos + 1];
                if (kind == 2)
                {
                    if (length != 4) return 0;
                    return static_cast<uint16_t>((options[pos + 2] << 8) | options[pos + 3]);
                }
                pos += length;
            }
            return 1200;
        }

        bool BuildAck(std::vector<std::vector<uint8_t>>& outgoing)
        {
            std::vector<uint8_t> frame;
            if (!BuildIpv6TcpEthernetFrame(m_Config, m_SendNext, m_ReceiveNext,
                    Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, frame)) return false;
            try { outgoing.push_back(std::move(frame)); return true; }
            catch (...) { return false; }
        }

        bool Fail() noexcept { m_State = State::Failed; return false; }

        Ipv6TcpEthernetConfig m_Config{};
        uint32_t m_SendNext = 0;
        uint32_t m_ReceiveNext = 0;
        uint32_t m_PeerWindow = 0;
        uint16_t m_PeerMss = 0;
        size_t m_MaximumBufferedBytes = 0;
        size_t m_TrackedPayloadSize = 0;
        std::vector<uint8_t> m_TrackedFrame;
        std::vector<uint8_t> m_LastSentFrame;
        std::vector<uint8_t> m_Queued;
        std::vector<uint8_t> m_Received;
        bool m_PeerClosed = false;
        bool m_SynResetReceived = false;
        bool m_AwaitingAck = false;
        bool m_RetryPending = false;
        unsigned m_RetryCount = 0;
        State m_State = State::Idle;
    };
}
