#pragma once

#include "Ipv6TcpEthernet.h"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    // A bounded single-request TCP exchange for the small native control
    // messages used during bring-up. One data segment may be outstanding.
    // The caller must call FrameSent only after its NCM/USB write succeeds.
    class Ipv6TcpRequestStream
    {
    public:
        enum class State { Idle, SynPrepared, SynSent, Connected, DataPrepared,
            DataSent, WaitingResponse, PeerClosed, Failed };

        Ipv6TcpRequestStream(const Ipv6TcpEthernetConfig& config,
            uint32_t initialSequence, const std::vector<uint8_t>& request,
            size_t maximumResponse = 65536)
            : m_Config(config), m_InitialSequence(initialSequence),
              m_Request(request), m_MaximumResponse(maximumResponse) {}

        State CurrentState() const { return m_State; }
        const Ipv6TcpEthernetConfig& Endpoint() const noexcept { return m_Config; }
        bool ResetReceived() const noexcept { return m_ResetReceived; }
        bool RequestAcknowledged() const noexcept
        { return !m_Request.empty() && m_Acknowledged == m_Request.size(); }
        uint8_t RetryCount() const noexcept { return m_RetryCount; }
        const std::vector<uint8_t>& Response() const { return m_Response; }
        size_t AcknowledgedRequestBytes() const { return m_Acknowledged; }

        bool AppendRequest(const uint8_t* bytes, size_t size,
            std::vector<std::vector<uint8_t>>& outgoing)
        {
            outgoing.clear();
            if ((size && !bytes) || size > 65536 - m_Request.size() ||
                (m_State != State::Connected && m_State != State::WaitingResponse)) return false;
            try { if (size) m_Request.insert(m_Request.end(), bytes, bytes + size); }
            catch (const std::bad_alloc&) { return Fail(); }
            m_State = State::Connected;
            // If an earlier segment is still unacknowledged, its completion
            // will call PrepareData again with the newly appended bytes.
            if (m_Sent != m_Acknowledged) return true;
            return PrepareData(outgoing) || size == 0 || m_PeerWindow == 0;
        }

        void DrainResponse(std::vector<uint8_t>& output)
        {
            output.clear();
            output.swap(m_Response);
        }

        bool Start(std::vector<uint8_t>& frame)
        {
            frame.clear();
            if (m_State != State::Idle || m_Request.size() > 65536 ||
                m_MaximumResponse == 0 || m_MaximumResponse > 1024u * 1024u) return false;
            const uint8_t mss[] = { 2, 4, 0x04, 0xB0 };
            if (!BuildIpv6TcpEthernetFrame(m_Config, m_InitialSequence, 0,
                    Ipv6TcpSyn, 4096, mss, sizeof(mss), nullptr, 0, frame)) return false;
            m_TrackedFrame = frame;
            m_State = State::SynPrepared;
            return true;
        }

        void FrameSent(const std::vector<uint8_t>& frame)
        {
            if (frame != m_TrackedFrame) return;
            if (m_State == State::SynPrepared) m_State = State::SynSent;
            else if (m_State == State::DataPrepared)
            {
                m_Sent = m_TrackedEnd;
                m_State = State::DataSent;
            }
            else return;
            m_LastSentFrame = frame;
            m_RetryCount = 0;
            m_TrackedFrame.clear();
        }

        // A serialized caller invokes this after its retransmission timer.
        // Retry accounting advances only after RetryFrameSent confirms USB OUT.
        bool PrepareRetransmission(std::vector<uint8_t>& frame)
        {
            frame.clear();
            if ((m_State != State::SynSent && m_State != State::DataSent) ||
                m_LastSentFrame.empty() || m_RetryPending || m_RetryCount >= 4) return false;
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

        bool Feed(const uint8_t* frame, size_t frameSize,
            std::vector<std::vector<uint8_t>>& outgoing)
        {
            outgoing.clear();
            if (m_State != State::SynSent && m_State != State::Connected &&
                m_State != State::DataSent && m_State != State::WaitingResponse) return false;
            Ipv6TcpSegment segment{};
            if (!ParseIpv6TcpEthernetFrame(m_Config, frame, frameSize, segment)) return false;
            if (m_State == State::SynSent)
            {
                if (segment.Flags != (Ipv6TcpSyn | Ipv6TcpAck) ||
                    segment.Acknowledgment != m_InitialSequence + 1) return false;
                m_ReceiveNext = segment.Sequence + 1;
                m_PeerWindow = segment.Window;
                m_PeerMss = ParseMss(segment.Options);
                if (m_PeerMss < 64) return Fail();
                m_LastSentFrame.clear();
                m_RetryCount = 0;
                m_State = State::Connected;
                if (!PrepareData(outgoing))
                {
                    std::vector<uint8_t> ack;
                    if (!BuildPacket(Ipv6TcpAck, m_InitialSequence + 1, ack)) return Fail();
                    outgoing.push_back(std::move(ack));
                    m_State = State::WaitingResponse;
                }
                return true;
            }

            if ((segment.Flags & Ipv6TcpRst) != 0)
            {
                if (segment.Sequence != m_ReceiveNext) return false;
                m_ResetReceived = true;
                return Fail();
            }
            if ((segment.Flags & Ipv6TcpAck) == 0 || segment.Sequence != m_ReceiveNext) return false;
            const uint32_t acknowledged = segment.Acknowledgment - (m_InitialSequence + 1);
            if (acknowledged > m_Sent) return false;
            m_PeerWindow = segment.Window;
            if (acknowledged > m_Acknowledged) m_Acknowledged = acknowledged;
            if (acknowledged >= m_Sent && m_Sent != 0)
            {
                m_LastSentFrame.clear();
                m_RetryCount = 0;
            }
            if (!segment.Payload.empty())
            {
                if (m_Response.size() + segment.Payload.size() > m_MaximumResponse) return Fail();
                m_Response.insert(m_Response.end(), segment.Payload.begin(), segment.Payload.end());
                m_ReceiveNext += static_cast<uint32_t>(segment.Payload.size());
            }
            if (segment.Flags & Ipv6TcpFin)
            {
                ++m_ReceiveNext;
                std::vector<uint8_t> ack;
                if (!BuildPacket(Ipv6TcpAck, m_InitialSequence + 1 + static_cast<uint32_t>(m_Sent), ack)) return Fail();
                outgoing.push_back(std::move(ack));
                m_State = State::PeerClosed;
                return true;
            }
            if (m_Acknowledged == m_Request.size() && m_Sent == m_Request.size())
            {
                if (!segment.Payload.empty())
                {
                    std::vector<uint8_t> ack;
                    if (!BuildPacket(Ipv6TcpAck, m_InitialSequence + 1 + static_cast<uint32_t>(m_Sent), ack)) return Fail();
                    outgoing.push_back(std::move(ack));
                }
                m_State = State::WaitingResponse;
                return true;
            }
            m_State = State::Connected;
            const bool dataPrepared = PrepareData(outgoing);
            if (!segment.Payload.empty())
            {
                std::vector<uint8_t> ack;
                if (!BuildPacket(Ipv6TcpAck, m_InitialSequence + 1 + static_cast<uint32_t>(m_Sent), ack)) return Fail();
                outgoing.push_back(std::move(ack));
            }
            else if (!dataPrepared && outgoing.empty() && m_Acknowledged == m_Request.size())
            {
                m_State = State::WaitingResponse;
            }
            return true;
        }

    private:
        static uint16_t ParseMss(const std::vector<uint8_t>& options)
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

        bool BuildPacket(uint8_t flags, uint32_t sequence, std::vector<uint8_t>& frame)
        {
            return BuildIpv6TcpEthernetFrame(m_Config, sequence, m_ReceiveNext,
                flags, 4096, nullptr, 0, nullptr, 0, frame);
        }

        bool PrepareData(std::vector<std::vector<uint8_t>>& outgoing)
        {
            if (m_Sent != m_Acknowledged || m_Sent >= m_Request.size() || m_PeerWindow == 0) return false;
            const size_t size = std::min<size_t>({ 1200, m_PeerMss, m_PeerWindow, m_Request.size() - m_Sent });
            if (!size) return false;
            std::vector<uint8_t> frame;
            if (!BuildIpv6TcpEthernetFrame(m_Config, m_InitialSequence + 1 + static_cast<uint32_t>(m_Sent),
                    m_ReceiveNext, Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                    m_Request.data() + m_Sent, size, frame)) return false;
            m_TrackedEnd = m_Sent + size;
            m_TrackedFrame = frame;
            m_State = State::DataPrepared;
            outgoing.push_back(std::move(frame));
            return true;
        }

        bool Fail() { m_State = State::Failed; return false; }
        Ipv6TcpEthernetConfig m_Config;
        uint32_t m_InitialSequence;
        std::vector<uint8_t> m_Request, m_Response, m_TrackedFrame;
        std::vector<uint8_t> m_LastSentFrame;
        size_t m_MaximumResponse, m_Sent = 0, m_Acknowledged = 0, m_TrackedEnd = 0;
        bool m_ResetReceived = false;
        uint32_t m_ReceiveNext = 0;
        uint16_t m_PeerMss = 1200, m_PeerWindow = 0;
        uint8_t m_RetryCount = 0;
        bool m_RetryPending = false;
        State m_State = State::Idle;
    };
}
