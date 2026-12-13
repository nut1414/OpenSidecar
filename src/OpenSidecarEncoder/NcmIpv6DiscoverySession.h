#pragma once

#include "NcmIpv6DadMdns.h"

namespace OpenSidecar
{
    // USB-independent pump state for DAD and mDNS over a live NCM function.
    // A caller sends every returned NTB once, reports OUT completion, feeds
    // exact IN bytes/short-packet metadata, and owns all deadlines.
    class NcmIpv6DiscoverySession final
    {
    public:
        enum class State { New, NeedOutput, WaitingForDad, WaitingForDiscovery,
            CandidatesFound, DuplicateAddress, Failed };

        NcmIpv6DiscoverySession(const NcmIpv6DadMdnsConfig& config,
            const NcmNtb16Limits& inputLimits)
            : m_Receiver(inputLimits), m_Link(config) {}

        State CurrentState() const noexcept { return m_State; }
        size_t InputNtbCount() const noexcept { return m_InputNtbCount; }
        size_t InputFrameCount() const noexcept { return m_InputFrameCount; }
        const std::array<uint8_t, 6>& LocalMac() const noexcept { return m_Link.LocalMac(); }
        const std::array<uint8_t, 16>& LocalAddress() const noexcept { return m_Link.LocalAddress(); }

        bool Start(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State != State::New || !m_Link.StartDad(outputNtb)) return Fail();
            m_State = State::NeedOutput;
            return true;
        }

        bool OutputWriteCompleted(uint64_t monotonicMilliseconds)
        {
            if (m_State != State::NeedOutput || !m_Link.OutputWriteCompleted(monotonicMilliseconds))
                return Fail();
            m_State = m_Link.CurrentState() == NcmIpv6DadMdns::State::Tentative
                ? State::WaitingForDad : State::WaitingForDiscovery;
            return true;
        }

        // Returns true with a new NTB only when the DAD timer expires.
        bool Tick(uint64_t monotonicMilliseconds, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State != State::WaitingForDad) return false;
            if (!m_Link.Tick(monotonicMilliseconds, outputNtb))
            {
                if (m_Link.CurrentState() == NcmIpv6DadMdns::State::Failed) return Fail();
                return false;
            }
            m_State = State::NeedOutput;
            return true;
        }

        bool ReadCompleted(const uint8_t* bytes, size_t size, bool shortPacket,
            std::vector<DnsSdEndpoint>& endpoints,
            std::vector<std::vector<uint8_t>>* ethernetFrames = nullptr)
        {
            endpoints.clear();
            if (ethernetFrames) ethernetFrames->clear();
            if (m_State != State::WaitingForDad && m_State != State::WaitingForDiscovery &&
                m_State != State::NeedOutput && m_State != State::CandidatesFound) return false;
            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!m_Receiver.Feed(bytes, size, shortPacket, blocks)) return Fail();
            for (const auto& block : blocks)
            {
                ++m_InputNtbCount;
                m_InputFrameCount += block.Frames.size();
                for (const auto& frame : block.Frames)
                {
                    if (ethernetFrames)
                    {
                        try { ethernetFrames->push_back(frame); }
                        catch (...) { return Fail(); }
                    }
                    std::vector<DnsSdEndpoint> observed;
                    const auto result = m_Link.ObserveFrame(frame.data(), frame.size(), observed);
                    if (result == NcmIpv6DadMdns::Observation::DuplicateAddress)
                    {
                        m_State = State::DuplicateAddress;
                        return true;
                    }
                    if (result == NcmIpv6DadMdns::Observation::Rejected) continue;
                    try
                    {
                        for (auto& endpoint : observed)
                        {
                            if (endpoints.size() >= 32) return Fail();
                            endpoints.push_back(std::move(endpoint));
                        }
                    }
                    catch (...) { return Fail(); }
                }
            }
            if (!endpoints.empty()) m_State = State::CandidatesFound;
            return true;
        }

        void Cancel() noexcept
        {
            m_Link.Cancel();
            m_Receiver.Reset();
            if (m_State != State::DuplicateAddress) m_State = State::Failed;
        }

    private:
        bool Fail() noexcept
        {
            m_Link.Cancel();
            m_Receiver.Reset();
            m_State = State::Failed;
            return false;
        }

        NcmNtb16Receiver m_Receiver;
        NcmIpv6DadMdns m_Link;
        size_t m_InputNtbCount = 0;
        size_t m_InputFrameCount = 0;
        State m_State = State::New;
    };
}
