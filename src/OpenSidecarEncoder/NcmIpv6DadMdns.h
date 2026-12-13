#pragma once

#include "Ipv6Icmpv6Ethernet.h"
#include "NcmIpv6MdnsDiscovery.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <bcrypt.h>

#include <cstdint>
#include <limits>
#include <vector>

namespace OpenSidecar
{
    inline bool GenerateNcmIpv6LocalIdentity(std::array<uint8_t, 6>& mac,
        std::array<uint8_t, 16>& address)
    {
        mac = {};
        address = {};
        uint8_t random[13]{};
        if (BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            return false;
        mac[0] = 0x02;
        std::copy(random, random + 5, mac.begin() + 1);
        address[0] = 0xFE;
        address[1] = 0x80;
        std::copy(random + 5, random + 13, address.begin() + 8);
        address[8] = static_cast<uint8_t>((address[8] | 0x02) & 0xFE);
        if (std::all_of(address.begin() + 8, address.end(), [](uint8_t b) { return b == 0; }))
            address[15] = 1;
        return true;
    }

    struct NcmIpv6DadMdnsConfig
    {
        NcmNtb16Limits Ncm{};
        std::array<uint8_t, 6> LocalMac{};
        std::array<uint8_t, 16> LocalAddress{};
        uint16_t FirstNtbSequence = 0;
    };

    class NcmIpv6DadMdns final
    {
    public:
        enum class State { New, DadWritePending, Tentative, QueryWritePending,
            Discovering, DuplicateAddress, Failed };
        enum class Observation { Ignored, Accepted, DuplicateAddress, Rejected };

        explicit NcmIpv6DadMdns(const NcmIpv6DadMdnsConfig& config)
            : m_Config(config), m_Sequence(config.FirstNtbSequence),
              m_Discovery(MakeDiscoveryConfig(config)) {}

        State CurrentState() const noexcept { return m_State; }
        const std::array<uint8_t, 6>& LocalMac() const noexcept { return m_Config.LocalMac; }
        const std::array<uint8_t, 16>& LocalAddress() const noexcept { return m_Config.LocalAddress; }

        bool StartDad(std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State != State::New || !IsUnicastEthernetAddress(m_Config.LocalMac) ||
            !IsIpv6LinkLocal64Address(m_Config.LocalAddress) ||
                IsUnspecifiedIpv6Address(m_Config.LocalAddress)) return Fail();
            std::array<uint8_t, 16> destination{};
            destination[0] = 0xFF; destination[1] = 0x02;
            destination[11] = 0x01; destination[12] = 0xFF;
            std::copy(m_Config.LocalAddress.end() - 3, m_Config.LocalAddress.end(), destination.end() - 3);
            std::array<uint8_t, 6> destinationMac{ 0x33, 0x33, destination[12], destination[13], destination[14], destination[15] };
            uint8_t ns[24]{};
            ns[0] = 135;
            std::copy(m_Config.LocalAddress.begin(), m_Config.LocalAddress.end(), ns + 8);
            std::vector<uint8_t> frame;
            const std::array<uint8_t, 16> unspecified{};
            if (!BuildIpv6Icmpv6EthernetFrame(m_Config.LocalMac, destinationMac,
                    unspecified, destination, 255, ns, sizeof(ns), frame) || !EncodeFrame(frame, outputNtb))
                return Fail();
            m_State = State::DadWritePending;
            return true;
        }

        // Start the conservative one-second DAD interval only after USB OUT succeeds.
        bool OutputWriteCompleted(uint64_t monotonicMilliseconds) noexcept
        {
            if (m_State == State::DadWritePending)
            {
                if (monotonicMilliseconds > (std::numeric_limits<uint64_t>::max)() - 1000)
                    return Fail();
                m_DadDeadline = monotonicMilliseconds + 1000;
                m_State = State::Tentative;
                return true;
            }
            if (m_State == State::QueryWritePending)
            {
                m_State = State::Discovering;
                return true;
            }
            return false;
        }

        bool Tick(uint64_t monotonicMilliseconds, std::vector<uint8_t>& outputNtb)
        {
            outputNtb.clear();
            if (m_State != State::Tentative || monotonicMilliseconds < m_DadDeadline) return false;
            if (!m_Discovery.BuildQueryNtb(outputNtb)) return Fail();
            m_State = State::QueryWritePending;
            return true;
        }

        Observation ObserveFrame(const uint8_t* frame, size_t frameSize,
            std::vector<DnsSdEndpoint>& endpoints)
        {
            endpoints.clear();
            if (!frame || frameSize < 14) return Observation::Rejected;
            if (frame[12] != 0x86 || frame[13] != 0xDD) return Observation::Ignored;
            if (frameSize < 54 || frame[14] >> 4 != 6) return Observation::Rejected;
            if (frame[20] == 58)
            {
                Ipv6Icmpv6EthernetPacket packet{};
                if (!ParseIpv6Icmpv6EthernetFrame(frame, frameSize, packet)) return Observation::Rejected;
                const uint8_t type = packet.Payload[0];
                if (type != 135 && type != 136) return Observation::Ignored;
                std::array<uint8_t, 16> target{};
                std::copy(packet.Payload.begin() + 8, packet.Payload.begin() + 24, target.begin());
                if (target == m_Config.LocalAddress &&
                    (m_State == State::Tentative || m_State == State::DadWritePending))
                {
                    m_State = State::DuplicateAddress;
                    return Observation::DuplicateAddress;
                }
                return Observation::Accepted;
            }
            if (frame[20] == 17)
            {
                if (m_State != State::Discovering && m_State != State::QueryWritePending)
                    return Observation::Ignored;
                return m_Discovery.FeedFrame(frame, frameSize, endpoints)
                    ? Observation::Accepted : Observation::Rejected;
            }
            return Observation::Ignored;
        }

        void Cancel() noexcept { if (m_State != State::DuplicateAddress) m_State = State::Failed; }

    private:
        static NcmIpv6MdnsConfig MakeDiscoveryConfig(const NcmIpv6DadMdnsConfig& config)
        {
            NcmIpv6MdnsConfig result{};
            result.Network.SourceMac = config.LocalMac;
            result.Network.SourceAddress = config.LocalAddress;
            result.Ncm = config.Ncm;
            result.FirstNtbSequence = static_cast<uint16_t>(config.FirstNtbSequence + 1);
            return result;
        }

        bool EncodeFrame(const std::vector<uint8_t>& frame, std::vector<uint8_t>& ntb)
        {
            const std::vector<std::vector<uint8_t>> frames{ frame };
            if (!EncodeNcmNtb16(frames, m_Config.Ncm, m_Sequence, ntb)) return false;
            ++m_Sequence;
            return true;
        }

        bool Fail() noexcept { m_State = State::Failed; return false; }

        NcmIpv6DadMdnsConfig m_Config;
        uint16_t m_Sequence;
        uint64_t m_DadDeadline = 0;
        State m_State = State::New;
        NcmIpv6MdnsDiscovery m_Discovery;
    };
}
