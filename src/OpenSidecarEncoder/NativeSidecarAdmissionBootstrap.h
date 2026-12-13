#pragma once

#include "Ipv6UdpEthernet.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace OpenSidecar
{
    // Inputs for deriving one Companion Link server identity. SecureRandom must
    // come from the caller's cryptographic RNG; this helper never generates it.
    struct NativeSidecarAdmissionBootstrapInput final
    {
        std::string_view ComputerName;
        std::array<uint8_t, 6> LocalMac{};
        std::array<uint8_t, 16> LocalAddress{};
        size_t CurrentOutputNtbCount = 0;
        std::array<uint8_t, 6> SecureRandom{};
    };

    struct NativeSidecarAdmissionBootstrap final
    {
        Ipv6UdpEthernetConfig Network{};
        std::string HostName;
        std::string InstanceLabel;
        uint16_t TcpPort = 0;
        uint32_t InitialTcpSequence = 0;
        uint16_t FirstOutputNtbSequence = 0;
    };

    // Derive the exact local identity and initial sequence values used by the
    // Windows Companion Link server. Returns false without modifying output if
    // an input is malformed or outside the supported bounds.
    bool BuildNativeSidecarAdmissionBootstrap(
        const NativeSidecarAdmissionBootstrapInput& input,
        NativeSidecarAdmissionBootstrap& output) noexcept;
}
