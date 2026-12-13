#include "NativeSidecarAdmissionBootstrap.h"

#include <array>
#include <cstdio>

using namespace OpenSidecar;

namespace
{
    bool TestValidBootstrap()
    {
        NativeSidecarAdmissionBootstrapInput input{};
        input.ComputerName = "WindowsHost-7";
        input.LocalMac = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
        input.LocalAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55 };
        input.CurrentOutputNtbCount = 0x1234;
        input.SecureRandom = { 0x40, 0x00, 0x12, 0x34, 0x56, 0x78 };

        NativeSidecarAdmissionBootstrap result{};
        if (!BuildNativeSidecarAdmissionBootstrap(input, result)) return false;
        return result.HostName == "WindowsHost-7.local." &&
            result.InstanceLabel == "CLink" && result.TcpPort == 49152 &&
            result.InitialTcpSequence == 0x12345678 &&
            result.FirstOutputNtbSequence == 0x1234 &&
            result.Network.SourceMac == input.LocalMac &&
            result.Network.SourceAddress == input.LocalAddress &&
            result.Network.DestinationMac == std::array<uint8_t, 6>{} &&
            result.Network.DestinationAddress == std::array<uint8_t, 16>{};
    }

    bool TestDynamicPortUpperBound()
    {
        NativeSidecarAdmissionBootstrapInput input{};
        input.ComputerName = "host";
        input.LocalMac = { 0x02, 1, 2, 3, 4, 5 };
        input.LocalAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1 };
        input.SecureRandom = { 0xFF, 0xFF, 0, 0, 0, 0 };
        NativeSidecarAdmissionBootstrap result{};
        return BuildNativeSidecarAdmissionBootstrap(input, result) && result.TcpPort == 65535;
    }

    bool TestNtbSequenceWraparound()
    {
        NativeSidecarAdmissionBootstrapInput input{};
        input.ComputerName = "host";
        input.LocalMac = { 0x02, 1, 2, 3, 4, 5 };
        input.LocalAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1 };
        NativeSidecarAdmissionBootstrap result{};

        input.CurrentOutputNtbCount = 65535;
        if (!BuildNativeSidecarAdmissionBootstrap(input, result) ||
            result.FirstOutputNtbSequence != 65535)
            return false;

        input.CurrentOutputNtbCount = 65536;
        if (!BuildNativeSidecarAdmissionBootstrap(input, result) ||
            result.FirstOutputNtbSequence != 0)
            return false;

        input.CurrentOutputNtbCount = 65537;
        return BuildNativeSidecarAdmissionBootstrap(input, result) &&
            result.FirstOutputNtbSequence == 1;
    }

    bool TestRejectsInvalidInputs()
    {
        NativeSidecarAdmissionBootstrapInput input{};
        input.ComputerName = "host";
        input.LocalMac = { 0x02, 1, 2, 3, 4, 5 };
        input.LocalAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1 };
        NativeSidecarAdmissionBootstrap sentinel{};
        sentinel.HostName = "preserved";
        auto expectRejected = [&](const NativeSidecarAdmissionBootstrapInput& bad)
        {
            NativeSidecarAdmissionBootstrap output = sentinel;
            return !BuildNativeSidecarAdmissionBootstrap(bad, output) &&
                output.HostName == sentinel.HostName;
        };

        auto bad = input;
        bad.ComputerName = "bad.name";
        if (!expectRejected(bad)) return false;
        bad = input;
        bad.ComputerName = std::string_view("bad\xFF", 4);
        if (!expectRejected(bad)) return false;
        bad = input;
        bad.LocalMac[0] = 0x03;
        if (!expectRejected(bad)) return false;
        bad = input;
        bad.LocalAddress[0] = 0x20;
        if (!expectRejected(bad)) return false;
        return true;
    }
}

int main()
{
    if (!TestValidBootstrap())
    {
        std::fprintf(stderr, "NativeSidecar admission bootstrap valid-input test failed.\n");
        return 1;
    }
    if (!TestDynamicPortUpperBound())
    {
        std::fprintf(stderr, "NativeSidecar admission bootstrap dynamic-port test failed.\n");
        return 1;
    }
    if (!TestNtbSequenceWraparound())
    {
        std::fprintf(stderr, "NativeSidecar admission NTB sequence wraparound test failed.\n");
        return 1;
    }
    if (!TestRejectsInvalidInputs())
    {
        std::fprintf(stderr, "NativeSidecar admission bootstrap validation test failed.\n");
        return 1;
    }
    std::puts("NativeSidecar admission bootstrap tests passed.");
    return 0;
}
