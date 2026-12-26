#include "NativeNcmDiscoveryPump.h"
#include "NativeNcmDiscoveryMacPreservationTest.h"
#include "NcmIpv6UnicastMdnsTest.h"
#include "NcmIpv6PairingTransportTest.h"
#include "DiagnosticNcmBulkChannel.h"

#include <algorithm>
#include <array>
#include <cstdio>

using namespace OpenSidecar;

namespace
{
    bool TestBulkWriteCompletionContract()
    {
        using OpenSidecar::DiagnosticNcmBulkChannel;
        opensidecar::usb::BulkReply reply{1, 0, 0, 128, 0, 512};
        const auto valid = [&](const auto& value) {
            return DiagnosticNcmBulkChannel::ValidateBulkWriteCompletion(value, sizeof(value), 128, 512);
        };
        if (!valid(reply) || DiagnosticNcmBulkChannel::ValidateBulkWriteCompletion(reply, sizeof(reply)-1, 128, 512) ||
            DiagnosticNcmBulkChannel::ValidateBulkWriteCompletion(reply, sizeof(reply), 128, 1024)) return false;
        for (unsigned field = 0; field < 6; ++field)
        {
            auto bad = reply;
            if (field == 0) bad.version = 2;
            if (field == 1) bad.operationStatus = 0xC00000B5UL;
            if (field == 2) bad.usbStatus = 0xC0000004UL;
            if (field == 3) bad.actual = 127;
            if (field == 4) bad.flags = 1;
            if (field == 5) bad.packetSize = 0;
            if (valid(bad)) return false;
        }
        return true;
    }

    bool TestDnsSdNeighborCandidateSelection()
    {
        const std::array<uint8_t, 16> globalAddress{
            0x20, 1, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31 };
        const std::array<uint8_t, 16> advertisedA{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x41 };
        const std::array<uint8_t, 16> advertisedB{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 };
        const std::array<uint8_t, 16> responseSource{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x43 };

        DnsSdEndpoint endpoint{};
        endpoint.Port = 50438;
        endpoint.Addresses = { globalAddress, advertisedA, advertisedB };
        endpoint.AddressLengths = { 16, 16, 16 };
        endpoint.ResponseSourceAddress = responseSource;
        endpoint.ResponseSourceAddressLength = 16;

        NativeNcmNeighborCandidateQueue advertisedCandidates;
        NativeNcmNeighborCandidate candidate{};
        if (!AppendNativeNcmNeighborCandidates(advertisedCandidates, endpoint) ||
            !advertisedCandidates.Next(candidate) || candidate.Address != advertisedA ||
            candidate.Port != endpoint.Port || candidate.FromResponseSource ||
            !advertisedCandidates.Next(candidate) || candidate.Address != advertisedB ||
            candidate.Port != endpoint.Port || candidate.FromResponseSource ||
            advertisedCandidates.Next(candidate))
            return false; // A link-local SRV AAAA suppresses response-source fallback.

        endpoint.Addresses = { globalAddress };
        endpoint.AddressLengths = { 16 };
        NativeNcmNeighborCandidateQueue fallbackCandidates;
        if (!AppendNativeNcmNeighborCandidates(fallbackCandidates, endpoint) ||
            !fallbackCandidates.Next(candidate) || candidate.Address != responseSource ||
            candidate.Port != endpoint.Port || !candidate.FromResponseSource ||
            fallbackCandidates.Next(candidate))
            return false;

        NativeNcmNeighborCandidateQueue invalidCandidates;
        endpoint.AddressLengths.clear();
        if (AppendNativeNcmNeighborCandidates(invalidCandidates, endpoint) ||
            invalidCandidates.HasNext())
            return false;
        endpoint.AddressLengths = { 16 };
        endpoint.Port = 0;
        if (AppendNativeNcmNeighborCandidates(invalidCandidates, endpoint) ||
            invalidCandidates.HasNext())
            return false;

        return true;
    }

    bool TestCandidateQueueAndSolicitationRetry()
    {
        const std::array<uint8_t, 16> firstAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x41 };
        const std::array<uint8_t, 16> nextAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 };
        NativeNcmNeighborCandidateQueue candidates;
        NativeNcmNeighborCandidate candidate{};
        if (!candidates.Add(firstAddress, 50438, false) ||
            !candidates.Add(firstAddress, 50438, true) ||
            !candidates.Add(firstAddress, 50439, true) ||
            !candidates.Add(nextAddress, 50440, false) ||
            !candidates.Next(candidate) || candidate.Address != firstAddress ||
            candidate.Port != 50438 || candidate.FromResponseSource ||
            !candidates.Next(candidate) || candidate.Address != firstAddress ||
            candidate.Port != 50439 || !candidate.FromResponseSource ||
            !candidates.Next(candidate) ||
            candidate.Address != nextAddress || candidate.Port != 50440 ||
            candidates.Next(candidate)) return false;

        if (ShouldReturnNativeNcmDiscoveryResult(true, false, false, true, false) ||
            !ShouldReturnNativeNcmDiscoveryResult(true, true, false, true, false) ||
            ShouldReturnNativeNcmDiscoveryResult(false, false, false, false, false) ||
            !ShouldReturnNativeNcmDiscoveryResult(false, false, false, true, false))
            return false;

        if (ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::WaitingResponse, false) ||
            !ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::PeerClosed, false) ||
            !ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::Failed, false) ||
            ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::SynSent, false) ||
            !ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::SynSent, true))
            return false;

        if (SelectNativeNcmCompanionEndpointAction(true, false) !=
                NativeNcmCompanionEndpointAction::StartNext ||
            SelectNativeNcmCompanionEndpointAction(false, false) !=
                NativeNcmCompanionEndpointAction::WaitForDiscovery ||
            SelectNativeNcmCompanionEndpointAction(false, true) !=
                NativeNcmCompanionEndpointAction::Exhausted)
            return false;

        NcmNtb16Limits limits{ 4096, 4, 0, 4, 4, 1500 };
        NcmIpv6NeighborConfig config{};
        config.Ncm = limits;
        config.LocalMac = { 2, 1, 2, 3, 4, 5 };
        config.LocalAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            2, 1, 2, 3, 4, 5, 6, 7 };
        config.FirstNtbSequence = 40;
        NcmIpv6NeighborResolver resolver(config);
        std::vector<uint8_t> initial, retryOne, retryTwo;
        if (!resolver.Start(firstAddress, initial) ||
            !resolver.PrepareRetransmission(retryOne) ||
            !resolver.PrepareRetransmission(retryTwo)) return false;

        NcmNtb16DecodedBlock firstBlock{}, retryBlock{};
        if (!DecodeNcmNtb16(initial.data(), initial.size(), limits, false, firstBlock) ||
            !DecodeNcmNtb16(retryOne.data(), retryOne.size(), limits, false, retryBlock) ||
            firstBlock.Sequence != 40 || retryBlock.Sequence != 41 || firstBlock.Frames.size() != 1 ||
            retryBlock.Frames != firstBlock.Frames ||
            !DecodeNcmNtb16(retryTwo.data(), retryTwo.size(), limits, false, retryBlock) ||
            retryBlock.Sequence != 42 || retryBlock.Frames != firstBlock.Frames)
            return false;

        Ipv6Icmpv6EthernetPacket solicitation{};
        if (!ParseIpv6Icmpv6EthernetFrame(firstBlock.Frames.front().data(),
                firstBlock.Frames.front().size(), solicitation) ||
            solicitation.Payload.size() < 24 || solicitation.Payload[0] != 135 ||
            !std::equal(firstAddress.begin(), firstAddress.end(), solicitation.Payload.begin() + 8))
            return false;

        const std::array<uint8_t, 6> peerMac{ 2, 0xAA, 0xBB, 0xCC, 0xDD, 0x10 };
        uint8_t advertisement[32]{};
        advertisement[0] = 136;
        advertisement[4] = 0x40;
        std::copy(firstAddress.begin(), firstAddress.end(), advertisement + 8);
        advertisement[24] = 2;
        advertisement[25] = 1;
        std::copy(peerMac.begin(), peerMac.end(), advertisement + 26);
        std::vector<uint8_t> delayedNa;
        std::array<uint8_t, 6> resolvedMac{};
        if (!BuildIpv6Icmpv6EthernetFrame(peerMac, solicitation.SourceMac,
                firstAddress, solicitation.SourceAddress, 255,
                advertisement, sizeof(advertisement), delayedNa) ||
            !resolver.AcceptAdvertisement(delayedNa.data(), delayedNa.size(), resolvedMac) ||
            resolvedMac != peerMac) return false;

        Ipv6TcpEthernetConfig tcpConfig{};
        tcpConfig.SourceMac = config.LocalMac;
        tcpConfig.DestinationMac = peerMac;
        tcpConfig.SourceAddress = config.LocalAddress;
        tcpConfig.DestinationAddress = firstAddress;
        tcpConfig.SourcePort = 52000;
        tcpConfig.DestinationPort = 50438;
        NcmIpv6TcpRequestStream tcp(tcpConfig, 100, {}, limits, limits, 0);
        std::vector<uint8_t> tcpNtb;
        if (!tcp.Start(tcpNtb)) return false;
        tcp.OutputWriteCompleted();
        for (unsigned int retry = 0; retry < 4; ++retry)
        {
            if (tcp.SynRetriesExhausted() || !tcp.PrepareRetransmission(tcpNtb))
                return false;
            tcp.OutputWriteCompleted();
        }
        return tcp.SynRetriesExhausted() &&
            ShouldAdvanceNativeNcmTcpEndpoint(tcp.CurrentState(), tcp.SynRetriesExhausted());
    }

    bool TestTcpEndpointFallbackOrder()
    {
        const std::array<uint8_t, 16> addressA{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x51 };
        const std::array<uint8_t, 16> addressB{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x52 };
        NativeNcmNeighborCandidateQueue endpoints;
        NativeNcmNeighborCandidate endpoint{};
        if (!endpoints.Add(addressA, 50438, false) ||
            !endpoints.Add(addressA, 50439, false) ||
            !endpoints.Add(addressB, 50440, false) ||
            !endpoints.Next(endpoint) || endpoint.Address != addressA || endpoint.Port != 50438 ||
            !ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::PeerClosed, false) ||
            !endpoints.Next(endpoint) || endpoint.Address != addressA || endpoint.Port != 50439 ||
            ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::SynSent, false) ||
            !ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::SynSent, true) ||
            !endpoints.Next(endpoint) || endpoint.Address != addressB || endpoint.Port != 50440 ||
            ShouldAdvanceNativeNcmTcpEndpoint(Ipv6TcpRequestStream::State::WaitingResponse, false) ||
            endpoints.Next(endpoint)) return false;

        // A delayed DNS-SD answer can extend an initially empty candidate queue
        // while the original bounded observation window remains active.
        if (SelectNativeNcmCompanionEndpointAction(false, false) !=
                NativeNcmCompanionEndpointAction::WaitForDiscovery ||
            !endpoints.Add(addressB, 50441, false) ||
            SelectNativeNcmCompanionEndpointAction(endpoints.HasNext(), false) !=
                NativeNcmCompanionEndpointAction::StartNext ||
            !endpoints.Next(endpoint) || endpoint.Address != addressB ||
            endpoint.Port != 50441)
            return false;
        return true;
    }
}

int wmain()
{
    const struct { const char* Name; bool (*Run)(); } tests[] = {
        { "bulk write completion", TestBulkWriteCompletionContract },
        { "unicast mDNS", TestNcmIpv6UnicastMdns },
        { "pairing transport", TestNcmIpv6PairingTransport },
        { "MAC preservation", TestNativeNcmDiscoveryPreservesPeerMac },
        { "DNS-SD candidate selection", TestDnsSdNeighborCandidateSelection },
        { "neighbor solicitation retry", TestCandidateQueueAndSolicitationRetry },
        { "TCP endpoint fallback", TestTcpEndpointFallbackOrder },
    };
    bool passed = true;
    for (const auto& test : tests)
    {
        if (!test.Run())
        {
            std::fprintf(stderr, "NCM discovery failed: %s\n", test.Name);
            passed = false;
        }
    }
    if (!passed) return 1;
    std::puts("NCM discovery candidate and retry regression passed.");
    return 0;
}
