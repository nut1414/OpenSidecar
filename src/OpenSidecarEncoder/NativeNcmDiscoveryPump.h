#pragma once

#include "NcmBulkChannel.h"
#include "NcmIpv6DiscoverySession.h"
#include "NcmIpv6NeighborResolver.h"
#include "NcmIpv6TcpRequestStream.h"
#include "NativeSidecarCancellation.h"

#include <optional>
#include <memory>

namespace OpenSidecar
{
    struct NativeNcmDiscoveryReport
    {
        enum class Result { NotStarted, CompanionTcpConnected, CompanionTcpClosed, NeighborResolved, RdLinkNeighborResolved, RemoteDisplayNeighborResolved, CandidatesFound, NoCandidateBeforeDeadline,
            DuplicateAddress, IoFailure, InvalidNcmData, Cancelled } Status = Result::NotStarted;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputNtbCount = 0;
        size_t InputFrameCount = 0;
        size_t OutputNtbCount = 0;
        // Preserve the exact randomized L2/L3 identity and negotiated NTB
        // limits created for this USB function. Follow-on authenticated
        // control/media work must stay bound to this same live NCM link.
        std::array<uint8_t, 6> LocalMac{};
        std::array<uint8_t, 16> LocalAddress{};
        NcmNtb16Limits InputNcm{};
        NcmNtb16Limits OutputNcm{};
        std::vector<DnsSdEndpoint> Candidates;
        bool NeighborResolved = false;
        std::array<uint8_t, 16> ResolvedPeerAddress{};
        std::array<uint8_t, 6> ResolvedPeerMac{};
        bool NeighborTargetFromResponseSource = false;
        bool RdLinkNeighborResolved = false;
        std::array<uint8_t, 16> RdLinkPeerAddress{};
        std::array<uint8_t, 6> RdLinkPeerMac{};
        bool RdLinkTargetFromResponseSource = false;
        uint16_t RdLinkPort = 0;
        bool RemoteDisplayNeighborResolved = false;
        std::array<uint8_t, 16> RemoteDisplayPeerAddress{};
        std::array<uint8_t, 6> RemoteDisplayPeerMac{};
        bool RemoteDisplayTargetFromResponseSource = false;
        uint16_t RemoteDisplayPort = 0;
        uint16_t CompanionPort = 0;
        bool CompanionTcpConnected = false;
        uint16_t LocalTcpPort = 0;
        ULONGLONG FirstReadableFrameTickMs = 0;
        ULONGLONG FirstRdLinkRecordTickMs = 0;
        size_t EarlyRdLinkPtrCount = 0;
        size_t EarlyRdLinkSrvCount = 0;
        size_t EarlyCompanionPtrCount = 0;
        size_t EarlyCompanionSrvCount = 0;
        size_t EarlyRemotedPtrCount = 0;
        size_t EarlyRemotedSrvCount = 0;
        size_t RouterSolicitationsObserved = 0;
        size_t RouterAdvertisementsSent = 0;
        // Present only after the handshake succeeds. Keep the USB channel open
        // and retain this adapter to continue into Pair-Setup or Pair-Verify.
        std::unique_ptr<NcmIpv6TcpRequestStream> CompanionTcpStream;
    };

    // Select an NDP target from a DNS-SD endpoint. A link-local SRV AAAA is
    // preferred; if none was advertised, the validated mDNS packet source is
    // retained as a separate routing candidate. Neither source is identity.
    inline bool SelectNcmIpv6LinkLocalTarget(const DnsSdEndpoint& endpoint,
        std::array<uint8_t, 16>& target, bool& fromResponseSource) noexcept
    {
        target = {};
        fromResponseSource = false;
        if (endpoint.Port == 0 || endpoint.Addresses.size() != endpoint.AddressLengths.size())
            return false;
        for (size_t index = 0; index < endpoint.Addresses.size(); ++index)
        {
            const auto& address = endpoint.Addresses[index];
            if (endpoint.AddressLengths[index] == 16 && IsIpv6LinkLocalAddress(address) &&
                !IsUnspecifiedIpv6Address(address))
            {
                target = address;
                return true;
            }
        }
        if (endpoint.ResponseSourceAddressLength == 16 &&
            IsIpv6LinkLocalAddress(endpoint.ResponseSourceAddress) &&
            !IsUnspecifiedIpv6Address(endpoint.ResponseSourceAddress))
        {
            target = endpoint.ResponseSourceAddress;
            fromResponseSource = true;
            return true;
        }
        return false;
    }

    inline bool BuildNativeNcmRemoteDisplayTcpEndpoint(
        const NativeNcmDiscoveryReport& report, Ipv6TcpEthernetConfig& endpoint) noexcept
    {
        endpoint = {};
        if (!report.RemoteDisplayNeighborResolved || report.RemoteDisplayPort == 0 ||
            !IsIpv6LinkLocalAddress(report.LocalAddress) ||
            !IsIpv6LinkLocalAddress(report.RemoteDisplayPeerAddress) ||
            report.LocalAddress == report.RemoteDisplayPeerAddress ||
            !IsUnicastEthernetAddress(report.LocalMac) ||
            !IsUnicastEthernetAddress(report.RemoteDisplayPeerMac) ||
            report.LocalMac == report.RemoteDisplayPeerMac)
            return false;
        endpoint.SourceMac = report.LocalMac;
        endpoint.DestinationMac = report.RemoteDisplayPeerMac;
        endpoint.SourceAddress = report.LocalAddress;
        endpoint.DestinationAddress = report.RemoteDisplayPeerAddress;
        endpoint.DestinationPort = report.RemoteDisplayPort;
        return true;
    }

    struct NativeNcmNeighborCandidate
    {
        std::array<uint8_t, 16> Address{};
        uint16_t Port = 0;
        bool FromResponseSource = false;
    };

    // Keeps the ordered, bounded DNS-SD service endpoints. NDP resolves only
    // the address, but ports are part of the endpoint and must remain distinct
    // so a later TCP attempt can try every advertised service port.
    class NativeNcmNeighborCandidateQueue final
    {
    public:
        bool Add(const std::array<uint8_t, 16>& address, uint16_t port,
            bool fromResponseSource)
        {
            if (port == 0 || !IsIpv6LinkLocalAddress(address) ||
                IsUnspecifiedIpv6Address(address) || address[0] == 0xFF)
                return false;
            const auto existing = std::find_if(m_Candidates.begin(), m_Candidates.end(),
                [&address, port](const NativeNcmNeighborCandidate& candidate) {
                    return candidate.Address == address && candidate.Port == port;
                });
            if (existing != m_Candidates.end()) return true;
            if (m_Candidates.size() >= 64) return false;
            m_Candidates.push_back({ address, port, fromResponseSource });
            return true;
        }

        bool Next(NativeNcmNeighborCandidate& candidate) noexcept
        {
            candidate = {};
            if (m_Next >= m_Candidates.size()) return false;
            candidate = m_Candidates[m_Next++];
            return true;
        }

        bool HasNext() const noexcept { return m_Next < m_Candidates.size(); }

    private:
        std::vector<NativeNcmNeighborCandidate> m_Candidates;
        size_t m_Next = 0;
    };

    inline bool AppendNativeNcmNeighborCandidates(
        NativeNcmNeighborCandidateQueue& queue, const DnsSdEndpoint& endpoint) noexcept
    {
        if (endpoint.Port == 0 || endpoint.Addresses.size() != endpoint.AddressLengths.size())
            return false;
        bool foundAddress = false;
        try
        {
            for (size_t index = 0; index < endpoint.Addresses.size(); ++index)
            {
                const auto& address = endpoint.Addresses[index];
                if (endpoint.AddressLengths[index] != 16 || !IsIpv6LinkLocalAddress(address) ||
                    IsUnspecifiedIpv6Address(address)) continue;
                if (!queue.Add(address, endpoint.Port, false)) return false;
                foundAddress = true;
            }
            if (!foundAddress && endpoint.ResponseSourceAddressLength == 16 &&
                IsIpv6LinkLocalAddress(endpoint.ResponseSourceAddress) &&
                !IsUnspecifiedIpv6Address(endpoint.ResponseSourceAddress))
                return queue.Add(endpoint.ResponseSourceAddress, endpoint.Port, true);
            return true;
        }
        catch (...) { return false; }
    }

    inline bool ShouldReturnNativeNcmDiscoveryResult(bool waitForRdLinkNeighbor,
        bool rdlinkNeighborResolved, bool connectCompanion,
        bool remoteDisplayNeighborResolved, bool companionTcpConnected) noexcept
    {
        if (waitForRdLinkNeighbor && !connectCompanion && rdlinkNeighborResolved)
            return true;
        return !waitForRdLinkNeighbor && remoteDisplayNeighborResolved &&
            (!connectCompanion || companionTcpConnected);
    }

    inline bool ShouldAdvanceNativeNcmTcpEndpoint(
        Ipv6TcpRequestStream::State state, bool synRetriesExhausted) noexcept
    {
        return state == Ipv6TcpRequestStream::State::PeerClosed ||
            state == Ipv6TcpRequestStream::State::Failed ||
            (state == Ipv6TcpRequestStream::State::SynSent && synRetriesExhausted);
    }

    enum class NativeNcmCompanionEndpointAction
    {
        StartNext,
        WaitForDiscovery,
        Exhausted
    };

    inline NativeNcmCompanionEndpointAction SelectNativeNcmCompanionEndpointAction(
        bool hasQueuedEndpoint, bool discoveryDeadlineExpired) noexcept
    {
        if (hasQueuedEndpoint) return NativeNcmCompanionEndpointAction::StartNext;
        return discoveryDeadlineExpired
            ? NativeNcmCompanionEndpointAction::Exhausted
            : NativeNcmCompanionEndpointAction::WaitForDiscovery;
    }

    // Runs the bounded IPv6 DAD/mDNS discovery state machine over one already
    // configured diagnostic NCM function. This function does not bind drivers,
    // configure USB, alter OS networking, pair, authenticate, or start video.
    template<class Channel>
    inline bool RunNativeNcmDiscovery(Channel& channel,
        DWORD observationBudgetMs, NativeNcmDiscoveryReport& report,
        bool waitForRdLinkNeighbor = false, bool connectCompanion = true,
        HANDLE cancelEvent = nullptr)
    {
        report = {};
        if (!channel.IsOpen() || observationBudgetMs < 3000 || observationBudgetMs > 30000)
        {
            report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmDiscoveryReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return false;
        }
        NcmIpv6DadMdnsConfig linkConfig{};
        linkConfig.Ncm = channel.OutputLimits();
        linkConfig.FirstNtbSequence = 0;
        if (!GenerateNcmIpv6LocalIdentity(linkConfig.LocalMac, linkConfig.LocalAddress))
        {
            report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
            report.Win32Error = ERROR_GEN_FAILURE;
            return false;
        }
        report.LocalMac = linkConfig.LocalMac;
        report.LocalAddress = linkConfig.LocalAddress;
        report.InputNcm = channel.InputLimits();
        report.OutputNcm = channel.OutputLimits();
        NcmIpv6DiscoverySession session(linkConfig, channel.InputLimits());
        std::vector<uint8_t> outputNtb;
        if (!session.Start(outputNtb))
        {
            report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
            report.Win32Error = ERROR_INVALID_DATA;
            return false;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmDiscoveryReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return false;
        }
        if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
        {
            report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
            return false;
        }
        ++report.OutputNtbCount;
        ULONGLONG now = GetTickCount64();
        if (!session.OutputWriteCompleted(now))
        {
            report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
            report.Win32Error = ERROR_INVALID_STATE;
            return false;
        }
        const ULONGLONG deadline = now + observationBudgetMs;
        std::optional<NcmIpv6NeighborResolver> neighbor;
        std::optional<NcmIpv6NeighborResolver> rdlinkNeighbor;
        std::optional<NcmIpv6NeighborResolver> remoteDisplayNeighbor;
        std::optional<NcmIpv6TcpRequestStream> tcp;
        std::vector<std::vector<uint8_t>> receivedFrames;
        ULONGLONG lastTcpOutput = 0;
        ULONGLONG neighborStartedAt = 0;
        ULONGLONG rdlinkNeighborStartedAt = 0;
        ULONGLONG remoteDisplayNeighborStartedAt = 0;
        ULONGLONG neighborRetransmitAt = 0;
        ULONGLONG rdlinkNeighborRetransmitAt = 0;
        ULONGLONG remoteDisplayNeighborRetransmitAt = 0;
        unsigned int neighborRetryCount = 0;
        unsigned int rdlinkNeighborRetryCount = 0;
        unsigned int remoteDisplayNeighborRetryCount = 0;
        bool companionEndpointFailed = false;
        constexpr ULONGLONG NeighborAttemptTimeoutMs = 1000;
        constexpr ULONGLONG NeighborRetransmitIntervalMs = 250;
        constexpr unsigned int MaxNeighborRetransmissions = 3;
        NativeNcmNeighborCandidateQueue companionNeighborCandidates;
        NativeNcmNeighborCandidateQueue rdlinkNeighborCandidates;
        NativeNcmNeighborCandidateQueue remoteDisplayNeighborCandidates;
        auto startNextCompanionNeighbor = [&]() -> bool
        {
            NativeNcmNeighborCandidate candidate{};
            while (companionNeighborCandidates.Next(candidate))
            {
                NcmIpv6NeighborConfig config{};
                config.Ncm = channel.OutputLimits();
                config.LocalMac = session.LocalMac();
                config.LocalAddress = session.LocalAddress();
                config.FirstNtbSequence = static_cast<uint16_t>(report.OutputNtbCount);
                neighbor.emplace(config);
                if (!neighbor->Start(candidate.Address, outputNtb))
                {
                    neighbor.reset();
                    continue;
                }
                if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    return false;
                }
                ++report.OutputNtbCount;
                report.ResolvedPeerAddress = candidate.Address;
                report.NeighborTargetFromResponseSource = candidate.FromResponseSource;
                report.CompanionPort = candidate.Port;
                neighborStartedAt = GetTickCount64();
                neighborRetransmitAt = neighborStartedAt + NeighborRetransmitIntervalMs;
                neighborRetryCount = 0;
                return true;
            }
            return true;
        };
        auto advanceCompanionEndpoint = [&]() -> bool
        {
            tcp.reset();
            neighbor.reset();
            report.NeighborResolved = false;
            report.ResolvedPeerAddress = {};
            report.ResolvedPeerMac = {};
            report.NeighborTargetFromResponseSource = false;
            report.CompanionTcpConnected = false;
            report.CompanionPort = 0;
            report.LocalTcpPort = 0;
            neighborStartedAt = 0;
            neighborRetransmitAt = 0;
            neighborRetryCount = 0;
            companionEndpointFailed = true;
            const auto action = SelectNativeNcmCompanionEndpointAction(
                companionNeighborCandidates.HasNext(), GetTickCount64() >= deadline);
            if (action == NativeNcmCompanionEndpointAction::Exhausted)
            {
                report.Status = NativeNcmDiscoveryReport::Result::CompanionTcpClosed;
                return true;
            }
            report.Status = NativeNcmDiscoveryReport::Result::CandidatesFound;
            if (action == NativeNcmCompanionEndpointAction::WaitForDiscovery)
                return true;
            if (!startNextCompanionNeighbor()) return false;
            if (!neighbor && !companionNeighborCandidates.HasNext())
            {
                const auto exhausted = SelectNativeNcmCompanionEndpointAction(
                    false, GetTickCount64() >= deadline);
                if (exhausted == NativeNcmCompanionEndpointAction::Exhausted)
                    report.Status = NativeNcmDiscoveryReport::Result::CompanionTcpClosed;
            }
            return true;
        };
        auto startNextRdLinkNeighbor = [&]() -> bool
        {
            NativeNcmNeighborCandidate candidate{};
            while (rdlinkNeighborCandidates.Next(candidate))
            {
                report.RdLinkPeerAddress = candidate.Address;
                report.RdLinkTargetFromResponseSource = candidate.FromResponseSource;
                report.RdLinkPort = candidate.Port;
                if (report.NeighborResolved && candidate.Address == report.ResolvedPeerAddress)
                {
                    report.RdLinkPeerMac = report.ResolvedPeerMac;
                    report.RdLinkNeighborResolved = true;
                    return true;
                }
                NcmIpv6NeighborConfig config{};
                config.Ncm = channel.OutputLimits();
                config.LocalMac = session.LocalMac();
                config.LocalAddress = session.LocalAddress();
                config.FirstNtbSequence = static_cast<uint16_t>(report.OutputNtbCount);
                rdlinkNeighbor.emplace(config);
                if (!rdlinkNeighbor->Start(candidate.Address, outputNtb))
                {
                    rdlinkNeighbor.reset();
                    continue;
                }
                if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    return false;
                }
                ++report.OutputNtbCount;
                rdlinkNeighborStartedAt = GetTickCount64();
                rdlinkNeighborRetransmitAt = rdlinkNeighborStartedAt + NeighborRetransmitIntervalMs;
                rdlinkNeighborRetryCount = 0;
                return true;
            }
            return true;
        };
        auto startNextRemoteDisplayNeighbor = [&]() -> bool
        {
            NativeNcmNeighborCandidate candidate{};
            while (remoteDisplayNeighborCandidates.Next(candidate))
            {
                report.RemoteDisplayPeerAddress = candidate.Address;
                report.RemoteDisplayTargetFromResponseSource = candidate.FromResponseSource;
                report.RemoteDisplayPort = candidate.Port;
                if (report.NeighborResolved && candidate.Address == report.ResolvedPeerAddress)
                {
                    report.RemoteDisplayPeerMac = report.ResolvedPeerMac;
                    report.RemoteDisplayNeighborResolved = true;
                    return true;
                }
                if (report.RdLinkNeighborResolved && candidate.Address == report.RdLinkPeerAddress)
                {
                    report.RemoteDisplayPeerMac = report.RdLinkPeerMac;
                    report.RemoteDisplayNeighborResolved = true;
                    return true;
                }
                NcmIpv6NeighborConfig config{};
                config.Ncm = channel.OutputLimits();
                config.LocalMac = session.LocalMac();
                config.LocalAddress = session.LocalAddress();
                config.FirstNtbSequence = static_cast<uint16_t>(report.OutputNtbCount);
                remoteDisplayNeighbor.emplace(config);
                if (!remoteDisplayNeighbor->Start(candidate.Address, outputNtb))
                {
                    remoteDisplayNeighbor.reset();
                    continue;
                }
                if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    return false;
                }
                ++report.OutputNtbCount;
                remoteDisplayNeighborStartedAt = GetTickCount64();
                remoteDisplayNeighborRetransmitAt = remoteDisplayNeighborStartedAt + NeighborRetransmitIntervalMs;
                remoteDisplayNeighborRetryCount = 0;
                return true;
            }
            return true;
        };
        const auto ulaPrefix64 = DeriveNcmHostUlaPrefix64(report.LocalAddress);
        auto sendRouterAdvertisement = [&](const std::array<uint8_t, 6>* peerMac = nullptr,
            const std::array<uint8_t, 16>* peerIp = nullptr) -> bool
        {
            std::vector<uint8_t> raFrame, raNtb;
            if (!BuildIpv6RouterAdvertisementEthernetFrame(
                    report.LocalMac, report.LocalAddress, ulaPrefix64, raFrame, peerMac, peerIp) ||
                !EncodeNcmNtb16({ raFrame }, channel.OutputLimits(),
                    static_cast<uint16_t>(report.OutputNtbCount), raNtb))
                return true; // Non-fatal if frame construction fails
            if (!channel.WriteNtb(raNtb.data(), raNtb.size(), report.Win32Error))
            {
                report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                return false;
            }
            ++report.OutputNtbCount;
            ++report.RouterAdvertisementsSent;
            return true;
        };
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmDiscoveryReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return false;
            }
            now = GetTickCount64();
            if (session.CurrentState() == NcmIpv6DiscoverySession::State::WaitingForDad &&
                session.Tick(now, outputNtb))
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    return false;
                }
                if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    return false;
                }
                ++report.OutputNtbCount;
                if (!session.OutputWriteCompleted(GetTickCount64()))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                    report.Win32Error = ERROR_INVALID_STATE;
                    return false;
                }
                // Match macOS remoted ncm_host: emit an unsolicited IPv6 Router
                // Advertisement immediately once DAD finishes so the iPad configures
                // its USB interface address and updates CUSystemMonitor netFlags.
                if (session.CurrentState() == NcmIpv6DiscoverySession::State::WaitingForDiscovery &&
                    !sendRouterAdvertisement())
                    return false;
            }

            now = GetTickCount64();
            auto retransmitNeighbor = [&](auto& resolver, ULONGLONG& retransmitAt,
                unsigned int& retryCount,
                bool resolved) -> bool
            {
                if (!resolver || resolved || now < retransmitAt ||
                    retryCount >= MaxNeighborRetransmissions) return true;
                std::vector<uint8_t> retryNtb;
                if (!resolver->PrepareRetransmission(retryNtb) ||
                    !channel.WriteNtb(retryNtb.data(), retryNtb.size(), report.Win32Error))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                ++report.OutputNtbCount;
                ++retryCount;
                retransmitAt = now + NeighborRetransmitIntervalMs;
                return true;
            };
            if (!retransmitNeighbor(neighbor, neighborRetransmitAt,
                    neighborRetryCount, report.NeighborResolved) ||
                !retransmitNeighbor(rdlinkNeighbor, rdlinkNeighborRetransmitAt,
                    rdlinkNeighborRetryCount,
                    report.RdLinkNeighborResolved) ||
                !retransmitNeighbor(remoteDisplayNeighbor, remoteDisplayNeighborRetransmitAt,
                    remoteDisplayNeighborRetryCount,
                    report.RemoteDisplayNeighborResolved)) return false;

            now = GetTickCount64();
            bool retryNeighborCandidate = false;
            if (neighbor && !report.NeighborResolved && neighborRetryCount >= MaxNeighborRetransmissions &&
                now - neighborStartedAt >= NeighborAttemptTimeoutMs)
            {
                neighbor.reset();
                neighborStartedAt = 0;
                neighborRetransmitAt = 0;
                neighborRetryCount = 0;
                retryNeighborCandidate = true;
            }
            if (rdlinkNeighbor && !report.RdLinkNeighborResolved &&
                rdlinkNeighborRetryCount >= MaxNeighborRetransmissions &&
                now - rdlinkNeighborStartedAt >= NeighborAttemptTimeoutMs)
            {
                rdlinkNeighbor.reset();
                rdlinkNeighborStartedAt = 0;
                rdlinkNeighborRetransmitAt = 0;
                rdlinkNeighborRetryCount = 0;
                retryNeighborCandidate = true;
            }
            if (remoteDisplayNeighbor && !report.RemoteDisplayNeighborResolved &&
                remoteDisplayNeighborRetryCount >= MaxNeighborRetransmissions &&
                now - remoteDisplayNeighborStartedAt >= NeighborAttemptTimeoutMs)
            {
                remoteDisplayNeighbor.reset();
                remoteDisplayNeighborStartedAt = 0;
                remoteDisplayNeighborRetransmitAt = 0;
                remoteDisplayNeighborRetryCount = 0;
                retryNeighborCandidate = true;
            }
            if (retryNeighborCandidate &&
                session.CurrentState() == NcmIpv6DiscoverySession::State::CandidatesFound)
            {
                if (connectCompanion && !neighbor && !report.NeighborResolved && !tcp &&
                    !startNextCompanionNeighbor()) return false;
                if (!rdlinkNeighbor && !report.RdLinkNeighborResolved &&
                    !startNextRdLinkNeighbor()) return false;
                if (!remoteDisplayNeighbor && !report.RemoteDisplayNeighborResolved &&
                    !startNextRemoteDisplayNeighbor()) return false;
            }

            now = GetTickCount64();
            if (now >= deadline) break;
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - now));
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                return false;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmDiscoveryReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return false;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<DnsSdEndpoint> discovered;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket,
                    discovered, &receivedFrames))
            {
                report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                report.Win32Error = ERROR_INVALID_DATA;
                return false;
            }
            report.InputNtbCount = session.InputNtbCount();
            report.InputFrameCount = session.InputFrameCount();
            if (report.FirstReadableFrameTickMs == 0 && report.InputFrameCount > 0)
                report.FirstReadableFrameTickMs = GetTickCount64();
            for (const auto& rawFrame : receivedFrames)
            {
                Ipv6Icmpv6EthernetPacket icmpPacket{};
                if (session.CurrentState() != NcmIpv6DiscoverySession::State::WaitingForDad &&
                    ParseIpv6Icmpv6EthernetFrame(rawFrame.data(), rawFrame.size(), icmpPacket) &&
                    !icmpPacket.Payload.empty() && icmpPacket.Payload[0] == 133)
                {
                    ++report.RouterSolicitationsObserved;
                    const bool hasUnicastSender = IsIpv6LinkLocalAddress(icmpPacket.SourceAddress) &&
                        IsUnicastEthernetAddress(icmpPacket.SourceMac);
                    if (!sendRouterAdvertisement(
                            hasUnicastSender ? &icmpPacket.SourceMac : nullptr,
                            hasUnicastSender ? &icmpPacket.SourceAddress : nullptr))
                        return false;
                }
                Ipv6UdpEthernetPacket udpPacket{};
                std::vector<DnsSdRecord> records;
                bool isResponse = false;
                if (ParseIpv6UdpEthernetFrame(rawFrame.data(), rawFrame.size(), udpPacket) &&
                    udpPacket.SourcePort == 5353 && !udpPacket.Payload.empty() &&
                    ParseDnsSdMessage(udpPacket.Payload.data(), udpPacket.Payload.size(), isResponse, records) &&
                    isResponse)
                {
                    const auto matchesSvc = [](const DnsSdRecord& r, std::string_view suffix)
                    {
                        if (r.Type == 12 && r.Owner == suffix) return true;
                        return r.Type == 33 && r.Owner.size() > suffix.size() &&
                            r.Owner.compare(r.Owner.size() - suffix.size(), suffix.size(), suffix) == 0 &&
                            r.Owner[r.Owner.size() - suffix.size() - 1] == '.';
                    };
                    for (const auto& rec : records)
                    {
                        if (!rec.Ttl) continue;
                        if (matchesSvc(rec, "_rdlink._tcp.local."))
                        {
                            if (report.FirstRdLinkRecordTickMs == 0)
                                report.FirstRdLinkRecordTickMs = GetTickCount64();
                            if (rec.Type == 12) ++report.EarlyRdLinkPtrCount;
                            else if (rec.Type == 33) ++report.EarlyRdLinkSrvCount;
                        }
                        else if (matchesSvc(rec, "_companion-link._tcp.local."))
                        {
                            if (rec.Type == 12) ++report.EarlyCompanionPtrCount;
                            else if (rec.Type == 33) ++report.EarlyCompanionSrvCount;
                        }
                        else if (matchesSvc(rec, "_remoted._tcp.local."))
                        {
                            if (rec.Type == 12) ++report.EarlyRemotedPtrCount;
                            else if (rec.Type == 33) ++report.EarlyRemotedSrvCount;
                        }
                    }
                }
            }
            if (session.CurrentState() == NcmIpv6DiscoverySession::State::DuplicateAddress)
            {
                report.Status = NativeNcmDiscoveryReport::Result::DuplicateAddress;
                return true;
            }
            if (session.CurrentState() == NcmIpv6DiscoverySession::State::Failed)
            {
                report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                report.Win32Error = ERROR_INVALID_DATA;
                return false;
            }
            if (session.CurrentState() == NcmIpv6DiscoverySession::State::CandidatesFound)
            {
                try
                {
                    for (auto& candidate : discovered)
                    {
                        const bool duplicate = std::any_of(report.Candidates.begin(), report.Candidates.end(),
                            [&candidate](const DnsSdEndpoint& existing) {
                                return existing.Service == candidate.Service &&
                                    existing.Instance == candidate.Instance &&
                                    existing.Target == candidate.Target && existing.Port == candidate.Port;
                            });
                        if (duplicate) continue;
                        if (report.Candidates.size() >= 32)
                        {
                            report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                            report.Win32Error = ERROR_BUFFER_OVERFLOW;
                            return false;
                        }
                        report.Candidates.push_back(std::move(candidate));
                    }
                }
                catch (...)
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    report.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
                    return false;
                }
                for (const auto& candidate : report.Candidates)
                {
                    if (candidate.Service == "_companion-link._tcp.local.")
                    {
                        if (!AppendNativeNcmNeighborCandidates(companionNeighborCandidates, candidate))
                        {
                            report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                            report.Win32Error = ERROR_BUFFER_OVERFLOW;
                            return false;
                        }
                    }
                    else if (candidate.Service == "_rdlink._tcp.local.")
                    {
                        if (!AppendNativeNcmNeighborCandidates(rdlinkNeighborCandidates, candidate))
                        {
                            report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                            report.Win32Error = ERROR_BUFFER_OVERFLOW;
                            return false;
                        }
                    }
                    else if (candidate.Service == "_remoted._tcp.local.")
                    {
                        if (!AppendNativeNcmNeighborCandidates(remoteDisplayNeighborCandidates, candidate))
                        {
                            report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                            report.Win32Error = ERROR_BUFFER_OVERFLOW;
                            return false;
                        }
                    }
                }
                if (connectCompanion && !neighbor)
                {
                    if (!startNextCompanionNeighbor()) return false;
                }
                if (!rdlinkNeighbor && !report.RdLinkNeighborResolved)
                {
                    if (!startNextRdLinkNeighbor()) return false;
                }
                if (!remoteDisplayNeighbor && !report.RemoteDisplayNeighborResolved)
                {
                    if (!startNextRemoteDisplayNeighbor()) return false;
                }
                if (neighbor && !report.NeighborResolved)
                {
                    for (const auto& frame : receivedFrames)
                    {
                        // The resolver clears its output on every non-NA frame.
                        // Commit only a successful result; never overwrite the
                        // route cached for follow-on RDLink/media connections.
                        std::array<uint8_t, 6> resolvedMac{};
                        if (neighbor->AcceptAdvertisement(frame.data(), frame.size(), resolvedMac))
                        {
                            report.ResolvedPeerMac = resolvedMac;
                            report.NeighborResolved = true;
                            if (report.RdLinkPeerAddress == report.ResolvedPeerAddress)
                            {
                                report.RdLinkPeerMac = report.ResolvedPeerMac;
                                report.RdLinkNeighborResolved = true;
                            }
                            Ipv6TcpEthernetConfig tcpConfig{};
                            tcpConfig.SourceMac = session.LocalMac();
                            tcpConfig.DestinationMac = report.ResolvedPeerMac;
                            tcpConfig.SourceAddress = session.LocalAddress();
                            tcpConfig.DestinationAddress = report.ResolvedPeerAddress;
                            uint8_t random[6]{};
                            if (BCryptGenRandom(nullptr, random, sizeof(random),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                            {
                                report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                                report.Win32Error = ERROR_GEN_FAILURE;
                                return false;
                            }
                            report.LocalTcpPort = static_cast<uint16_t>(49152u +
                                (((static_cast<uint16_t>(random[0]) << 8) | random[1]) % 16384u));
                            tcpConfig.SourcePort = report.LocalTcpPort;
                            tcpConfig.DestinationPort = report.CompanionPort;
                            const uint32_t initialSequence =
                                (static_cast<uint32_t>(random[2]) << 24) |
                                (static_cast<uint32_t>(random[3]) << 16) |
                                (static_cast<uint32_t>(random[4]) << 8) | random[5];
                            const std::vector<uint8_t> noApplicationData;
                            tcp.emplace(tcpConfig, initialSequence, noApplicationData,
                                channel.InputLimits(), channel.OutputLimits(),
                                static_cast<uint16_t>(report.OutputNtbCount));
                            if (!tcp->Start(outputNtb) ||
                                !channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                            {
                                report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                                if (report.Win32Error == ERROR_SUCCESS)
                                    report.Win32Error = ERROR_INVALID_DATA;
                                return false;
                            }
                            tcp->OutputWriteCompleted();
                            ++report.OutputNtbCount;
                            lastTcpOutput = GetTickCount64();
                            break;
                        }
                    }
                }
                if (rdlinkNeighbor && !report.RdLinkNeighborResolved)
                {
                    for (const auto& frame : receivedFrames)
                    {
                        if (rdlinkNeighbor->AcceptAdvertisement(frame.data(), frame.size(), report.RdLinkPeerMac))
                        {
                            report.RdLinkNeighborResolved = true;
                            break;
                        }
                    }
                }
                if (remoteDisplayNeighbor && !report.RemoteDisplayNeighborResolved)
                {
                    for (const auto& frame : receivedFrames)
                    {
                        if (remoteDisplayNeighbor->AcceptAdvertisement(frame.data(), frame.size(),
                                report.RemoteDisplayPeerMac))
                        {
                            report.RemoteDisplayNeighborResolved = true;
                            break;
                        }
                    }
                }
            }

            if (ShouldReturnNativeNcmDiscoveryResult(waitForRdLinkNeighbor,
                    report.RdLinkNeighborResolved, connectCompanion,
                    report.RemoteDisplayNeighborResolved, report.CompanionTcpConnected) &&
                waitForRdLinkNeighbor)
            {
                report.Status = NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved;
                report.Win32Error = ERROR_SUCCESS;
                return true;
            }

            if (ShouldReturnNativeNcmDiscoveryResult(waitForRdLinkNeighbor,
                    report.RdLinkNeighborResolved, connectCompanion,
                    report.RemoteDisplayNeighborResolved, report.CompanionTcpConnected) &&
                !waitForRdLinkNeighbor)
            {
                report.Status = NativeNcmDiscoveryReport::Result::RemoteDisplayNeighborResolved;
                report.Win32Error = ERROR_SUCCESS;
                if (!connectCompanion) return true;
            }

            // The TCP adapter uses its own bounded NCM reassembler; feeding
            // the same raw IN completion preserves the already-resolved tuple
            // while the discovery session remains responsible for DAD safety.
            if (tcp)
            {
                if (!tcp->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, outputNtb))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::InvalidNcmData;
                    report.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                if (!outputNtb.empty())
                {
                    if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                    {
                        report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                        return false;
                    }
                    tcp->OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastTcpOutput = GetTickCount64();
                }
                if (tcp->CurrentState() == Ipv6TcpRequestStream::State::WaitingResponse)
                {
                    report.CompanionTcpConnected = true;
                    report.Status = NativeNcmDiscoveryReport::Result::CompanionTcpConnected;
                    if (waitForRdLinkNeighbor && !report.RdLinkNeighborResolved)
                        continue;
                    try
                    {
                        report.CompanionTcpStream = std::make_unique<NcmIpv6TcpRequestStream>(
                            std::move(*tcp));
                    }
                    catch (...)
                    {
                        report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                        report.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
                        return false;
                    }
                    return true;
                }
                if (ShouldAdvanceNativeNcmTcpEndpoint(tcp->CurrentState(),
                        tcp->SynRetriesExhausted()))
                {
                    if (!advanceCompanionEndpoint()) return false;
                    if (report.Status == NativeNcmDiscoveryReport::Result::CompanionTcpClosed)
                        return true;
                }
            }

            now = GetTickCount64();
            if (tcp && tcp->CurrentState() == Ipv6TcpRequestStream::State::SynSent &&
                now - lastTcpOutput >= 1000 && tcp->PrepareRetransmission(outputNtb))
            {
                if (!channel.WriteNtb(outputNtb.data(), outputNtb.size(), report.Win32Error))
                {
                    report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                    return false;
                }
                tcp->OutputWriteCompleted();
                ++report.OutputNtbCount;
                lastTcpOutput = GetTickCount64();
            }
            else if (tcp && ShouldAdvanceNativeNcmTcpEndpoint(tcp->CurrentState(),
                         tcp->SynRetriesExhausted()) && now - lastTcpOutput >= 1000)
            {
                if (!advanceCompanionEndpoint()) return false;
                if (report.Status == NativeNcmDiscoveryReport::Result::CompanionTcpClosed)
                    return true;
            }
        }
        // RDLink discovery may time out after Companion has connected. Preserve
        // that live flow so the caller can authenticate it and report the
        // missing RDLink route separately instead of discarding the connection.
        if (tcp && tcp->CurrentState() == Ipv6TcpRequestStream::State::WaitingResponse &&
            tcp->IsConnected() && !tcp->IsPeerClosed())
        {
            try
            {
                report.CompanionTcpStream = std::make_unique<NcmIpv6TcpRequestStream>(
                    std::move(*tcp));
            }
            catch (...)
            {
                report.Status = NativeNcmDiscoveryReport::Result::IoFailure;
                report.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            report.CompanionTcpConnected = true;
            report.Status = NativeNcmDiscoveryReport::Result::CompanionTcpConnected;
            return true;
        }
        report.Status = report.RemoteDisplayNeighborResolved
            ? NativeNcmDiscoveryReport::Result::RemoteDisplayNeighborResolved
            : (report.NeighborResolved
                ? NativeNcmDiscoveryReport::Result::NeighborResolved
            : (report.RdLinkNeighborResolved
                ? NativeNcmDiscoveryReport::Result::RdLinkNeighborResolved
            : (companionEndpointFailed && connectCompanion && !report.CompanionTcpConnected
                ? NativeNcmDiscoveryReport::Result::CompanionTcpClosed
            : (report.Candidates.empty()
                ? NativeNcmDiscoveryReport::Result::NoCandidateBeforeDeadline
                : NativeNcmDiscoveryReport::Result::CandidatesFound))));
        return true;
    }
}
