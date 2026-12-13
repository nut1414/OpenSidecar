#pragma once

#include "NcmBulkChannel.h"
#include "NcmIpv6CompanionLinkAdvertiser.h"
#include "NcmIpv6DadMdns.h"
#include "NativeSidecarCancellation.h"
#include "NativeCompanionPairVerifyPump.h"

#include <algorithm>
#include <cstdint>

namespace OpenSidecar
{
    inline bool MapNativeNcmIpv6DadRandomValue(uint32_t randomValue,
        DWORD& delayMilliseconds) noexcept
    {
        constexpr uint32_t range = 1001u;
        // Reject the incomplete tail so each representable millisecond has the
        // same number of source values instead of introducing modulo bias.
        constexpr uint32_t acceptedValueCount =
            UINT32_MAX - (UINT32_MAX % range);
        if (randomValue >= acceptedValueCount)
        {
            delayMilliseconds = 0;
            return false;
        }
        delayMilliseconds = randomValue % range;
        return true;
    }

    inline bool GenerateNativeNcmIpv6DadInitialDelay(DWORD& delayMilliseconds) noexcept
    {
        delayMilliseconds = 0;
        for (unsigned attempt = 0; attempt < 16; ++attempt)
        {
            uint32_t randomValue = 0;
            const NTSTATUS status = BCryptGenRandom(nullptr,
                reinterpret_cast<PUCHAR>(&randomValue), sizeof(randomValue),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (status < 0)
            {
                SecureZeroMemory(&randomValue, sizeof(randomValue));
                return false;
            }
            const bool accepted = MapNativeNcmIpv6DadRandomValue(
                randomValue, delayMilliseconds);
            SecureZeroMemory(&randomValue, sizeof(randomValue));
            if (accepted) return true;
        }
        return false;
    }

    struct NativeNcmIpv6DadReport
    {
        enum class Result { Ready, DuplicateAddress, IoFailure, InvalidNcmData, Cancelled }
            Status = Result::InvalidNcmData;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
        std::array<uint8_t, 6> LocalMac{};
        std::array<uint8_t, 16> LocalAddress{};
    };

    // Generate one ephemeral NCM link identity and complete the full IPv6
    // duplicate-address-detection interval before advertising a service.
    template<class Channel>
    inline NativeNcmIpv6DadReport PrepareNativeNcmIpv6ServerAddress(
        Channel& channel, HANDLE cancelEvent = nullptr)
    {
        NativeNcmIpv6DadReport report{};
        if (!channel.IsOpen())
        {
            report.Status = NativeNcmIpv6DadReport::Result::IoFailure;
            report.Win32Error = ERROR_INVALID_HANDLE;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmIpv6DadReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return report;
        }
        NcmIpv6DadMdnsConfig config{};
        config.Ncm = channel.OutputLimits();
        if (!GenerateNcmIpv6LocalIdentity(config.LocalMac, config.LocalAddress))
        {
            report.Status = NativeNcmIpv6DadReport::Result::IoFailure;
            report.Win32Error = ERROR_GEN_FAILURE;
            return report;
        }
        DWORD initialDadDelay = 0;
        if (!GenerateNativeNcmIpv6DadInitialDelay(initialDadDelay))
        {
            report.Status = NativeNcmIpv6DadReport::Result::IoFailure;
            report.Win32Error = ERROR_GEN_FAILURE;
            return report;
        }
        if (initialDadDelay != 0 && cancelEvent)
        {
            const DWORD wait = WaitForSingleObject(cancelEvent, initialDadDelay);
            if (wait != WAIT_TIMEOUT)
            {
                report.Status = NativeNcmIpv6DadReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
        }
        else if (initialDadDelay != 0) Sleep(initialDadDelay);
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmIpv6DadReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return report;
        }
        NcmIpv6DadMdns dad(config);
        std::vector<uint8_t> output;
        if (!dad.StartDad(output))
        {
            report.Status = NativeNcmIpv6DadReport::Result::IoFailure;
            report.Win32Error = ERROR_INVALID_DATA;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmIpv6DadReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return report;
        }
        if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
        {
            report.Status = NativeNcmIpv6DadReport::Result::IoFailure;
            return report;
        }
        ++report.OutputNtbCount;
        if (!dad.OutputWriteCompleted(GetTickCount64()))
        {
            report.Status = NativeNcmIpv6DadReport::Result::InvalidNcmData;
            report.Win32Error = ERROR_INVALID_STATE;
            return report;
        }

        NcmNtb16Receiver receiver(channel.InputLimits());
        const ULONGLONG deadline = GetTickCount64() + 1000;
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmIpv6DadReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            const DWORD timeout = static_cast<DWORD>(std::min<ULONGLONG>(
                250, deadline - GetTickCount64()));
            if (timeout < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeout, read, report.Win32Error))
            {
                report.Status = NativeNcmIpv6DadReport::Result::IoFailure;
                return report;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmIpv6DadReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            ++report.InputTransferCount;
            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!receiver.Feed(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, blocks))
            {
                report.Status = NativeNcmIpv6DadReport::Result::InvalidNcmData;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            for (const auto& block : blocks)
            {
                for (const auto& frame : block.Frames)
                {
                    std::vector<DnsSdEndpoint> ignored;
                    if (dad.ObserveFrame(frame.data(), frame.size(), ignored) ==
                        NcmIpv6DadMdns::Observation::DuplicateAddress)
                    {
                        report.Status = NativeNcmIpv6DadReport::Result::DuplicateAddress;
                        report.Win32Error = ERROR_DUP_NAME;
                        return report;
                    }
                }
            }
        }
        report.Status = NativeNcmIpv6DadReport::Result::Ready;
        report.LocalMac = config.LocalMac;
        report.LocalAddress = config.LocalAddress;
        report.Win32Error = ERROR_SUCCESS;
        return report;
    }

    struct NativeNcmCompanionLinkServerReport
    {
        enum class Result { CompanionVerified, TimedOut, IoFailure, ProtocolFailure, Cancelled }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t MdnsFrameCount = 0;
        size_t MdnsResponseCount = 0;
        size_t TcpAcceptOutputNtbCount = 0;
        size_t OutputNtbCount = 0;
        NativeCompanionPairVerifyServerReport PairVerify{};
    };

    // Service one raw-NCM Companion DNS-SD endpoint and an inbound TCP flow on
    // the same interface. The caller must supply one sourced profile, the
    // exact matching TCP listener and credentials. After SYN/SYN-ACK/ACK, the
    // same listener stream continues into server-role Pair-Verify.
    template<class Channel>
    inline NativeNcmCompanionLinkServerReport RunNativeNcmCompanionLinkServer(
        Channel& channel, NcmIpv6TcpPassiveOpen& listener,
        NcmIpv6CompanionLinkAdvertiser& advertiser,
        NativeCompanionPairVerifyServerSession& connection,
        DWORD budgetMs, HANDLE cancelEvent = nullptr)
    {
        NativeNcmCompanionLinkServerReport report{};
        if (!channel.IsOpen() || !advertiser.IsValid() || listener.LocalPort() == 0 ||
            listener.LocalPort() != advertiser.Port() ||
            listener.LocalMac() != advertiser.LocalMac() ||
            listener.LocalAddress() != advertiser.LocalAddress() ||
            !advertiser.UsesOutputLimits(channel.OutputLimits()) ||
            listener.CurrentState() == Ipv6TcpPassiveOpen::State::Failed ||
            listener.CurrentState() == Ipv6TcpPassiveOpen::State::Established ||
            connection.PairVerify.CurrentState() != CompanionNcmDuplexPairVerify::State::Empty ||
            budgetMs < 10000 || budgetMs > 300000)
        {
            report.Status = NativeNcmCompanionLinkServerReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        NcmNtb16Receiver mdnsReceiver(channel.InputLimits());
        const ULONGLONG started = GetTickCount64();
        const ULONGLONG deadline = started + budgetMs;
        while (listener.CurrentState() != Ipv6TcpPassiveOpen::State::Established &&
            GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmCompanionLinkServerReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            const ULONGLONG now = GetTickCount64();
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - now));
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeNcmCompanionLinkServerReport::Result::IoFailure;
                return report;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmCompanionLinkServerReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            ++report.InputTransferCount;

            std::vector<uint8_t> tcpOutput;
            if (!listener.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, tcpOutput))
            {
                report.Status = NativeNcmCompanionLinkServerReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            if (!tcpOutput.empty())
            {
                if (!channel.WriteNtb(tcpOutput.data(), tcpOutput.size(), report.Win32Error))
                {
                    report.Status = NativeNcmCompanionLinkServerReport::Result::IoFailure;
                    return report;
                }
                if (!listener.OutputWriteCompleted())
                {
                    report.Status = NativeNcmCompanionLinkServerReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_STATE;
                    return report;
                }
                ++report.TcpAcceptOutputNtbCount;
                ++report.OutputNtbCount;
            }

            std::vector<NcmNtb16DecodedBlock> blocks;
            if (!mdnsReceiver.Feed(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, blocks))
            {
                report.Status = NativeNcmCompanionLinkServerReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            for (const auto& block : blocks)
            {
                for (const auto& frame : block.Frames)
                {
                    Ipv6UdpEthernetPacket packet{};
                    if (!ParseIpv6UdpEthernetFrame(frame.data(), frame.size(), packet) ||
                        packet.SourcePort != 5353 || packet.DestinationPort != 5353 ||
                        packet.HopLimit != 255) continue;
                    ++report.MdnsFrameCount;
                    bool built = false;
                    std::vector<uint8_t> responseNtb;
                    if (!advertiser.TryBuildResponseNtb(frame.data(), frame.size(),
                            built, responseNtb)) continue; // Ignore malformed/unrelated mDNS.
                    if (!built) continue;
                    if (!channel.WriteNtb(responseNtb.data(), responseNtb.size(),
                            report.Win32Error))
                    {
                        report.Status = NativeNcmCompanionLinkServerReport::Result::IoFailure;
                        return report;
                    }
                    ++report.MdnsResponseCount;
                    ++report.OutputNtbCount;
                }
            }
        }

        if (listener.CurrentState() != Ipv6TcpPassiveOpen::State::Established)
        {
            report.Status = listener.CurrentState() == Ipv6TcpPassiveOpen::State::Failed
                ? NativeNcmCompanionLinkServerReport::Result::ProtocolFailure
                : NativeNcmCompanionLinkServerReport::Result::TimedOut;
            if (report.Status == NativeNcmCompanionLinkServerReport::Result::ProtocolFailure)
                report.Win32Error = ERROR_INVALID_DATA;
            return report;
        }

        const ULONGLONG elapsed = GetTickCount64() - started;
        if (elapsed >= budgetMs || budgetMs - elapsed < 5000)
        {
            report.Status = NativeNcmCompanionLinkServerReport::Result::TimedOut;
            return report;
        }
        report.PairVerify = RunNativeCompanionPairVerifyServer(channel, listener,
            connection, static_cast<DWORD>(budgetMs - elapsed), cancelEvent);
        report.Status = report.PairVerify.Status ==
                NativeCompanionPairVerifyReport::Result::CompanionVerified
            ? NativeNcmCompanionLinkServerReport::Result::CompanionVerified
            : report.PairVerify.Status == NativeCompanionPairVerifyReport::Result::TimedOut
                ? NativeNcmCompanionLinkServerReport::Result::TimedOut
                : report.PairVerify.Status == NativeCompanionPairVerifyReport::Result::Cancelled
                    ? NativeNcmCompanionLinkServerReport::Result::Cancelled
                : report.PairVerify.Status == NativeCompanionPairVerifyReport::Result::IoFailure
                    ? NativeNcmCompanionLinkServerReport::Result::IoFailure
                    : NativeNcmCompanionLinkServerReport::Result::ProtocolFailure;
        report.Win32Error = report.PairVerify.Win32Error;
        report.OutputNtbCount += report.PairVerify.PairVerify.OutputNtbCount;
        return report;
    }
}
