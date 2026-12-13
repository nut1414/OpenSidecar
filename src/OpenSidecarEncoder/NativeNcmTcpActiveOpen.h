#pragma once

#include "NcmBulkChannel.h"
#include "NcmIpv6TcpDuplexStream.h"
#include "NativeSidecarCancellation.h"

#include <algorithm>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct NativeNcmTcpActiveOpenReport
    {
        enum class Result { Connected, TimedOut, IoFailure, ProtocolFailure, Cancelled }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        const char* Stage = "preflight";
        size_t InputTransferCount = 0;
        size_t RawInputTransferCount = 0;
        size_t OutputNtbCount = 0;
        size_t RetransmissionCount = 0;
        size_t SharedFlowInputTransferCount = 0;
        size_t SharedFlowOutputNtbCount = 0;
        size_t SharedFlowRetransmissionCount = 0;
        size_t MatchingTcpSegments = 0, ResetSegments = 0, SynAckSegments = 0, UnrelatedFrames = 0;
        bool SynResetReceived = false;
        std::unique_ptr<NcmIpv6TcpDuplexStream> Stream;
    };

    // Opens one caller-selected IPv6/TCP endpoint over an already-open NCM
    // function. The caller supplies an independently discovered route and
    // keeps the returned duplex stream for Pair-Verify/Rapport. This helper
    // does not discover, authenticate, or authorize the endpoint.
    template<class Channel, class ExistingFlow>
    inline NativeNcmTcpActiveOpenReport RunNativeNcmTcpActiveOpenCore(
        Channel& channel, const Ipv6TcpEthernetConfig& endpoint,
        uint32_t initialSequence, DWORD budgetMs,
        uint16_t firstOutputSequence, ExistingFlow* existingFlow,
        HANDLE cancelEvent)
    {
        NativeNcmTcpActiveOpenReport report{};
        if (!channel.IsOpen() || budgetMs < 5000 || budgetMs > 300000)
        {
            report.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmTcpActiveOpenReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return report;
        }

        std::unique_ptr<NcmIpv6TcpDuplexStream> stream;
        try
        {
            NcmNtb16Receiver inputReceiver = [&]()
            {
                if constexpr (std::is_same_v<ExistingFlow, std::nullptr_t>)
                    return NcmNtb16Receiver(channel.InputLimits());
                else
                    return existingFlow->CloneInputReceiver();
            }();
            stream = std::make_unique<NcmIpv6TcpDuplexStream>(endpoint,
                initialSequence, std::move(inputReceiver), channel.OutputLimits(),
                firstOutputSequence);
        }
        catch (...)
        {
            report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
            report.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
            return report;
        }

        std::vector<uint8_t> output;
        report.Stage = "prepare_syn";
        if (!stream->Start(output) || output.empty())
        {
            report.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_DATA;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeNcmTcpActiveOpenReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return report;
        }
        report.Stage = "write_syn";
        if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
        {
            report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
            if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_WRITE_FAULT;
            return report;
        }
        stream->OutputWriteCompleted();
        ++report.OutputNtbCount;

        ULONGLONG lastOutput = GetTickCount64();
        ULONGLONG lastExistingFlowOutput = lastOutput;
        const ULONGLONG deadline = lastOutput + budgetMs;
        while (GetTickCount64() < deadline)
        {
            report.Stage = "await_syn_ack";
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeNcmTcpActiveOpenReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            if (stream->IsConnected())
            {
                report.Status = NativeNcmTcpActiveOpenReport::Result::Connected;
                report.Stage = "connected";
                report.Stream = std::move(stream);
                return report;
            }

            ULONGLONG now = GetTickCount64();
            if constexpr (!std::is_same_v<ExistingFlow, std::nullptr_t>)
            {
                if (now - lastExistingFlowOutput >= 1000)
                {
                    std::vector<uint8_t> retransmission;
                    if (existingFlow->PrepareRetransmission(retransmission) &&
                        !retransmission.empty())
                    {
                        if (!channel.WriteNtb(retransmission.data(), retransmission.size(),
                                report.Win32Error))
                        {
                            report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
                            if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_WRITE_FAULT;
                            return report;
                        }
                        existingFlow->OutputWriteCompleted();
                        ++report.OutputNtbCount;
                        ++report.SharedFlowRetransmissionCount;
                        lastExistingFlowOutput = GetTickCount64();
                    }
                }
            }

            now = GetTickCount64();
            if (now - lastOutput >= 1000)
            {
                std::vector<uint8_t> retransmission;
                if (stream->PrepareRetransmission(retransmission) && !retransmission.empty())
                {
                    if (!channel.WriteNtb(retransmission.data(), retransmission.size(),
                            report.Win32Error))
                    {
                        report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
                        if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_WRITE_FAULT;
                        return report;
                    }
                    stream->OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    ++report.RetransmissionCount;
                    lastOutput = GetTickCount64();
                }
            }

            now = GetTickCount64();
            if (now >= deadline) break;
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - now));
            if (timeoutMs < 10) break;

            NcmBulkReadResult read{};
            report.Stage = "read_transfer";
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
                if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_READ_FAULT;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            ++report.RawInputTransferCount;

            if constexpr (!std::is_same_v<ExistingFlow, std::nullptr_t>)
            {
                report.Stage = "feed_existing_flow";
                std::vector<uint8_t> sharedFlowOutput;
                if (!existingFlow->ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                        read.ShortPacket, sharedFlowOutput))
                {
                    report.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    return report;
                }
                ++report.SharedFlowInputTransferCount;
                if (!sharedFlowOutput.empty())
                {
                    report.Stage = "write_existing_ack";
                    if (!channel.WriteNtb(sharedFlowOutput.data(), sharedFlowOutput.size(),
                            report.Win32Error))
                    {
                        report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
                        if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_WRITE_FAULT;
                        return report;
                    }
                    existingFlow->OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    ++report.SharedFlowOutputNtbCount;
                    lastExistingFlowOutput = GetTickCount64();
                }
            }

            report.Stage = "feed_new_flow";
            const bool decoded = stream->ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                read.ShortPacket, output);
            report.MatchingTcpSegments = stream->MatchingTcpSegments();
            report.ResetSegments = stream->ResetSegments();
            report.SynAckSegments = stream->SynAckSegments();
            report.UnrelatedFrames = stream->UnrelatedFrames();
            report.SynResetReceived = stream->SynResetReceived();
            if (!decoded)
            {
                report.Status = NativeNcmTcpActiveOpenReport::Result::ProtocolFailure;
                report.Win32Error = report.SynResetReceived ? ERROR_CONNECTION_REFUSED : ERROR_INVALID_DATA;
                if (report.SynResetReceived) report.Stage = "peer_reset";
                return report;
            }
            ++report.InputTransferCount;
            if (!output.empty())
            {
                report.Stage = "write_new_ack";
                if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
                {
                    report.Status = NativeNcmTcpActiveOpenReport::Result::IoFailure;
                    if (report.Win32Error == ERROR_SUCCESS) report.Win32Error = ERROR_WRITE_FAULT;
                    return report;
                }
                stream->OutputWriteCompleted();
                ++report.OutputNtbCount;
                lastOutput = GetTickCount64();
            }
        }

        report.Status = NativeNcmTcpActiveOpenReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        return report;
    }

    template<class Channel>
    inline NativeNcmTcpActiveOpenReport RunNativeNcmTcpActiveOpen(
        Channel& channel, const Ipv6TcpEthernetConfig& endpoint,
        uint32_t initialSequence, DWORD budgetMs,
        uint16_t firstOutputSequence = 0, HANDLE cancelEvent = nullptr)
    {
        return RunNativeNcmTcpActiveOpenCore<Channel, std::nullptr_t>(channel,
            endpoint, initialSequence, budgetMs, firstOutputSequence, nullptr, cancelEvent);
    }

    // Keep one authenticated flow live while opening another TCP session on
    // the same NCM function. Every bulk-IN transfer is fed to both protocol
    // sessions; the new flow clones the existing flow's partial NCM state so
    // split NTBs cannot disappear at the handoff. All bulk-OUT writes still go
    // through the same channel sequencer.
    template<class Channel, class ExistingFlow>
    inline NativeNcmTcpActiveOpenReport RunNativeNcmTcpActiveOpen(
        Channel& channel, const Ipv6TcpEthernetConfig& endpoint,
        uint32_t initialSequence, DWORD budgetMs, uint16_t firstOutputSequence,
        ExistingFlow& existingFlow, HANDLE cancelEvent = nullptr)
    {
        return RunNativeNcmTcpActiveOpenCore<Channel, ExistingFlow>(channel,
            endpoint, initialSequence, budgetMs, firstOutputSequence, &existingFlow, cancelEvent);
    }
}
