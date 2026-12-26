#pragma once

#include "CompanionNcmPairSetup.h"
#include "NcmBulkChannel.h"

#include <algorithm>
#include <functional>
#include <string>
#include <vector>

namespace OpenSidecar
{
    using CompanionPairSetupPinProvider = std::function<bool(std::string&)>;

    struct NativeCompanionPairSetupReport
    {
        enum class Result { Complete, AwaitingOperatorPin, TimedOut, IoFailure, ProtocolFailure }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
    };

    // Owns the USB read/write loop for an already-started Pair-Setup client.
    // The configured password callback is invoked only after the client
    // validates an M2 challenge. Without a callback, the pump stops there and sends no
    // M3 or later Pair-Setup data.
    template<class Channel>
    inline NativeCompanionPairSetupReport RunNativeCompanionPairSetup(
        Channel& channel, CompanionNcmPairSetup& session,
        const std::vector<uint8_t>& initialOutputNtb, DWORD budgetMs,
        const CompanionPairSetupPinProvider& pinProvider = {},
        DWORD challengeBudgetMs = 0)
    {
        NativeCompanionPairSetupReport report{};
        const bool resumingAtPin = initialOutputNtb.empty() &&
            session.CurrentState() == CompanionNcmPairSetup::State::WaitingPassword;
        if (!channel.IsOpen() || (initialOutputNtb.empty() && !resumingAtPin) ||
            budgetMs < 5000 || budgetMs > 300000)
        {
            report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        ULONGLONG lastOutput = GetTickCount64();
        auto pumpWritesAndAdvance = [&](std::vector<uint8_t> pending) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (!pending.empty())
                {
                    if (!channel.WriteNtb(pending.data(), pending.size(), report.Win32Error))
                    {
                        report.Status = NativeCompanionPairSetupReport::Result::IoFailure;
                        session.Cancel();
                        return false;
                    }
                    session.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastOutput = GetTickCount64();
                }

                if (session.CurrentState() == CompanionNcmPairSetup::State::Complete)
                {
                    report.Status = NativeCompanionPairSetupReport::Result::Complete;
                    return true;
                }
                if (session.CurrentState() == CompanionNcmPairSetup::State::Failed)
                {
                    report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
                    session.Cancel();
                    return false;
                }
                if (session.CurrentState() == CompanionNcmPairSetup::State::WaitingPassword)
                {
                    if (!pinProvider)
                    {
                        report.Status = NativeCompanionPairSetupReport::Result::AwaitingOperatorPin;
                        return true;
                    }
                    std::string pin;
                    bool supplied = false;
                    try { supplied = pinProvider(pin); }
                    catch (...)
                    {
                        if (!pin.empty()) SecureZeroMemory(pin.data(), pin.size());
                        report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
                        session.Cancel();
                        return false;
                    }
                    if (!supplied || pin.empty())
                    {
                        if (!pin.empty()) SecureZeroMemory(pin.data(), pin.size());
                        report.Status = NativeCompanionPairSetupReport::Result::AwaitingOperatorPin;
                        return true;
                    }
                    const HRESULT hr = session.SubmitPassword(pin, pending);
                    SecureZeroMemory(pin.data(), pin.size());
                    pin.clear();
                    if (FAILED(hr) || pending.empty())
                    {
                        report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
                        session.Cancel();
                        return false;
                    }
                    continue;
                }

                std::vector<uint8_t> next;
                if (!session.AdvanceAfterWrite(next))
                {
                    report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    session.Cancel();
                    return false;
                }
                if (next.empty())
                {
                    if (session.CurrentState() == CompanionNcmPairSetup::State::WaitingPassword)
                        continue;
                    return true;
                }
                pending = std::move(next);
            }
            report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            session.Cancel();
            return false;
        };

        if (!pumpWritesAndAdvance(std::vector<uint8_t>(initialOutputNtb))) return report;
        if (report.Status == NativeCompanionPairSetupReport::Result::AwaitingOperatorPin ||
            report.Status == NativeCompanionPairSetupReport::Result::Complete) return report;
        if (report.Status != NativeCompanionPairSetupReport::Result::AwaitingOperatorPin &&
            report.Status != NativeCompanionPairSetupReport::Result::Complete)
            report.Status = NativeCompanionPairSetupReport::Result::TimedOut;

        const ULONGLONG start = GetTickCount64();
        const ULONGLONG setupDeadline = start + budgetMs;
        const ULONGLONG challengeDeadline = start +
            (challengeBudgetMs ? std::min<DWORD>(budgetMs, challengeBudgetMs) : budgetMs);
        while (GetTickCount64() < setupDeadline)
        {
            if (session.CurrentState() == CompanionNcmPairSetup::State::Complete)
            {
                report.Status = NativeCompanionPairSetupReport::Result::Complete;
                return report;
            }
            if (session.CurrentState() == CompanionNcmPairSetup::State::Failed)
            {
                report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
                session.Cancel();
                return report;
            }
            if (session.CurrentState() == CompanionNcmPairSetup::State::WaitingPassword && !pinProvider)
            {
                report.Status = NativeCompanionPairSetupReport::Result::AwaitingOperatorPin;
                return report;
            }

            // Limit the silent wait for the first response independently
            // of the time allowed for the user and subsequent exchanges.
            const ULONGLONG deadline = session.CurrentState() == CompanionNcmPairSetup::State::WaitingM2
                ? challengeDeadline : setupDeadline;
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            if (now - lastOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (session.PrepareRetransmission(retry) && !retry.empty())
                {
                    if (!pumpWritesAndAdvance(std::move(retry))) return report;
                    if (report.Status == NativeCompanionPairSetupReport::Result::AwaitingOperatorPin ||
                        report.Status == NativeCompanionPairSetupReport::Result::Complete) return report;
                }
            }

            const ULONGLONG readNow = GetTickCount64();
            if (readNow >= deadline) break;
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - readNow));
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeCompanionPairSetupReport::Result::IoFailure;
                session.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<uint8_t> output;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, output))
            {
                report.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                session.Cancel();
                return report;
            }
            ++report.InputTransferCount;
            if (!output.empty())
            {
                if (!pumpWritesAndAdvance(std::move(output))) return report;
                if (report.Status == NativeCompanionPairSetupReport::Result::AwaitingOperatorPin ||
                    report.Status == NativeCompanionPairSetupReport::Result::Complete) return report;
            }
        }
        report.Status = NativeCompanionPairSetupReport::Result::TimedOut;
        session.Cancel();
        return report;
    }
}
