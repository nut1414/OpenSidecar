#pragma once

#include "CompanionNcmPairVerify.h"
#include "NcmBulkChannel.h"
#include "NcmIpv6TcpPassiveOpen.h"
#include "NativeSidecarCancellation.h"

#include <algorithm>
#include <vector>

namespace OpenSidecar
{
    struct NativeCompanionPairVerifyReport
    {
        enum class Result { CompanionVerified, TimedOut, IoFailure, ProtocolFailure, Cancelled }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
    };

    struct NativeCompanionPairVerifyServerReport
    {
        NativeCompanionPairVerifyReport::Result Status =
            NativeCompanionPairVerifyReport::Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t TcpAcceptInputTransferCount = 0;
        size_t TcpAcceptOutputNtbCount = 0;
        NativeCompanionPairVerifyReport PairVerify{};
    };

    // Caller-owned connection objects let the USB owner continue into Rapport
    // after Pair-Verify instead of losing the accepted stream at pump return.
    // The supplied verifier must outlive this object.
    struct NativeCompanionPairVerifyServerSession
    {
        NcmIpv6TcpDuplexStream TcpStream;
        CompanionNcmDuplexPairVerify PairVerify;

        NativeCompanionPairVerifyServerSession(CompanionPairVerifyServer& verifier,
            bool createServerIdentityProof, const NcmNtb16Limits& inputLimits,
            const NcmNtb16Limits& outputLimits)
            : TcpStream(Ipv6TcpEthernetConfig{}, 0, inputLimits, outputLimits),
              PairVerify(verifier, TcpStream, createServerIdentityProof) {}
    };

    // Drives auth-type-8 Pair-Verify over the same open NCM/TCP channel.
    // Credential loading and Windows Runtime initialization are caller-owned.
    template<class Channel, class Session>
    inline NativeCompanionPairVerifyReport RunNativeCompanionPairVerify(
        Channel& channel, Session& session,
        const std::vector<uint8_t>& initialOutputNtb, DWORD budgetMs,
        HANDLE cancelEvent = nullptr)
    {
        using VerifyState = typename Session::State;
        NativeCompanionPairVerifyReport report{};
        const bool awaitingPeerM1 = session.CurrentState() == VerifyState::WaitingM1;
        if (!channel.IsOpen() || (initialOutputNtb.empty() && !awaitingPeerM1) ||
            budgetMs < 5000 || budgetMs > 300000)
        {
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        ULONGLONG lastOutput = GetTickCount64();
        auto pumpWritesAndAdvance = [&](std::vector<uint8_t> pending) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    session.Cancel();
                    return false;
                }
                if (!pending.empty())
                {
                    if (!channel.WriteNtb(pending.data(), pending.size(), report.Win32Error))
                    {
                        report.Status = NativeCompanionPairVerifyReport::Result::IoFailure;
                        session.Cancel();
                        return false;
                    }
                    session.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastOutput = GetTickCount64();
                }
                if (session.CurrentState() == VerifyState::Verified)
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::CompanionVerified;
                    return true;
                }
                if (session.CurrentState() == VerifyState::Failed)
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                    session.Cancel();
                    return false;
                }
                std::vector<uint8_t> next;
                if (!session.AdvanceAfterWrite(next))
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    session.Cancel();
                    return false;
                }
                if (session.CurrentState() == VerifyState::Verified)
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::CompanionVerified;
                    return true;
                }
                if (next.empty()) return true;
                pending = std::move(next);
            }
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            session.Cancel();
            return false;
        };

        if (!pumpWritesAndAdvance(std::vector<uint8_t>(initialOutputNtb))) return report;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                session.Cancel();
                return report;
            }
            if (session.CurrentState() == VerifyState::Verified)
            {
                report.Status = NativeCompanionPairVerifyReport::Result::CompanionVerified;
                return report;
            }
            if (session.CurrentState() == VerifyState::Failed)
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                session.Cancel();
                return report;
            }

            const ULONGLONG now = GetTickCount64();
            if (now - lastOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (session.PrepareRetransmission(retry) && !retry.empty())
                {
                    if (!pumpWritesAndAdvance(std::move(retry))) return report;
                    if (report.Status == NativeCompanionPairVerifyReport::Result::CompanionVerified)
                        return report;
                }
            }

            const ULONGLONG readNow = GetTickCount64();
            if (readNow >= deadline) break;
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - readNow));
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::IoFailure;
                session.Cancel();
                return report;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                session.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<uint8_t> output;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, output))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                session.Cancel();
                return report;
            }
            ++report.InputTransferCount;
            if (!output.empty())
            {
                if (!pumpWritesAndAdvance(std::move(output))) return report;
                if (report.Status == NativeCompanionPairVerifyReport::Result::CompanionVerified)
                    return report;
            }
        }
        report.Status = NativeCompanionPairVerifyReport::Result::TimedOut;
        session.Cancel();
        return report;
    }

    // Run Pair-Verify on a newly opened TCP flow while continuing to service
    // an established Companion/Rapport flow over the same NCM interface.
    // NCM input is independently reassembled by both sessions; every output
    // goes through the channel sequencer so the interface retains one NTB
    // sequence space. The existing flow is caller-owned and is never canceled
    // by this helper.
    template<class Channel, class ExistingSession, class NewSession>
    inline NativeCompanionPairVerifyReport RunNativeCompanionPairVerifyAlongside(
        Channel& channel, ExistingSession& existingSession, NewSession& newSession,
        const std::vector<uint8_t>& initialOutputNtb, DWORD budgetMs,
        HANDLE cancelEvent = nullptr)
    {
        using VerifyState = typename NewSession::State;
        using ExistingVerifyState = typename ExistingSession::State;
        NativeCompanionPairVerifyReport report{};
        if (!channel.IsOpen() || initialOutputNtb.empty() || budgetMs < 5000 ||
            budgetMs > 300000 || newSession.CurrentState() == VerifyState::Failed ||
            existingSession.CurrentState() == ExistingVerifyState::Failed)
        {
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        ULONGLONG lastNewOutput = GetTickCount64();
        ULONGLONG lastExistingOutput = lastNewOutput;
        auto write = [&](const std::vector<uint8_t>& bytes, auto& session,
            ULONGLONG& lastOutput) -> bool
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return false;
            }
            if (bytes.empty()) return true;
            if (!channel.WriteNtb(bytes.data(), bytes.size(), report.Win32Error))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::IoFailure;
                return false;
            }
            session.OutputWriteCompleted();
            ++report.OutputNtbCount;
            lastOutput = GetTickCount64();
            return true;
        };
        auto advanceNew = [&](std::vector<uint8_t> pending) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    newSession.Cancel();
                    return false;
                }
                if (!write(pending, newSession, lastNewOutput))
                {
                    newSession.Cancel();
                    return false;
                }
                if (newSession.CurrentState() == VerifyState::Verified)
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::CompanionVerified;
                    return true;
                }
                if (newSession.CurrentState() == VerifyState::Failed)
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                    newSession.Cancel();
                    return false;
                }
                std::vector<uint8_t> next;
                if (!newSession.AdvanceAfterWrite(next))
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    newSession.Cancel();
                    return false;
                }
                if (newSession.CurrentState() == VerifyState::Verified)
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::CompanionVerified;
                    return true;
                }
                if (next.empty()) return true;
                pending = std::move(next);
            }
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            newSession.Cancel();
            return false;
        };

        if (!advanceNew(std::vector<uint8_t>(initialOutputNtb))) return report;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                newSession.Cancel();
                return report;
            }
            if (existingSession.CurrentState() == ExistingVerifyState::Failed ||
                newSession.CurrentState() == VerifyState::Failed)
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_STATE;
                newSession.Cancel();
                return report;
            }
            if (newSession.CurrentState() == VerifyState::Verified)
            {
                report.Status = NativeCompanionPairVerifyReport::Result::CompanionVerified;
                return report;
            }
            const ULONGLONG now = GetTickCount64();
            if (now - lastExistingOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (existingSession.PrepareRetransmission(retry) && !retry.empty() &&
                    !write(retry, existingSession, lastExistingOutput))
                {
                    newSession.Cancel();
                    return report;
                }
            }
            if (GetTickCount64() - lastNewOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (newSession.PrepareRetransmission(retry) && !retry.empty() &&
                    !advanceNew(std::move(retry))) return report;
                if (report.Status == NativeCompanionPairVerifyReport::Result::CompanionVerified)
                    return report;
            }

            const ULONGLONG readNow = GetTickCount64();
            if (readNow >= deadline) break;
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - readNow));
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::IoFailure;
                newSession.Cancel();
                return report;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                newSession.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            std::vector<uint8_t> existingOutput;
            if (!existingSession.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, existingOutput))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                newSession.Cancel();
                return report;
            }
            ++report.InputTransferCount;
            if (!write(existingOutput, existingSession, lastExistingOutput))
            {
                newSession.Cancel();
                return report;
            }
            if (existingSession.CurrentState() == ExistingVerifyState::Failed)
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_STATE;
                newSession.Cancel();
                return report;
            }

            std::vector<uint8_t> newOutput;
            if (!newSession.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, newOutput))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                newSession.Cancel();
                return report;
            }
            if (!advanceNew(std::move(newOutput))) return report;
            if (report.Status == NativeCompanionPairVerifyReport::Result::CompanionVerified)
                return report;
        }
        report.Status = NativeCompanionPairVerifyReport::Result::TimedOut;
        newSession.Cancel();
        return report;
    }

    // Accept one already-advertised IPv6/TCP endpoint over NCM, preserve its
    // exact receiver/sequence state, and run Pair-Verify server role on it.
    // Service discovery/advertisement and trusted credential loading remain
    // caller responsibilities.
    template<class Channel>
    inline NativeCompanionPairVerifyServerReport RunNativeCompanionPairVerifyServer(
        Channel& channel, NcmIpv6TcpPassiveOpen& listener,
        NativeCompanionPairVerifyServerSession& connection,
        DWORD budgetMs, HANDLE cancelEvent = nullptr)
    {
        NativeCompanionPairVerifyServerReport report{};
        if (!channel.IsOpen() || listener.CurrentState() == Ipv6TcpPassiveOpen::State::Failed ||
            connection.PairVerify.CurrentState() != CompanionNcmDuplexPairVerify::State::Empty ||
            budgetMs < 5000 || budgetMs > 300000)
        {
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        const ULONGLONG started = GetTickCount64();
        const ULONGLONG deadline = started + budgetMs;
        while (listener.CurrentState() != Ipv6TcpPassiveOpen::State::Established &&
            GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            const ULONGLONG now = GetTickCount64();
            const DWORD timeoutMs = static_cast<DWORD>(std::min<ULONGLONG>(250, deadline - now));
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::IoFailure;
                return report;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<uint8_t> output;
            if (!listener.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, output))
            {
                report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            ++report.TcpAcceptInputTransferCount;
            if (!output.empty())
            {
                if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::IoFailure;
                    return report;
                }
                if (!listener.OutputWriteCompleted())
                {
                    report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_STATE;
                    return report;
                }
                ++report.TcpAcceptOutputNtbCount;
            }
        }

        if (listener.CurrentState() != Ipv6TcpPassiveOpen::State::Established)
        {
            report.Status = NativeCompanionPairVerifyReport::Result::TimedOut;
            return report;
        }

        if (!listener.TakeAcceptedStream(connection.TcpStream))
        {
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            return report;
        }
        std::vector<uint8_t> initialOutput;
        if (!connection.PairVerify.StartAsServerOnEstablishedTcp(initialOutput) ||
            !initialOutput.empty())
        {
            report.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            return report;
        }
        const ULONGLONG elapsed = GetTickCount64() - started;
        if (elapsed >= budgetMs || budgetMs - elapsed < 5000)
        {
            report.Status = NativeCompanionPairVerifyReport::Result::TimedOut;
            connection.PairVerify.Cancel();
            return report;
        }
        report.PairVerify = RunNativeCompanionPairVerify(channel, connection.PairVerify,
            initialOutput, static_cast<DWORD>(budgetMs - elapsed), cancelEvent);
        report.Status = report.PairVerify.Status;
        report.Win32Error = report.PairVerify.Win32Error;
        return report;
    }
}
