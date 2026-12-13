#pragma once

#include "CompanionNcmPairVerify.h"
#include "NcmBulkChannel.h"
#include "RapportSessionStart.h"
#include "RapportOpackStreamStart.h"
#include "RapportOpack.h"
#include "RapportKeyAgreement.h"
#include "NativeHidRelayTcpStream.h"
#include "SidecarHidRelayReportData.h"
#include "SidecarHidRequestRecord.h"
#include "NcmIpv6RtpRouteMonitor.h"
#include "NativeSidecarCancellation.h"

#include <bcrypt.h>
#include <algorithm>
#include <optional>
#include <string_view>
#include <type_traits>
#include <vector>

namespace OpenSidecar
{
    // Compute a bounded socket/NCM poll interval without unsigned underflow
    // when the deadline passes between the caller's loop check and this call.
    // Passing `now` explicitly also makes the deadline edge deterministic in
    // offline regressions.
    inline DWORD NativeRapportPollTimeoutMs(
        ULONGLONG now, ULONGLONG deadline, DWORD maximumMs = 250,
        DWORD minimumMs = 10) noexcept
    {
        if (maximumMs == 0 || minimumMs == 0 || minimumMs > maximumMs || now >= deadline)
            return 0;
        const ULONGLONG remaining = deadline - now;
        if (remaining < minimumMs) return 0;
        return static_cast<DWORD>(std::min<ULONGLONG>(maximumMs, remaining));
    }

    struct NativeHidRelayStreamStartAcceptance
    {
        HidRelayStreamStartRequest Request{};
        RapportStreamPsk Psk{};
        uint16_t LocalTcpPort = 0;
        HRESULT Status = E_UNEXPECTED;

        NativeHidRelayStreamStartAcceptance() = default;
        ~NativeHidRelayStreamStartAcceptance()
        { SecureZeroMemory(Psk.data(), Psk.size()); }
        NativeHidRelayStreamStartAcceptance(const NativeHidRelayStreamStartAcceptance&) = delete;
        NativeHidRelayStreamStartAcceptance& operator=(const NativeHidRelayStreamStartAcceptance&) = delete;
    };

    struct NativeRapportRequestReport
    {
        enum class Result { ResponseReceived, TimedOut, IoFailure, ProtocolFailure, Cancelled }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        uint32_t Xid = 0;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
        uint32_t PeerSessionId = 0;
        uint64_t CombinedSessionId = 0;
    };

    struct NativeRapportInboundWaitReport
    {
        enum class Result { RequestReceived, TimedOut, IoFailure, ProtocolFailure }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
    };

    // Keep an authenticated Rapport TCP/NCM session alive while waiting for
    // the peer's next request (for example the iPad-originated _streamStart
    // that follows Sidecar session setup). Any request already decoded while
    // awaiting an earlier response is returned first. The caller decides
    // which request is valid and what authenticated response it can support.
    // A timeout leaves the verified session open for another operation.
    template<class Channel, class Session>
    inline NativeRapportInboundWaitReport WaitForNativeRapportInboundRequest(
        Channel& channel, Session& session, DWORD budgetMs,
        typename Session::PendingRapportRequest& request)
    {
        NativeRapportInboundWaitReport report{};
        request = {};
        const auto state = session.CurrentState();
        if (!channel.IsOpen() || budgetMs < 500 || budgetMs > 300000 ||
            (state != Session::State::RapportResponseReceived &&
                state != Session::State::RapportSessionOpen))
        {
            report.Status = NativeRapportInboundWaitReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        if (session.TakePendingRapportRequest(request))
        {
            report.Status = NativeRapportInboundWaitReport::Result::RequestReceived;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (session.CurrentState() == Session::State::Failed)
            {
                report.Status = NativeRapportInboundWaitReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }

            const DWORD timeoutMs = NativeRapportPollTimeoutMs(GetTickCount64(), deadline);
            if (timeoutMs < 10) break;

            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeRapportInboundWaitReport::Result::IoFailure;
                session.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            std::vector<uint8_t> output;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, output))
            {
                report.Status = NativeRapportInboundWaitReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                session.Cancel();
                return report;
            }
            ++report.InputTransferCount;

            for (unsigned step = 0; step < 16; ++step)
            {
                if (!output.empty())
                {
                    if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
                    {
                        report.Status = NativeRapportInboundWaitReport::Result::IoFailure;
                        session.Cancel();
                        return report;
                    }
                    session.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                }

                if (!session.AdvanceAfterWrite(output))
                {
                    report.Status = NativeRapportInboundWaitReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    session.Cancel();
                    return report;
                }
                if (session.PendingRapportRequestCount() != 0)
                {
                    if (!session.TakePendingRapportRequest(request))
                    {
                        report.Status = NativeRapportInboundWaitReport::Result::ProtocolFailure;
                        report.Win32Error = ERROR_INVALID_DATA;
                        session.Cancel();
                        return report;
                    }
                    report.Status = NativeRapportInboundWaitReport::Result::RequestReceived;
                    return report;
                }
                if (output.empty()) break;
                if (step == 15)
                {
                    report.Status = NativeRapportInboundWaitReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_STATE;
                    session.Cancel();
                    return report;
                }
            }
        }

        report.Status = NativeRapportInboundWaitReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        return report;
    }

    struct NativeSidecarRelayOpenReport
    {
        enum class Result { PacketReceived, OpenResponseCorrelated, PeerClosed, TimedOut, IoFailure,
            ProtocolFailure, Cancelled } Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        uint32_t Channel = 0;
        // True only after the complete authenticated Rapport write for the
        // local Relay-open request completed. Relay has no immediate open
        // ACK on the traced successful path, so this is transport/session-start
        // progress, not peer admission.
        bool RelayOpenRequestSent = false;
        bool RelayChannelMatched = false;
        bool HasPeerErrorCode = false;
        uint64_t PeerErrorCode = 0;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
        SidecarRelayRapportPacket Packet{};
    };

    // Send one SidecarRelay display-open event on the already authenticated
    // Rapport/NCM stream and wait for the first structurally valid
    // com.apple.sidecar packet event received afterward. The packet is not
    // correlated to the open and PacketReceived is deliberately not an
    // admission result; the caller must apply the recovered session semantics.
    // Type 4 is reported separately as PeerClosed. Its raw header remains in
    // Packet because the peer's key-7 error code must not be guessed here.
    // Each CompanionNcmPairVerify session permits one open attempt only. This
    // keeps delayed packets from an unfinished attempt from being mistaken for
    // a later retry; timeout/cancellation therefore require a new Pair-Verify
    // session before another open attempt.
    template<class Channel, class Session>
    inline NativeSidecarRelayOpenReport RunNativeSidecarRelayOpenAttempt(
        Channel& channel, Session& session, DWORD budgetMs,
        uint8_t frameTag = 0x0C, HANDLE cancelEvent = nullptr)
    {
        NativeSidecarRelayOpenReport report{};
        if (session.SidecarRelayOpenAttempted())
        {
            report.Win32Error = ERROR_ALREADY_EXISTS;
            return report;
        }
        const auto state = session.CurrentState();
        const bool queuedRapportTraffic = session.PendingRapportRequestCount() != 0 ||
            session.UnansweredRapportRequestCount() != 0 ||
            session.PendingRapportEventCount() != 0;
        if (queuedRapportTraffic)
        {
            report.Win32Error = ERROR_BUSY;
            return report;
        }
        if (!channel.IsOpen() || !session.CanQueueRapportEvent() ||
            budgetMs < 1000 || budgetMs > 300000 ||
            (state != Session::State::RapportResponseReceived &&
                state != Session::State::RapportSessionOpen) ||
            (frameTag != 0x08 && frameTag != 0x0C))
        {
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeSidecarRelayOpenReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            return report;
        }

        std::vector<uint8_t> output;
        if (!session.SendSidecarRelayOpen(report.Channel, frameTag, output) ||
            report.Channel > 0x7FFFFFFF || output.empty())
        {
            report.Channel = 0;
            if (report.Win32Error == ERROR_SUCCESS)
                report.Win32Error = session.CurrentState() == Session::State::Failed
                    ? ERROR_INVALID_DATA : ERROR_INVALID_STATE;
            return report;
        }

        auto writeAndAdvance = [&output, &channel, &session, &report, cancelEvent]() -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    report.Status = NativeSidecarRelayOpenReport::Result::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    session.Cancel();
                    return false;
                }
                if (!output.empty())
                {
                    if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
                    {
                        report.Status = NativeSidecarRelayOpenReport::Result::IoFailure;
                        session.Cancel();
                        return false;
                    }
                    session.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                }
                if (!session.AdvanceAfterWrite(output))
                {
                    report.Status = NativeSidecarRelayOpenReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    session.Cancel();
                    return false;
                }
                if (output.empty()) return true;
            }
            report.Status = NativeSidecarRelayOpenReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            session.Cancel();
            return false;
        };

        if (!writeAndAdvance()) return report;
        report.RelayOpenRequestSent = true;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeSidecarRelayOpenReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                session.Cancel();
                return report;
            }
            HRESULT packetResult = session.TakePendingSidecarRelayPacket(
                report.Packet, report.Channel);
            if (packetResult == S_OK)
            {
                report.RelayChannelMatched = report.Packet.Channel &&
                    *report.Packet.Channel == report.Channel;
                uint8_t packetType = 0;
                if (FAILED(ReadSidecarRelayPacketType(report.Packet.Header, packetType)))
                {
                    report.Status = NativeSidecarRelayOpenReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    return report;
                }
                if (packetType == 4)
                {
                    // Type 4 is a close packet, not intrinsically an open
                    // failure. Preserve the raw key-7 OPACK integer for
                    // diagnosis; signedness/domain are not inferred here.
                    report.HasPeerErrorCode = ReadSidecarRelayPeerErrorCode(
                        report.Packet.Header, report.PeerErrorCode) == S_OK;
                    report.Status = NativeSidecarRelayOpenReport::Result::PeerClosed;
                    report.Win32Error = ERROR_CONNECTION_ABORTED;
                }
                else
                {
                    report.Status = NativeSidecarRelayOpenReport::Result::PacketReceived;
                }
                return report;
            }
            if (FAILED(packetResult))
            {
                report.Status = NativeSidecarRelayOpenReport::Result::ProtocolFailure;
                report.Win32Error = HRESULT_CODE(packetResult);
                return report;
            }

            const DWORD timeoutMs = NativeRapportPollTimeoutMs(GetTickCount64(), deadline);
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeSidecarRelayOpenReport::Result::IoFailure;
                session.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            output.clear();
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, output))
            {
                report.Status = NativeSidecarRelayOpenReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                session.Cancel();
                return report;
            }
            ++report.InputTransferCount;
            if (!writeAndAdvance()) return report;
        }

        // The one-shot flag remains set after timeout. Without a proven reply
        // correlation key, a delayed event must never satisfy another open.
        report.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        return report;
    }

    // Sends one caller-sourced Rapport request over an already authenticated
    // Pair-Verify session and pumps its encrypted response. The wrapper keeps
    // AEAD nonce state and correlates the reply with the assigned XID.
    template<class Channel, class Session>
    inline NativeRapportRequestReport RunNativeRapportRequest(
        Channel& channel, Session& session,
        std::string_view requestId, const RapportOpackValue& body,
        bool bluetoothHighPriority, uint8_t frameTag, DWORD budgetMs,
        HANDLE cancelEvent = nullptr)
    {
        NativeRapportRequestReport report{};
        const auto state = session.CurrentState();
        if (!channel.IsOpen() || budgetMs < 5000 || budgetMs > 300000 ||
            (state != Session::State::Verified &&
                state != Session::State::RapportResponseReceived &&
                state != Session::State::RapportSessionOpen) ||
            requestId.empty() || body.Kind != RapportOpackValue::Type::Dictionary ||
            (frameTag != 0x08 && frameTag != 0x0C))
        {
            report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeRapportRequestReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            session.Cancel();
            return report;
        }
        report.Xid = session.ExpectedNextRapportXid();
        std::vector<uint8_t> initialOutput;
        if (!session.BeginRapportRequest(report.Xid, requestId, body,
                bluetoothHighPriority, frameTag, initialOutput) || initialOutput.empty())
        {
            report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            session.Cancel();
            return report;
        }

        ULONGLONG lastOutput = GetTickCount64();
        auto pumpWritesAndAdvance = [&](std::vector<uint8_t> pending) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    report.Status = NativeRapportRequestReport::Result::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    session.Cancel();
                    return false;
                }
                if (!pending.empty())
                {
                    if (!channel.WriteNtb(pending.data(), pending.size(), report.Win32Error))
                    {
                        report.Status = NativeRapportRequestReport::Result::IoFailure;
                        session.Cancel();
                        return false;
                    }
                    session.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastOutput = GetTickCount64();
                }
                if (session.CurrentState() == Session::State::RapportResponseReceived)
                {
                    report.Status = NativeRapportRequestReport::Result::ResponseReceived;
                    return true;
                }
                if (session.CurrentState() == Session::State::Failed)
                {
                    report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                    session.Cancel();
                    return false;
                }
                std::vector<uint8_t> next;
                if (!session.AdvanceAfterWrite(next))
                {
                    report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    session.Cancel();
                    return false;
                }
                if (session.CurrentState() == Session::State::RapportResponseReceived)
                {
                    report.Status = NativeRapportRequestReport::Result::ResponseReceived;
                    return true;
                }
                if (next.empty()) return true;
                pending = std::move(next);
            }
            report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            session.Cancel();
            return false;
        };

        if (!pumpWritesAndAdvance(std::move(initialOutput))) return report;
        if (report.Status == NativeRapportRequestReport::Result::ResponseReceived) return report;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeRapportRequestReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                session.Cancel();
                return report;
            }
            if (session.CurrentState() == Session::State::RapportResponseReceived)
            {
                report.Status = NativeRapportRequestReport::Result::ResponseReceived;
                return report;
            }
            if (session.CurrentState() == Session::State::Failed)
            {
                report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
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
                    if (report.Status == NativeRapportRequestReport::Result::ResponseReceived)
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
                report.Status = NativeRapportRequestReport::Result::IoFailure;
                session.Cancel();
                return report;
            }
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeRapportRequestReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                session.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<uint8_t> output;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, output))
            {
                report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                session.Cancel();
                return report;
            }
            ++report.InputTransferCount;
            if (!output.empty())
            {
                if (!pumpWritesAndAdvance(std::move(output))) return report;
                if (report.Status == NativeRapportRequestReport::Result::ResponseReceived) return report;
            }
            else
            {
                // A pure TCP ACK changes the byte-stream state without
                // producing a TCP response frame. Still drain the stream's
                // buffered bytes and advance Rapport framing; otherwise a
                // response already received alongside that ACK can remain
                // invisible until some unrelated packet arrives.
                std::vector<uint8_t> next;
                if (!session.AdvanceAfterWrite(next))
                {
                    report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    session.Cancel();
                    return report;
                }
                if (!next.empty())
                {
                    if (!pumpWritesAndAdvance(std::move(next))) return report;
                    if (report.Status == NativeRapportRequestReport::Result::ResponseReceived)
                        return report;
                }
            }
        }
        report.Status = NativeRapportRequestReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        session.Cancel();
        return report;
    }

    // Drive one Rapport request while continuing to service a second
    // authenticated TCP flow over the same NCM interface. Each session
    // independently reassembles the received NTB; all generated NTBs are sent
    // through the shared channel sequencer. The companion flow remains owned
    // by the caller and is not canceled when the requested flow completes.
    template<class Channel, class ExistingSession, class RequestSession>
    inline NativeRapportRequestReport RunNativeRapportRequestAlongside(
        Channel& channel, ExistingSession& existingSession,
        RequestSession& requestSession, std::string_view requestId,
        const RapportOpackValue& body, bool bluetoothHighPriority,
        uint8_t frameTag, DWORD budgetMs, HANDLE cancelEvent = nullptr)
    {
        using RequestState = typename RequestSession::State;
        using ExistingState = typename ExistingSession::State;
        NativeRapportRequestReport report{};
        const auto requestState = requestSession.CurrentState();
        const auto existingState = existingSession.CurrentState();
        if (!channel.IsOpen() || budgetMs < 5000 || budgetMs > 300000 ||
            (requestState != RequestState::Verified &&
                requestState != RequestState::RapportResponseReceived &&
                requestState != RequestState::RapportSessionOpen) ||
            (existingState != ExistingState::Verified &&
                existingState != ExistingState::RapportResponseReceived &&
                existingState != ExistingState::RapportSessionOpen) ||
            requestId.empty() || body.Kind != RapportOpackValue::Type::Dictionary ||
            (frameTag != 0x08 && frameTag != 0x0C))
        {
            report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }
        if (IsNativeSidecarCancellationRequested(cancelEvent))
        {
            report.Status = NativeRapportRequestReport::Result::Cancelled;
            report.Win32Error = ERROR_CANCELLED;
            requestSession.Cancel();
            return report;
        }

        report.Xid = requestSession.ExpectedNextRapportXid();
        std::vector<uint8_t> initialOutput;
        if (!requestSession.BeginRapportRequest(report.Xid, requestId, body,
                bluetoothHighPriority, frameTag, initialOutput) || initialOutput.empty())
        {
            report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            requestSession.Cancel();
            return report;
        }

        ULONGLONG lastRequestOutput = GetTickCount64();
        ULONGLONG lastExistingOutput = lastRequestOutput;
        auto write = [&](auto& session, std::vector<uint8_t>& output,
            ULONGLONG& lastOutput) -> bool
        {
            if (output.empty()) return true;
            if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
            {
                report.Status = NativeRapportRequestReport::Result::IoFailure;
                return false;
            }
            session.OutputWriteCompleted();
            ++report.OutputNtbCount;
            lastOutput = GetTickCount64();
            output.clear();
            return true;
        };
        auto advance = [&](auto& session, std::vector<uint8_t>& output,
            ULONGLONG& lastOutput, auto responseState, auto failedState) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (IsNativeSidecarCancellationRequested(cancelEvent))
                {
                    report.Status = NativeRapportRequestReport::Result::Cancelled;
                    report.Win32Error = ERROR_CANCELLED;
                    return false;
                }
                if (session.CurrentState() == failedState) return false;
                if (session.CurrentState() == responseState)
                    return true;
                if (!write(session, output, lastOutput)) return false;
                if (!session.AdvanceAfterWrite(output)) return false;
                if (output.empty()) return true;
            }
            return false;
        };

        if (!advance(requestSession, initialOutput, lastRequestOutput,
                RequestState::RapportResponseReceived, RequestState::Failed))
        {
            if (report.Status != NativeRapportRequestReport::Result::IoFailure)
            {
                report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
            }
            requestSession.Cancel();
            return report;
        }
        if (requestSession.CurrentState() == RequestState::RapportResponseReceived)
        {
            report.Status = NativeRapportRequestReport::Result::ResponseReceived;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (IsNativeSidecarCancellationRequested(cancelEvent))
            {
                report.Status = NativeRapportRequestReport::Result::Cancelled;
                report.Win32Error = ERROR_CANCELLED;
                requestSession.Cancel();
                return report;
            }
            if (requestSession.CurrentState() == RequestState::Failed ||
                existingSession.CurrentState() == ExistingState::Failed)
            {
                report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_STATE;
                requestSession.Cancel();
                return report;
            }
            auto retransmit = [&](auto& session, ULONGLONG& lastOutput) -> bool
            {
                if (GetTickCount64() - lastOutput < 1000) return true;
                std::vector<uint8_t> retry;
                if (!session.PrepareRetransmission(retry) || retry.empty()) return true;
                using State = typename std::remove_reference_t<decltype(session)>::State;
                return advance(session, retry, lastOutput,
                    State::RapportResponseReceived, State::Failed);
            };
            if (!retransmit(existingSession, lastExistingOutput) ||
                !retransmit(requestSession, lastRequestOutput))
            {
                if (report.Status != NativeRapportRequestReport::Result::IoFailure)
                {
                    report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                }
                requestSession.Cancel();
                return report;
            }
            if (requestSession.CurrentState() == RequestState::RapportResponseReceived)
            {
                report.Status = NativeRapportRequestReport::Result::ResponseReceived;
                return report;
            }
            const DWORD timeoutMs = NativeRapportPollTimeoutMs(GetTickCount64(), deadline);
            if (timeoutMs < 10) break;

            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeRapportRequestReport::Result::IoFailure;
                requestSession.Cancel();
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            std::vector<uint8_t> existingOutput, requestOutput;
            if (!existingSession.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, existingOutput) ||
                !requestSession.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, requestOutput))
            {
                report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                requestSession.Cancel();
                return report;
            }
            ++report.InputTransferCount;

            if (!advance(existingSession, existingOutput, lastExistingOutput,
                    ExistingState::RapportResponseReceived, ExistingState::Failed) ||
                !advance(requestSession, requestOutput, lastRequestOutput,
                    RequestState::RapportResponseReceived, RequestState::Failed))
            {
                if (report.Status != NativeRapportRequestReport::Result::IoFailure)
                {
                    report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                }
                requestSession.Cancel();
                return report;
            }
            if (requestSession.CurrentState() == RequestState::RapportResponseReceived)
            {
                report.Status = NativeRapportRequestReport::Result::ResponseReceived;
                return report;
            }
        }
        report.Status = NativeRapportRequestReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        requestSession.Cancel();
        return report;
    }

    // Send the generic Rapport lifecycle request after Pair-Verify. The
    // service identity and session metadata are caller-sourced; a correlated
    // response alone does not prove Sidecar display admission.
    template<class Channel, class Session>
    inline NativeRapportRequestReport RunNativeRapportSessionStartRequest(
        Channel& channel, Session& session,
        const NativeRapportSessionStart& request, bool envelopeBluetoothHighPriority,
        uint8_t frameTag, DWORD budgetMs, HANDLE cancelEvent = nullptr)
    {
        RapportOpackValue body;
        const HRESULT hr = BuildNativeRapportSessionStartBody(request, body);
        if (FAILED(hr))
        {
            NativeRapportRequestReport report{};
            report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }
        auto report = RunNativeRapportRequest(channel, session, "_sessionStart", body,
            envelopeBluetoothHighPriority, frameTag, budgetMs, cancelEvent);
        if (report.Status == NativeRapportRequestReport::Result::ResponseReceived)
        {
            NativeRapportSessionStartResponse response{};
            if (FAILED(ParseNativeRapportSessionStartResponse(session.RapportResponse(),
                    report.Xid, request.SessionId, response)))
            {
                report.Status = NativeRapportRequestReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                session.Cancel();
            }
            else
            {
                report.PeerSessionId = response.PeerSessionId;
                report.CombinedSessionId = response.CombinedSessionId;
            }
        }
        return report;
    }

    // Validate an iPad-originated type-3 request and queue the matching
    // encrypted Rapport response. The caller must already own a listener at
    // LocalAddress:LocalPort and provide a fresh cryptographically random
    // stream key for this session. This function does not open sockets or
    // pump USB I/O.
    template<class Session>
    inline HRESULT QueueNativeUdpNwPathStreamStartResponse(
        Session& session,
        const typename Session::PendingRapportRequest& pending,
        std::string_view localAddress,
        uint16_t localPort,
        const std::array<uint8_t, 32>& streamKey,
        const std::optional<std::array<uint8_t, 6>>& localMacAddress,
        std::vector<uint8_t>& outputNtb)
    {
        outputNtb.clear();
        UdpNwPathStreamStartRequest request{};
        HRESULT hr = ParseUdpNwPathStreamStartRequest(pending.Envelope, request);
        if (FAILED(hr)) return hr;

        RapportOpackValue responseBody;
        hr = BuildUdpNwPathStreamStartResponseBody(localAddress, localPort,
            streamKey, localMacAddress, responseBody);
        if (FAILED(hr)) return hr;
        const bool queued = session.SendRapportResponse(pending, responseBody, outputNtb);
        for (auto& field : responseBody.Dictionary)
        {
            if (field.first == "_streamKey" &&
                field.second.Kind == RapportOpackValue::Type::Data &&
                !field.second.Bytes.empty())
                SecureZeroMemory(field.second.Bytes.data(), field.second.Bytes.size());
        }
        if (!queued)
        {
            outputNtb.clear();
            return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
        }
        return S_OK;
    }

    // Accept an iPad-originated type-2 HIDRelay request on the authenticated
    // NCM Rapport session. The caller must have bound the TCP listener before
    // advertising localTcpPort. This queues the correlated encrypted response
    // and returns the X25519-derived PSK for the later TCP stream.
    template<class Session>
    inline HRESULT PrepareNativeHidRelayStreamStartAcceptance(
        Session& session,
        const typename Session::PendingRapportRequest& pending,
        uint16_t localTcpPort,
        std::vector<uint8_t>& outputNtb,
        NativeHidRelayStreamStartAcceptance& acceptance)
    {
        acceptance.Status = E_UNEXPECTED;
        acceptance.Request = {};
        SecureZeroMemory(acceptance.Psk.data(), acceptance.Psk.size());
        acceptance.LocalTcpPort = 0;
        outputNtb.clear();
        HRESULT hr = localTcpPort == 0 ? E_INVALIDARG :
            ParseHidRelayStreamStartRequest(pending.Envelope, acceptance.Request);

        RapportX25519KeyPair localKeyPair;
        if (SUCCEEDED(hr)) hr = localKeyPair.Initialize();
        RapportX25519Key sharedSecret{};
        if (SUCCEEDED(hr)) hr = localKeyPair.DeriveSharedSecret(
            acceptance.Request.PeerEphemeralPublicKey, sharedSecret);
        if (SUCCEEDED(hr)) hr = DeriveRapportStreamPsk(sharedSecret, acceptance.Psk);
        SecureZeroMemory(sharedSecret.data(), sharedSecret.size());

        RapportOpackValue responseBody;
        if (SUCCEEDED(hr)) hr = BuildHidRelayStreamStartResponseBody(
            localKeyPair.PublicKey(), localTcpPort, responseBody);
        if (SUCCEEDED(hr) && !session.SendRapportResponse(pending, responseBody, outputNtb))
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
        for (auto& field : responseBody.Dictionary)
        {
            if (field.first == "_streamKey" &&
                field.second.Kind == RapportOpackValue::Type::Data &&
                !field.second.Bytes.empty())
                SecureZeroMemory(field.second.Bytes.data(), field.second.Bytes.size());
        }
        localKeyPair.Clear();
        if (FAILED(hr))
        {
            acceptance.Request = {};
            SecureZeroMemory(acceptance.Psk.data(), acceptance.Psk.size());
            acceptance.LocalTcpPort = 0;
            outputNtb.clear();
        }
        else acceptance.LocalTcpPort = localTcpPort;
        acceptance.Status = hr;
        return hr;
    }

    struct NativeHidRelayTcpAcceptReport
    {
        enum class Result { Accepted, TimedOut, IoFailure, ProtocolFailure }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
    };

    struct NativeHidRelayTcpPumpReport
    {
        enum class Result { WindowElapsed, IoFailure, ProtocolFailure }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
        size_t EncryptedMessageCount = 0;
        size_t MessageHandlerInvocationCount = 0;
        HRESULT MessageHandlerStatus = S_OK;
        size_t EncryptedPayloadBytes = 0;
        size_t OpackPayloadCount = 0;
        size_t OpackDictionaryPayloadCount = 0;
        size_t OpackArrayPayloadCount = 0;
        size_t OpackDataPayloadCount = 0;
        size_t OpackOtherPayloadCount = 0;
        // Recognized {0: Data} SidecarStream-shaped payloads that did not
        // arrive in a decoded Rapport type-1 event envelope.
        size_t SidecarStreamBodyCandidateCount = 0;
        size_t SidecarEventEnvelopeCount = 0;
        size_t SidecarInnerOpackPayloadCount = 0;
        size_t SidecarInnerOpackDictionaryCount = 0;
        size_t SidecarInnerOpackArrayCount = 0;
        size_t SidecarInnerOpackDataCount = 0;
        size_t SidecarInnerOpackOtherCount = 0;
        // [Int:Data] callback-object shapes inside direct/raw SidecarStream
        // bodies that bypass the verified Rapport event envelope.
        size_t SidecarHidRelayReportMapCandidateCount = 0;
        size_t SidecarHidRelayCase4ReportCandidateCount = 0;
        // Reports decoded from the statically verified Rapport type-1 `_c`
        // -> RPStreamSession -> SidecarStream key-0 Data -> nested OPACK path.
        // This confirms transport/application decoding only; event-to-input
        // translation is a separate stage.
        size_t SidecarHidRelayReportMapCount = 0;
        size_t SidecarHidRelayCase4ReportCount = 0;
        // Candidate case-4..7 report byte shapes inside the recognized
        // SidecarStream {0: Data} envelope. This path does not prove a report
        // map unless the full Rapport event decoder above accepts it.
        size_t SidecarEventDirectReportShapeCandidateCount = 0;
        uint8_t SidecarEventDirectReportCaseMask = 0;
        // AEAD/Rapport transport tags; these are not HID application types.
        size_t TransportTag08MessageCount = 0;
        size_t TransportTag0CMessageCount = 0;
        size_t OtherTransportTagMessageCount = 0;
        size_t MinAuthenticatedPayloadBytes = 0;
        size_t MaxAuthenticatedPayloadBytes = 0;
        size_t HidRequestRecordCandidateCount = 0;
        uint16_t HidRequestRecordDiscriminantMask = 0;
        size_t DirectHidReportShapeCandidateCount = 0;
        uint8_t DirectHidReportCaseMask = 0;
        // Content-free shape count for the verified 124-byte Pen vendor
        // record; this does not establish outer message association.
        size_t PenVendorRecordCandidateCount = 0;
        // Same record shape inside the proven one-entry SidecarStream event
        // envelope; this is still telemetry, not a routing decision.
        size_t SidecarEventPenVendorRecordCandidateCount = 0;
    };

    // Apply the pump's terminal policy after an authenticated-message handler
    // returns. Handler failures invalidate the application session and stream
    // nonce/key state; callers must not continue pumping that stream.
    inline bool StopNativeHidRelayTcpPumpOnHandlerFailure(
        HRESULT handlerStatus,
        HidRelayEncryptedTcpStream& encrypted,
        NativeHidRelayTcpPumpReport& report) noexcept
    {
        report.MessageHandlerStatus = handlerStatus;
        if (SUCCEEDED(handlerStatus)) return false;

        encrypted.Clear();
        report.Status = NativeHidRelayTcpPumpReport::Result::ProtocolFailure;
        report.Win32Error = ERROR_INVALID_DATA;
        return true;
    }

    enum class NativeHidRelayOpackPayloadKind
    {
        NotOpack,
        Dictionary,
        Array,
        Data,
        Other,
    };

    // Recognize the SidecarStream API body proven by the local SidecarCore
    // disassembly: lookup of integer key 0 whose value must be Data. The raw
    // byte overload accepts the canonical one-entry encoding used by fixtures
    // and direct-body candidates; the authenticated Rapport event wraps this
    // body in _c and OPACK-encodes the full _i/_c/_t envelope. Extraction is
    // diagnostic and must not route data to a HID sink.
    inline bool ExtractNativeSidecarStreamEventData(
        const uint8_t* bytes,
        size_t size,
        const uint8_t*& innerOpack,
        size_t& innerOpackSize) noexcept
    {
        innerOpack = nullptr;
        innerOpackSize = 0;
        if (!bytes || size < 4 || size > RapportOpackMaximumSize || bytes[0] != 0xE1)
            return false;

        size_t offset = 1;
        uint8_t integerKey = bytes[offset++];
        if (integerKey == 0x30)
        {
            if (offset >= size || bytes[offset++] != 0) return false;
        }
        else if (integerKey != 0x08)
        {
            return false;
        }

        if (offset >= size) return false;
        const uint8_t dataTag = bytes[offset++];
        uint64_t dataLength = 0;
        if (dataTag >= 0x70 && dataTag <= 0x90)
        {
            dataLength = dataTag - 0x70;
        }
        else if (dataTag >= 0x91 && dataTag <= 0x94)
        {
            const size_t width = size_t{ 1 } << (dataTag - 0x91);
            if (width > size - offset) return false;
            for (size_t index = 0; index < width; ++index)
                dataLength |= static_cast<uint64_t>(bytes[offset++]) << (index * 8);
        }
        else
        {
            return false;
        }

        if (dataLength == 0 || dataLength > RapportOpackMaximumSize ||
            dataLength != size - offset)
            return false;
        innerOpack = bytes + offset;
        innerOpackSize = static_cast<size_t>(dataLength);
        return true;
    }

    inline bool ExtractNativeSidecarStreamEventData(
        const RapportOpackValue& eventBody,
        const uint8_t*& innerOpack,
        size_t& innerOpackSize) noexcept
    {
        innerOpack = nullptr;
        innerOpackSize = 0;
        if (eventBody.Kind != RapportOpackValue::Type::IntegerDictionary)
            return false;

        // SidecarCore performs an integer-key lookup for 0 and validates that
        // the result is NSData. The traced receiver does not require the
        // containing dictionary to have exactly one entry, so ignore unrelated
        // keys while still rejecting duplicate key-0 entries as ambiguous.
        const RapportOpackValue* value = nullptr;
        for (const auto& entry : eventBody.IntegerDictionary)
        {
            if (entry.first != 0) continue;
            if (value) return false;
            value = &entry.second;
        }
        if (!value) return false;
        if (value->Kind != RapportOpackValue::Type::Data || value->Bytes.empty() ||
            value->Bytes.size() > RapportOpackMaximumSize)
            return false;
        innerOpack = value->Bytes.data();
        innerOpackSize = value->Bytes.size();
        return true;
    }

    // Decode the OPACK object carried by SidecarStream's {0: Data} body.
    // The Mac HIDRelay callback casts that object to [Int: Data], dispatches
    // supported case keys, then validates each Data value's leading report
    // tag before constructing its fixed-size HIDReport view. This reproduces
    // that callback-object boundary. DecodeNativeSidecarHidRelayReportsFromRapportEvent
    // additionally verifies the enclosing type-1 `_c` receive path.
    inline HRESULT DecodeNativeSidecarHidRelayReportMap(
        const uint8_t* bytes,
        size_t size,
        std::vector<SidecarHidRelayReportData>& reports)
    {
        reports.clear();
        if (!bytes || size == 0) return E_INVALIDARG;

        RapportOpackValue decoded{};
        RapportOpackValueClearGuard clearDecoded(decoded);
        HRESULT hr = DecodeRapportOpack(bytes, size, decoded);
        if (FAILED(hr)) return hr;
        if (decoded.Kind != RapportOpackValue::Type::IntegerDictionary)
            return S_FALSE;

        for (const auto& entry : decoded.IntegerDictionary)
        {
            // The Mac callback first casts the whole object to [Int: Data].
            // Validate every entry before ignoring unsupported case numbers;
            // otherwise a valid case-4 entry could mask a value that makes
            // the actual Swift cast fail.
            if (entry.first > 0x7fffffffffffffffULL ||
                entry.second.Kind != RapportOpackValue::Type::Data)
            {
                reports.clear();
                return E_INVALIDARG;
            }
            if (entry.first < 4 || entry.first > 7) continue;

            SidecarHidRelayReportData report{};
            hr = ParseSidecarHidRelayReportData(
                static_cast<uint8_t>(entry.first), entry.second.Bytes.data(),
                entry.second.Bytes.size(), report);
            if (FAILED(hr))
            {
                reports.clear();
                return hr;
            }
            reports.push_back(report);
        }
        return reports.empty() ? S_FALSE : S_OK;
    }

    // Decode the Mac SidecarStream callback body in one checked step:
    // { integer 0: Data(OPACK([Int: Data])) }.
    inline HRESULT DecodeNativeSidecarHidRelayReportsFromStreamBody(
        const RapportOpackValue& streamBody,
        std::vector<SidecarHidRelayReportData>& reports)
    {
        reports.clear();
        const uint8_t* reportMapBytes = nullptr;
        size_t reportMapSize = 0;
        if (!ExtractNativeSidecarStreamEventData(
                streamBody, reportMapBytes, reportMapSize))
            return S_FALSE;
        return DecodeNativeSidecarHidRelayReportMap(
            reportMapBytes, reportMapSize, reports);
    }

    // Decode authenticated Rapport event bytes through the receive path
    // statically established on macOS: `_c` is passed unchanged to
    // RPStreamSession's event handler; SidecarStream reads integer key 0 as
    // Data, OPACK-decodes it, then casts the result to [Int: Data].
    inline HRESULT DecodeNativeSidecarHidRelayReportsFromRapportEvent(
        const uint8_t* bytes,
        size_t size,
        std::vector<SidecarHidRelayReportData>& reports)
    {
        reports.clear();
        if (!bytes || size == 0 || size > RapportOpackMaximumSize)
            return E_INVALIDARG;

        RapportOpackValue envelope{};
        RapportOpackValueClearGuard clearEnvelope(envelope);
        HRESULT hr = DecodeRapportOpack(bytes, size, envelope);
        if (FAILED(hr)) return hr;

        RapportEventEnvelope event{};
        hr = ReadRapportEventEnvelope(envelope, event);
        if (FAILED(hr)) return S_FALSE;
        return DecodeNativeSidecarHidRelayReportsFromStreamBody(
            event.Body, reports);
    }

    // Adapter for consumers of an already AEAD-authenticated HIDRelay
    // message. It exposes only reports decoded through the statically traced
    // Rapport-event / SidecarStream callback shape. This is a report handoff,
    // not a report-to-key/pointer/touch mapping; callers must provide a
    // separately verified translator before invoking an input sink.
    template<class ReportConsumer>
    inline HRESULT ConsumeNativeSidecarHidRelayRapportEvent(
        const uint8_t* bytes,
        size_t size,
        ReportConsumer&& consumer)
    {
        std::vector<SidecarHidRelayReportData> reports;
        const HRESULT decodeHr = DecodeNativeSidecarHidRelayReportsFromRapportEvent(
            bytes, size, reports);
        if (decodeHr != S_OK) return decodeHr;

        try
        {
            return consumer(reports);
        }
        catch (...)
        {
            return E_FAIL;
        }
    }

    // Classify authenticated application bytes without retaining the decoded
    // object or exposing any of its values in diagnostics.
    inline NativeHidRelayOpackPayloadKind ClassifyNativeHidRelayOpackPayload(
        const uint8_t* bytes, size_t size)
    {
        if (!bytes || size == 0 || size > RapportOpackMaximumSize)
            return NativeHidRelayOpackPayloadKind::NotOpack;
        RapportOpackValue value{};
        if (FAILED(DecodeRapportOpack(bytes, size, value)))
            return NativeHidRelayOpackPayloadKind::NotOpack;
        switch (value.Kind)
        {
        case RapportOpackValue::Type::Dictionary:
        case RapportOpackValue::Type::IntegerDictionary:
            return NativeHidRelayOpackPayloadKind::Dictionary;
        case RapportOpackValue::Type::Array:
            return NativeHidRelayOpackPayloadKind::Array;
        case RapportOpackValue::Type::Data:
            return NativeHidRelayOpackPayloadKind::Data;
        default:
            return NativeHidRelayOpackPayloadKind::Other;
        }
    }

    // Send one already-decoded type-2 request's response and complete the
    // advertised NCM/TCP handshake while continuing to service the existing
    // authenticated Rapport TCP flow on every bulk-IN transfer.
    template<class Channel, class Session>
    inline NativeHidRelayTcpAcceptReport RunNativeHidRelayTcpAcceptAlongsideRapport(
        Channel& channel,
        Session& rapport,
        const typename Session::PendingRapportRequest& pending,
        NcmIpv6TcpPassiveOpen& listener,
        std::string_view streamName,
        DWORD budgetMs,
        NativeHidRelayStreamStartAcceptance& acceptance,
        std::optional<NcmIpv6TcpDuplexStream>& tcp,
        HidRelayEncryptedTcpStream& encrypted)
    {
        NativeHidRelayTcpAcceptReport report{};
        const auto state = rapport.CurrentState();
        if (!channel.IsOpen() || budgetMs < 1000 || budgetMs > 300000 ||
            (state != Session::State::RapportResponseReceived &&
                state != Session::State::RapportSessionOpen) ||
            listener.CurrentState() != Ipv6TcpPassiveOpen::State::Listening ||
            pending.Envelope.RequestId != "_streamStart")
        {
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        std::vector<uint8_t> output;
        HRESULT hr = PrepareNativeHidRelayStreamStartAcceptance(
            rapport, pending, listener.LocalPort(), output, acceptance);
        if (FAILED(hr) || output.empty())
        {
            report.Win32Error = FAILED(hr) ? HRESULT_CODE(hr) : ERROR_INVALID_DATA;
            return report;
        }
        if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
        {
            report.Status = NativeHidRelayTcpAcceptReport::Result::IoFailure;
            return report;
        }
        rapport.OutputWriteCompleted();
        ++report.OutputNtbCount;
        ULONGLONG lastRapportOutput = GetTickCount64();

        auto flushRapport = [&](std::vector<uint8_t>& pendingOutput) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (!pendingOutput.empty())
                {
                    if (!channel.WriteNtb(pendingOutput.data(), pendingOutput.size(), report.Win32Error))
                    {
                        report.Status = NativeHidRelayTcpAcceptReport::Result::IoFailure;
                        return false;
                    }
                    rapport.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastRapportOutput = GetTickCount64();
                }
                if (rapport.CurrentState() == Session::State::Failed)
                {
                    report.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                if (!rapport.AdvanceAfterWrite(pendingOutput))
                {
                    report.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                if (pendingOutput.empty()) return true;
            }
            report.Win32Error = ERROR_INVALID_STATE;
            return false;
        };

        std::vector<uint8_t> rapportOutput;
        if (!rapport.AdvanceAfterWrite(rapportOutput) || !flushRapport(rapportOutput))
        {
            if (report.Status != NativeHidRelayTcpAcceptReport::Result::IoFailure)
                report.Status = NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
            return report;
        }

        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            if (listener.CurrentState() == Ipv6TcpPassiveOpen::State::Established)
            {
                hr = ActivateNativeHidRelayTcpStream(listener, acceptance,
                    streamName, tcp, encrypted);
                report.Status = SUCCEEDED(hr)
                    ? NativeHidRelayTcpAcceptReport::Result::Accepted
                    : NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
                if (FAILED(hr)) report.Win32Error = HRESULT_CODE(hr);
                return report;
            }
            if (rapport.CurrentState() == Session::State::Failed)
            {
                report.Status = NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }

            if (GetTickCount64() - lastRapportOutput >= 1000)
            {
                std::vector<uint8_t> retransmission;
                if (rapport.PrepareRetransmission(retransmission) && !retransmission.empty())
                {
                    if (!channel.WriteNtb(retransmission.data(), retransmission.size(), report.Win32Error))
                    {
                        report.Status = NativeHidRelayTcpAcceptReport::Result::IoFailure;
                        return report;
                    }
                    rapport.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastRapportOutput = GetTickCount64();
                }
            }

            const DWORD timeoutMs = NativeRapportPollTimeoutMs(GetTickCount64(), deadline);
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeHidRelayTcpAcceptReport::Result::IoFailure;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            std::vector<uint8_t> listenerOutput;
            if (!listener.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, listenerOutput))
            {
                report.Status = NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            if (!listenerOutput.empty())
            {
                if (!channel.WriteNtb(listenerOutput.data(), listenerOutput.size(), report.Win32Error))
                {
                    report.Status = NativeHidRelayTcpAcceptReport::Result::IoFailure;
                    return report;
                }
                if (!listener.OutputWriteCompleted())
                {
                    report.Status = NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_STATE;
                    return report;
                }
                ++report.OutputNtbCount;
            }

            if (!rapport.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, rapportOutput))
            {
                report.Status = NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            ++report.InputTransferCount;
            if (!flushRapport(rapportOutput))
            {
                if (report.Status != NativeHidRelayTcpAcceptReport::Result::IoFailure)
                    report.Status = NativeHidRelayTcpAcceptReport::Result::ProtocolFailure;
                return report;
            }
        }
        report.Status = NativeHidRelayTcpAcceptReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        return report;
    }

    // Keep an accepted encrypted HIDRelay TCP stream and its authenticated
    // Rapport control flow active on one NCM interface. The handler receives
    // each authenticated message synchronously; it owns object decoding and
    // any application response. A failed handler stops the pump.
    template<class Channel, class Session, class MessageHandler>
    inline NativeHidRelayTcpPumpReport RunNativeHidRelayTcpPumpAlongsideRapport(
        Channel& channel,
        Session& rapport,
        NcmIpv6TcpDuplexStream& tcp,
        HidRelayEncryptedTcpStream& encrypted,
        DWORD budgetMs,
        MessageHandler&& messageHandler)
    {
        NativeHidRelayTcpPumpReport report{};
        const auto state = rapport.CurrentState();
        if (!channel.IsOpen() || budgetMs < 500 || budgetMs > 300000 ||
            (state != Session::State::RapportResponseReceived &&
                state != Session::State::RapportSessionOpen) || !encrypted.IsUsable())
        {
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        ULONGLONG lastRapportOutput = GetTickCount64();
        ULONGLONG lastTcpOutput = lastRapportOutput;
        const ULONGLONG deadline = lastRapportOutput + budgetMs;
        auto writeRapport = [&](std::vector<uint8_t>& output) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (!output.empty())
                {
                    if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
                    {
                        report.Status = NativeHidRelayTcpPumpReport::Result::IoFailure;
                        return false;
                    }
                    rapport.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastRapportOutput = GetTickCount64();
                }
                if (rapport.CurrentState() == Session::State::Failed ||
                    !rapport.AdvanceAfterWrite(output))
                {
                    report.Status = NativeHidRelayTcpPumpReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                if (output.empty()) return true;
            }
            report.Status = NativeHidRelayTcpPumpReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            return false;
        };

        while (GetTickCount64() < deadline)
        {
            const ULONGLONG now = GetTickCount64();
            if (now - lastRapportOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (rapport.PrepareRetransmission(retry) && !retry.empty() &&
                    !writeRapport(retry)) return report;
            }
            if (now - lastTcpOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (tcp.PrepareRetransmission(retry) && !retry.empty())
                {
                    if (!channel.WriteNtb(retry.data(), retry.size(), report.Win32Error))
                    {
                        report.Status = NativeHidRelayTcpPumpReport::Result::IoFailure;
                        return report;
                    }
                    tcp.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastTcpOutput = GetTickCount64();
                }
            }

            const DWORD timeoutMs = NativeRapportPollTimeoutMs(GetTickCount64(), deadline);
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeHidRelayTcpPumpReport::Result::IoFailure;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            std::vector<uint8_t> tcpOutput;
            std::vector<HidRelayTcpMessage> messages;
            const bool tcpOk = ReadNativeHidRelayTcpStream(tcp, encrypted,
                read.Bytes.data(), read.Bytes.size(), read.ShortPacket,
                tcpOutput, messages);
            if (!tcpOutput.empty())
            {
                if (!channel.WriteNtb(tcpOutput.data(), tcpOutput.size(), report.Win32Error))
                {
                    report.Status = NativeHidRelayTcpPumpReport::Result::IoFailure;
                    return report;
                }
                tcp.OutputWriteCompleted();
                ++report.OutputNtbCount;
                lastTcpOutput = GetTickCount64();
            }
            if (!tcpOk)
            {
                report.Status = NativeHidRelayTcpPumpReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            ++report.InputTransferCount;
            for (auto& message : messages)
            {
                const size_t payloadBytes = message.Payload.size();
                if (report.EncryptedMessageCount == 0)
                {
                    report.MinAuthenticatedPayloadBytes = payloadBytes;
                    report.MaxAuthenticatedPayloadBytes = payloadBytes;
                }
                else
                {
                    report.MinAuthenticatedPayloadBytes = std::min(
                        report.MinAuthenticatedPayloadBytes, payloadBytes);
                    report.MaxAuthenticatedPayloadBytes = std::max(
                        report.MaxAuthenticatedPayloadBytes, payloadBytes);
                }
                ++report.EncryptedMessageCount;
                report.EncryptedPayloadBytes += payloadBytes;
                switch (ClassifyNativeHidRelayOpackPayload(
                    message.Payload.data(), message.Payload.size()))
                {
                case NativeHidRelayOpackPayloadKind::Dictionary:
                    ++report.OpackPayloadCount;
                    ++report.OpackDictionaryPayloadCount;
                    break;
                case NativeHidRelayOpackPayloadKind::Array:
                    ++report.OpackPayloadCount;
                    ++report.OpackArrayPayloadCount;
                    break;
                case NativeHidRelayOpackPayloadKind::Data:
                    ++report.OpackPayloadCount;
                    ++report.OpackDataPayloadCount;
                    break;
                case NativeHidRelayOpackPayloadKind::Other:
                    ++report.OpackPayloadCount;
                    ++report.OpackOtherPayloadCount;
                    break;
                case NativeHidRelayOpackPayloadKind::NotOpack:
                    break;
                }
                const uint8_t* innerOpack = nullptr;
                size_t innerOpackSize = 0;
                RapportOpackValue decodedEventPayload{};
                RapportOpackValueClearGuard decodedEventPayloadClear(decodedEventPayload);
                RapportEventEnvelope nativeEvent{};
                RapportOpackValueClearGuard nativeEventBodyClear(nativeEvent.Body);
                const bool hasRapportEvent =
                    SUCCEEDED(DecodeRapportOpack(message.Payload.data(),
                        message.Payload.size(), decodedEventPayload)) &&
                    SUCCEEDED(ReadRapportEventEnvelope(decodedEventPayload, nativeEvent));
                bool hasSidecarEventBody = hasRapportEvent &&
                    ExtractNativeSidecarStreamEventData(nativeEvent.Body,
                        innerOpack, innerOpackSize);
                if (!hasSidecarEventBody)
                    hasSidecarEventBody = ExtractNativeSidecarStreamEventData(
                        message.Payload.data(), message.Payload.size(),
                        innerOpack, innerOpackSize);
                if (hasSidecarEventBody)
                {
                    if (hasRapportEvent)
                        ++report.SidecarEventEnvelopeCount;
                    else
                        ++report.SidecarStreamBodyCandidateCount;
                    SidecarHidRelayPenVendorRecord eventPenVendorRecord{};
                    if (SUCCEEDED(ParseSidecarHidRelayPenVendorRecord(
                            innerOpack, innerOpackSize, eventPenVendorRecord)))
                        ++report.SidecarEventPenVendorRecordCandidateCount;
                    const uint8_t innerReportCase =
                        ClassifySidecarHidRelayDirectReportShape(
                            innerOpack, innerOpackSize);
                    if (innerReportCase != 0)
                    {
                        ++report.SidecarEventDirectReportShapeCandidateCount;
                        report.SidecarEventDirectReportCaseMask |=
                            static_cast<uint8_t>(uint8_t{ 1 } << (innerReportCase - 4));
                    }
                    switch (ClassifyNativeHidRelayOpackPayload(innerOpack, innerOpackSize))
                    {
                    case NativeHidRelayOpackPayloadKind::Dictionary:
                        ++report.SidecarInnerOpackPayloadCount;
                        ++report.SidecarInnerOpackDictionaryCount;
                        break;
                    case NativeHidRelayOpackPayloadKind::Array:
                        ++report.SidecarInnerOpackPayloadCount;
                        ++report.SidecarInnerOpackArrayCount;
                        break;
                    case NativeHidRelayOpackPayloadKind::Data:
                        ++report.SidecarInnerOpackPayloadCount;
                        ++report.SidecarInnerOpackDataCount;
                        break;
                    case NativeHidRelayOpackPayloadKind::Other:
                        ++report.SidecarInnerOpackPayloadCount;
                        ++report.SidecarInnerOpackOtherCount;
                        break;
                    case NativeHidRelayOpackPayloadKind::NotOpack:
                        break;
                    }
                    std::vector<SidecarHidRelayReportData> reportMap;
                    const HRESULT reportMapStatus = hasRapportEvent
                        ? DecodeNativeSidecarHidRelayReportsFromRapportEvent(
                            message.Payload.data(), message.Payload.size(), reportMap)
                        : DecodeNativeSidecarHidRelayReportMap(
                            innerOpack, innerOpackSize, reportMap);
                    if (reportMapStatus == S_OK && hasRapportEvent)
                    {
                        ++report.SidecarHidRelayReportMapCount;
                        for (const auto& decodedReport : reportMap)
                        {
                            if (decodedReport.CaseTag == 4)
                                ++report.SidecarHidRelayCase4ReportCount;
                        }
                    }
                    else if (reportMapStatus == S_OK)
                    {
                        ++report.SidecarHidRelayReportMapCandidateCount;
                        for (const auto& decodedReport : reportMap)
                        {
                            if (decodedReport.CaseTag == 4)
                                ++report.SidecarHidRelayCase4ReportCandidateCount;
                        }
                    }
                }
                if (SUCCEEDED(ValidateSidecarHidRequestRecord(
                        message.Payload.data(), message.Payload.size())))
                {
                    ++report.HidRequestRecordCandidateCount;
                    const uint8_t discriminant = MapSidecarHidRequestDiscriminant(
                        message.Payload[0], message.Payload[1]);
                    report.HidRequestRecordDiscriminantMask |=
                        static_cast<uint16_t>(uint16_t(1) << discriminant);
                }
                const uint8_t directReportCase =
                    ClassifySidecarHidRelayDirectReportShape(
                        message.Payload.data(), message.Payload.size());
                if (directReportCase != 0)
                {
                    ++report.DirectHidReportShapeCandidateCount;
                    report.DirectHidReportCaseMask |= static_cast<uint8_t>(
                        uint8_t{ 1 } << (directReportCase - 4));
                }
                SidecarHidRelayPenVendorRecord penVendorRecord{};
                if (SUCCEEDED(ParseSidecarHidRelayPenVendorRecord(
                        message.Payload.data(), message.Payload.size(),
                        penVendorRecord)))
                    ++report.PenVendorRecordCandidateCount;
                if (message.Tag == 0x08) ++report.TransportTag08MessageCount;
                else if (message.Tag == 0x0C) ++report.TransportTag0CMessageCount;
                else ++report.OtherTransportTagMessageCount;

                report.MessageHandlerStatus = DispatchNativeHidRelayTcpMessage(
                    message, messageHandler);
                ++report.MessageHandlerInvocationCount;
                if (StopNativeHidRelayTcpPumpOnHandlerFailure(
                    report.MessageHandlerStatus, encrypted, report)) return report;
            }

            std::vector<uint8_t> rapportOutput;
            if (!rapport.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, rapportOutput))
            {
                report.Status = NativeHidRelayTcpPumpReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            if (!writeRapport(rapportOutput)) return report;
        }
        report.Status = NativeHidRelayTcpPumpReport::Result::WindowElapsed;
        return report;
    }

    // Preserve the diagnostics-only probe API. It intentionally accepts and
    // counts authenticated messages without interpreting their contents.
    template<class Channel, class Session>
    inline NativeHidRelayTcpPumpReport RunNativeHidRelayTcpPumpAlongsideRapport(
        Channel& channel,
        Session& rapport,
        NcmIpv6TcpDuplexStream& tcp,
        HidRelayEncryptedTcpStream& encrypted,
        DWORD budgetMs)
    {
        return RunNativeHidRelayTcpPumpAlongsideRapport(channel, rapport, tcp,
            encrypted, budgetMs, [](const HidRelayTcpMessage&) noexcept
            { return S_OK; });
    }

    struct NativeVideoRtpObserveReport
    {
        enum class Result { WindowElapsed, IoFailure, ProtocolFailure }
            Status = Result::ProtocolFailure;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransferCount = 0;
        size_t OutputNtbCount = 0;
    };

    // Observe reverse-route encrypted video packets while keeping the
    // authenticated Rapport control stream alive. No media payload is kept
    // and no suite-5 operation is attempted without a verified session UUID.
    template<class Channel, class Session>
    inline NativeVideoRtpObserveReport RunNativeVideoRtpObserveAlongsideRapport(
        Channel& channel, Session& rapport, NcmIpv6RtpRouteMonitor& monitor,
        DWORD budgetMs)
    {
        NativeVideoRtpObserveReport report{};
        const auto state = rapport.CurrentState();
        if (!channel.IsOpen() || budgetMs < 500 || budgetMs > 300000 ||
            (state != Session::State::RapportResponseReceived &&
                state != Session::State::RapportSessionOpen))
        {
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        ULONGLONG lastRapportOutput = GetTickCount64();
        const ULONGLONG deadline = lastRapportOutput + budgetMs;
        auto writeRapport = [&](std::vector<uint8_t>& output) -> bool
        {
            for (unsigned step = 0; step < 16; ++step)
            {
                if (!output.empty())
                {
                    if (!channel.WriteNtb(output.data(), output.size(), report.Win32Error))
                    {
                        report.Status = NativeVideoRtpObserveReport::Result::IoFailure;
                        return false;
                    }
                    rapport.OutputWriteCompleted();
                    ++report.OutputNtbCount;
                    lastRapportOutput = GetTickCount64();
                }
                if (rapport.CurrentState() == Session::State::Failed ||
                    !rapport.AdvanceAfterWrite(output))
                {
                    report.Status = NativeVideoRtpObserveReport::Result::ProtocolFailure;
                    report.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                if (output.empty()) return true;
            }
            report.Status = NativeVideoRtpObserveReport::Result::ProtocolFailure;
            report.Win32Error = ERROR_INVALID_STATE;
            return false;
        };

        while (GetTickCount64() < deadline)
        {
            if (GetTickCount64() - lastRapportOutput >= 1000)
            {
                std::vector<uint8_t> retry;
                if (rapport.PrepareRetransmission(retry) && !retry.empty() &&
                    !writeRapport(retry)) return report;
            }

            const DWORD timeoutMs = NativeRapportPollTimeoutMs(GetTickCount64(), deadline);
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, report.Win32Error))
            {
                report.Status = NativeVideoRtpObserveReport::Result::IoFailure;
                return report;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;

            if (FAILED(monitor.FeedUsbTransfer(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket)))
            {
                report.Status = NativeVideoRtpObserveReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            ++report.InputTransferCount;

            std::vector<uint8_t> rapportOutput;
            if (!rapport.ReadCompleted(read.Bytes.data(), read.Bytes.size(),
                    read.ShortPacket, rapportOutput))
            {
                report.Status = NativeVideoRtpObserveReport::Result::ProtocolFailure;
                report.Win32Error = ERROR_INVALID_DATA;
                return report;
            }
            if (!writeRapport(rapportOutput)) return report;
        }
        report.Status = NativeVideoRtpObserveReport::Result::WindowElapsed;
        return report;
    }

    struct NativeUdpNwPathStreamStartAcceptance
    {
        UdpNwPathStreamStartRequest Request{};
        std::array<uint8_t, 32> LocalStreamKey{};
        HRESULT Status = E_UNEXPECTED;

        NativeUdpNwPathStreamStartAcceptance() = default;
        ~NativeUdpNwPathStreamStartAcceptance()
        { SecureZeroMemory(LocalStreamKey.data(), LocalStreamKey.size()); }
        NativeUdpNwPathStreamStartAcceptance(const NativeUdpNwPathStreamStartAcceptance&) = delete;
        NativeUdpNwPathStreamStartAcceptance& operator=(const NativeUdpNwPathStreamStartAcceptance&) = delete;
    };

    // Atomically prepares the responder half of a type-3 stream negotiation:
    // parse the authenticated request, create a fresh random stream key, and
    // queue its encrypted XID-matched Rapport response. On failure the key and
    // output NTB are cleared. The caller still supplies measured local link
    // values and the native session UUID required by the media-session layer.
    template<class Session>
    inline HRESULT PrepareNativeUdpNwPathStreamStartAcceptance(
        Session& session,
        const typename Session::PendingRapportRequest& pending,
        std::string_view localAddress,
        uint16_t localPort,
        const std::optional<std::array<uint8_t, 6>>& localMacAddress,
        std::vector<uint8_t>& outputNtb,
        NativeUdpNwPathStreamStartAcceptance& acceptance)
    {
        acceptance.Status = E_UNEXPECTED;
        acceptance.Request = {};
        SecureZeroMemory(acceptance.LocalStreamKey.data(), acceptance.LocalStreamKey.size());
        outputNtb.clear();
        HRESULT hr = ParseUdpNwPathStreamStartRequest(pending.Envelope, acceptance.Request);
        if (SUCCEEDED(hr))
        {
            const NTSTATUS randomStatus = BCryptGenRandom(nullptr,
                acceptance.LocalStreamKey.data(), static_cast<ULONG>(acceptance.LocalStreamKey.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (randomStatus < 0) hr = HRESULT_FROM_NT(randomStatus);
        }
        if (SUCCEEDED(hr)) hr = QueueNativeUdpNwPathStreamStartResponse(session,
            pending, localAddress, localPort, acceptance.LocalStreamKey,
            localMacAddress, outputNtb);
        if (FAILED(hr))
        {
            acceptance.Request = {};
            SecureZeroMemory(acceptance.LocalStreamKey.data(), acceptance.LocalStreamKey.size());
            outputNtb.clear();
        }
        acceptance.Status = hr;
        return hr;
    }

    struct NativeUdpNwPathStreamStartReport
    {
        NativeRapportRequestReport Request;
        HRESULT ResponseParseResult = E_PENDING;
        UdpNwPathStreamStartResponse Response{};

        bool IsComplete() const noexcept
        {
            return Request.Status == NativeRapportRequestReport::Result::ResponseReceived &&
                SUCCEEDED(ResponseParseResult);
        }
    };

    // Drive the recovered type-3 `_streamStart` request and validate its
    // authenticated, XID-correlated endpoint/key response before exposing it
    // to the media transport setup code.
    template<class Channel, class Session>
    inline NativeUdpNwPathStreamStartReport RunNativeUdpNwPathStreamStart(
        Channel& channel, Session& session,
        const UdpNwPathStreamStart& request, bool bluetoothHighPriority,
        uint8_t frameTag, DWORD budgetMs)
    {
        NativeUdpNwPathStreamStartReport report{};
        RapportOpackValue body;
        HRESULT hr = BuildUdpNwPathStreamStartBody(request, body);
        if (FAILED(hr))
        {
            report.Request.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Request.Win32Error = ERROR_INVALID_PARAMETER;
            report.ResponseParseResult = hr;
            return report;
        }

        report.Request = RunNativeRapportRequest(channel, session,
            "_streamStart", body, bluetoothHighPriority, frameTag, budgetMs);
        if (report.Request.Status != NativeRapportRequestReport::Result::ResponseReceived)
            return report;

        report.ResponseParseResult = ParseCorrelatedUdpNwPathStreamStartResponse(
            session.RapportResponse(), report.Request.Xid, report.Response);
        session.ClearRapportResponseDataField("_streamKey");
        if (FAILED(report.ResponseParseResult))
        {
            report.Request.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Request.Win32Error = ERROR_INVALID_DATA;
            report.Response = {};
            session.Cancel();
        }
        return report;
    }

    // RDLink stream negotiation is a second TCP flow on the same NCM device.
    // Keep the authenticated Companion flow serviced while waiting for its
    // correlated type-3 response.
    template<class Channel, class ExistingSession, class RequestSession>
    inline NativeUdpNwPathStreamStartReport RunNativeUdpNwPathStreamStartAlongside(
        Channel& channel, ExistingSession& existingSession,
        RequestSession& requestSession, const UdpNwPathStreamStart& request,
        bool bluetoothHighPriority, uint8_t frameTag, DWORD budgetMs,
        HANDLE cancelEvent = nullptr)
    {
        NativeUdpNwPathStreamStartReport report{};
        RapportOpackValue body;
        HRESULT hr = BuildUdpNwPathStreamStartBody(request, body);
        if (FAILED(hr))
        {
            report.Request.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Request.Win32Error = ERROR_INVALID_PARAMETER;
            report.ResponseParseResult = hr;
            return report;
        }

        report.Request = RunNativeRapportRequestAlongside(channel,
            existingSession, requestSession, "_streamStart", body,
            bluetoothHighPriority, frameTag, budgetMs, cancelEvent);
        if (report.Request.Status != NativeRapportRequestReport::Result::ResponseReceived)
            return report;

        report.ResponseParseResult = ParseCorrelatedUdpNwPathStreamStartResponse(
            requestSession.RapportResponse(), report.Request.Xid, report.Response);
        requestSession.ClearRapportResponseDataField("_streamKey");
        if (FAILED(report.ResponseParseResult))
        {
            report.Request.Status = NativeRapportRequestReport::Result::ProtocolFailure;
            report.Request.Win32Error = ERROR_INVALID_DATA;
            report.Response = {};
            requestSession.Cancel();
        }
        return report;
    }
}
