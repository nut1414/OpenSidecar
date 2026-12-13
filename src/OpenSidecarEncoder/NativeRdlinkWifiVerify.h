#pragma once

// RDLink Pair-Verify over a plain OS TCP socket (e.g. the iPad's Wi-Fi address and
// RDLink port), decoupled from the config-5 NCM transport. It reuses the exact
// client Pair-Verify driver and crypto used by --rdlink-verify-ncm4
// (CompanionNcmPairVerifyImpl + CompanionPairVerifyClient), swapping only the
// transport: SocketRdlinkRequestLink (byte-stream link) + NativeSocketByteChannel
// (socket send/recv) in place of NcmIpv6Tcp* and the NCM bulk channel.
//
// This DOES NOT start media/RTP (nwClientID is not required for Pair-Verify) and
// performs no Pair-Setup. The caller owns WSAStartup/WSACleanup and loading the
// imported clone credential into rdLinkClient (mirror the --rdlink-verify-ncm4
// credential loading: CompanionCredentialLoader + target.json binding).
//
// Success criterion for a first live run is NOT necessarily CompanionVerified:
// capturing the peer's M2 and the exact M3 rejection (final state + link stage)
// is the data the identity work needs. See
// research/rdlink-pairverify-wifi-transport-feasibility-20261201.md.

#include "CompanionNcmPairVerify.h"
#include "CompanionPairVerify.h"
#include "NativeCompanionPairVerifyPump.h"
#include "NativeRapportSocketSession.h"
#include "NativeSocketByteChannel.h"
#include "NativeCallbackSystemInfoSocketProbe.h"
#include "NativeSidecarRelayDisplaySocketProbe.h"
#include "RapportOpackStreamStart.h"
#include "SocketRdlinkRequestLink.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdint>
#include <string>

namespace OpenSidecar
{
    struct NativeRdlinkWifiVerifyReport
    {
        bool TcpConnected = false;
        bool M1Sent = false;
        DWORD Win32Error = 0;
        NativeCompanionPairVerifyReport::Result PairVerifyStatus =
            NativeCompanionPairVerifyReport::Result::ProtocolFailure;
        const wchar_t* FinalStateLabel = L"empty";
        const wchar_t* LinkStageLabel = L"none";
        bool PeerClosed = false;
        bool RapportErrorPresent = false;
        uint64_t RapportErrorCode = 0;
        unsigned long long OutputCount = 0;
        unsigned long long InputCount = 0;
        // Post-auth phase (after a verified handshake): send the type-3 `_streamStart`
        // display request over the authenticated RDLink flow and capture the iPad's
        // response. This is what drives the Sidecar display negotiation.
        bool PostAuthAttempted = false;
        bool PostAuthStarted = false;       // authenticated Rapport session initialized
        bool StreamStartSent = false;
        const wchar_t* StreamStartStatus = L"not_sent"; // response_received/rejected/timed_out/io_failure/protocol_failure
        DWORD StreamStartHr = 0;
        bool StreamStartAccepted = false;   // iPad returned a type-3 response
        unsigned StreamResponsePort = 0;    // iPad's media UDP port (if accepted)
        bool StreamResponseHasKey = false;  // iPad returned a 32-byte stream key
        unsigned long long PendingRapportEvents = 0;
        NativeCallbackSystemInfoSocketReport SystemInfo;
    };

    namespace Detail
    {
        using RdlinkWifiSession = CompanionNcmPairVerifyImpl<SocketRdlinkRequestLink>;

        inline const wchar_t* RdlinkVerifyStateLabel(RdlinkWifiSession::State state) noexcept
        {
            using State = RdlinkWifiSession::State;
            switch (state)
            {
            case State::Empty: return L"empty";
            case State::TcpHandshake: return L"tcp_handshake";
            case State::WaitingM1: return L"waiting_m1";
            case State::WaitingM2: return L"waiting_m2";
            case State::WaitingM3: return L"waiting_m3";
            case State::WaitingM4: return L"waiting_m4";
            case State::PendingM4Write: return L"pending_m4_write";
            case State::Verified: return L"verified";
            case State::WaitingRapport: return L"waiting_rapport";
            case State::RapportResponseReceived: return L"rapport_response_received";
            case State::RapportSessionOpen: return L"rapport_session_open";
            case State::SendingRapportResponse: return L"sending_rapport_response";
            case State::SendingRapportEvent: return L"sending_rapport_event";
            case State::Failed: return L"failed";
            }
            return L"unknown";
        }

        // Non-blocking connect bounded by connectTimeoutMs. Leaves the socket in
        // blocking mode on success (the pump sets its own per-read timeout).
        inline bool ConnectWithTimeout(SOCKET sock, const sockaddr* addr, int addrLen,
            DWORD connectTimeoutMs, DWORD& win32Error)
        {
            u_long nonBlocking = 1;
            ::ioctlsocket(sock, FIONBIO, &nonBlocking);
            bool connected = false;
            if (::connect(sock, addr, addrLen) == 0)
            {
                connected = true;
            }
            else if (WSAGetLastError() == WSAEWOULDBLOCK)
            {
                fd_set writeable;
                FD_ZERO(&writeable);
                FD_SET(sock, &writeable);
                fd_set failed;
                FD_ZERO(&failed);
                FD_SET(sock, &failed);
                timeval tv{};
                tv.tv_sec = static_cast<long>(connectTimeoutMs / 1000);
                tv.tv_usec = static_cast<long>((connectTimeoutMs % 1000) * 1000);
                const int sel = ::select(0, nullptr, &writeable, &failed, &tv);
                if (sel > 0 && FD_ISSET(sock, &writeable))
                {
                    int soError = 0;
                    int len = sizeof(soError);
                    if (::getsockopt(sock, SOL_SOCKET, SO_ERROR,
                            reinterpret_cast<char*>(&soError), &len) == 0 && soError == 0)
                        connected = true;
                    else
                        win32Error = static_cast<DWORD>(soError);
                }
                else
                {
                    win32Error = (sel == 0) ? static_cast<DWORD>(WSAETIMEDOUT)
                                            : static_cast<DWORD>(WSAGetLastError());
                }
            }
            else
            {
                win32Error = static_cast<DWORD>(WSAGetLastError());
            }
            u_long blocking = 0;
            ::ioctlsocket(sock, FIONBIO, &blocking);
            return connected;
        }
    }

    // Connects to host:port, runs client RDLink Pair-Verify over the socket, and
    // closes the socket. Caller owns WSAStartup/WSACleanup and rdLinkClient's
    // credential state. budgetMs in [5000, 300000].
    inline NativeRdlinkWifiVerifyReport RunNativeRdlinkWifiVerify(
        const char* host, uint16_t port, CompanionPairVerifyClient& rdLinkClient,
        bool createClientIdentityProof, DWORD budgetMs, bool postAuthStreamStart = false,
        DWORD connectTimeoutMs = 5000, bool callbackSystemInfo = false,
        std::string_view localName = {}, bool relayDisplayProbe = false)
    {
        NativeRdlinkWifiVerifyReport report{};
        if (host == nullptr || port == 0 || budgetMs < 5000 || budgetMs > 300000 ||
            (callbackSystemInfo && (postAuthStreamStart || localName.empty() || createClientIdentityProof)) ||
            (relayDisplayProbe && !callbackSystemInfo))
        {
            report.Win32Error = ERROR_INVALID_PARAMETER;
            return report;
        }

        char portText[8] = {};
        _snprintf_s(portText, sizeof(portText), _TRUNCATE, "%u",
            static_cast<unsigned>(port));

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* resolved = nullptr;
        if (::getaddrinfo(host, portText, &hints, &resolved) != 0 || resolved == nullptr)
        {
            report.Win32Error = static_cast<DWORD>(WSAGetLastError());
            return report;
        }

        SOCKET sock = INVALID_SOCKET;
        for (addrinfo* ai = resolved; ai != nullptr; ai = ai->ai_next)
        {
            sock = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (sock == INVALID_SOCKET) continue;
            DWORD connectError = 0;
            if (Detail::ConnectWithTimeout(sock, ai->ai_addr,
                    static_cast<int>(ai->ai_addrlen), connectTimeoutMs, connectError))
            {
                report.TcpConnected = true;
                break;
            }
            report.Win32Error = connectError;
            ::closesocket(sock);
            sock = INVALID_SOCKET;
        }
        ::freeaddrinfo(resolved);
        if (!report.TcpConnected || sock == INVALID_SOCKET)
        {
            return report;
        }

        // Transport: OS socket is the established TCP; drive Pair-Verify over it.
        SocketRdlinkRequestLink link(/*connected*/ true);
        Detail::RdlinkWifiSession session(rdLinkClient, link, createClientIdentityProof);
        std::vector<uint8_t> initialOutput;
        if (!session.StartOnEstablishedTcp(initialOutput) || initialOutput.empty())
        {
            report.FinalStateLabel = Detail::RdlinkVerifyStateLabel(session.CurrentState());
            report.LinkStageLabel = session.LastLinkStageLabel();
            session.Cancel();
            ::closesocket(sock);
            return report;
        }
        report.M1Sent = true;

        NativeSocketByteChannel channel(sock);
        using SState = Detail::RdlinkWifiSession::State;
        NativeCompanionPairVerifyReport::Result result =
            NativeCompanionPairVerifyReport::Result::TimedOut;
        DWORD ioError = 0;
        unsigned long long outCount = 0, inCount = 0;
        bool done = false;

        // Socket pump. Unlike the NCM pump, an OS-TCP read yields no app-level ACK
        // to write, so we must advance the driver after EVERY read to let it drain
        // and process the buffered M2/M4. Writes advance repeatedly until no more
        // output (one M1->M3->(verified) client flow), matching the NCM pump shape.
        auto writeAndAdvance = [&](std::vector<uint8_t> pending) -> void
        {
            for (int step = 0; step < 16; ++step)
            {
                if (!pending.empty())
                {
                    if (!channel.WriteNtb(pending.data(), pending.size(), ioError))
                    { result = NativeCompanionPairVerifyReport::Result::IoFailure; session.Cancel(); done = true; return; }
                    session.OutputWriteCompleted();
                    ++outCount;
                }
                if (session.CurrentState() == SState::Verified)
                { result = NativeCompanionPairVerifyReport::Result::CompanionVerified; done = true; return; }
                if (session.CurrentState() == SState::Failed)
                { result = NativeCompanionPairVerifyReport::Result::ProtocolFailure; session.Cancel(); done = true; return; }
                std::vector<uint8_t> next;
                if (!session.AdvanceAfterWrite(next))
                { result = NativeCompanionPairVerifyReport::Result::ProtocolFailure; session.Cancel(); done = true; return; }
                if (session.CurrentState() == SState::Verified)
                { result = NativeCompanionPairVerifyReport::Result::CompanionVerified; done = true; return; }
                if (next.empty()) return;
                pending = std::move(next);
            }
            result = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            session.Cancel();
            done = true;
        };

        writeAndAdvance(std::move(initialOutput)); // send M1, advance
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (!done && GetTickCount64() < deadline)
        {
            const ULONGLONG now = GetTickCount64();
            const DWORD timeoutMs = static_cast<DWORD>((deadline - now) < 250 ? (deadline - now) : 250);
            if (timeoutMs < 10) break;
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(timeoutMs, read, ioError))
            { result = NativeCompanionPairVerifyReport::Result::IoFailure; session.Cancel(); done = true; break; }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            std::vector<uint8_t> tmp;
            if (!session.ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, tmp))
            { result = NativeCompanionPairVerifyReport::Result::ProtocolFailure; session.Cancel(); done = true; break; }
            ++inCount;
            writeAndAdvance({}); // process buffered M2/M4; send M3 if produced
        }
        if (!done) { session.Cancel(); result = NativeCompanionPairVerifyReport::Result::TimedOut; }

        // Post-auth phase: once verified, send the type-3 `_streamStart` display
        // request over the authenticated flow (hand the socket + Pair-Verify session
        // keys to a serial Rapport request session) and capture the iPad's response.
        // The iPad sent nothing unsolicited, so there are no buffered post-M4 bytes;
        // the socket/keys hand off cleanly.
        if (result == NativeCompanionPairVerifyReport::Result::CompanionVerified && callbackSystemInfo)
        {
            report.PostAuthAttempted = true;
            if (relayDisplayProbe)
            {
                NativeSidecarRelayDisplaySocketProbe followup;
                report.SystemInfo = RunNativeCallbackSystemInfoSocketProbe(channel, session, localName,
                    budgetMs, []() { return GetTickCount64(); }, followup);
            }
            else
                report.SystemInfo = RunNativeCallbackSystemInfoSocketProbe(channel, session, localName,
                    budgetMs, []() { return GetTickCount64(); });
            report.PostAuthStarted = report.SystemInfo.OutputPrepared;
        }
        if (result == NativeCompanionPairVerifyReport::Result::CompanionVerified && postAuthStreamStart)
        {
            report.PostAuthAttempted = true;
            NativeRapportSocketSession rapport;
            const HRESULT initHr = rapport.Initialize(sock,
                session.ClientSendKey().data(), session.ClientReceiveKey().data());
            if (SUCCEEDED(initHr))
            {
                report.PostAuthStarted = true;
                UdpNwPathStreamStart req{};
                req.StreamId = "AVCVideoStream"; // evidence-backed display stream id
                req.StreamFlags = 3;
                req.TrafficFlags = 2;
                req.LocalPort = 50000; // proposed local media UDP port (probe)
                RapportOpackValue body;
                if (SUCCEEDED(BuildUdpNwPathStreamStartBody(req, body)))
                {
                    report.StreamStartSent = true;
                    const DWORD rb = budgetMs < 5000 ? 5000 : budgetMs;
                    const NativeRapportSocketRequestReport rr =
                        rapport.Request("_streamStart", body, false, rb);
                    report.StreamStartHr = static_cast<DWORD>(rr.Error);
                    report.PendingRapportEvents = rapport.PendingEventCount();
                    switch (rr.Status)
                    {
                    case NativeRapportSocketRequestReport::Result::ResponseReceived:
                    {
                        report.StreamStartStatus = L"response_received";
                        report.StreamStartAccepted = true;
                        UdpNwPathStreamStartResponse resp;
                        if (SUCCEEDED(ParseCorrelatedUdpNwPathStreamStartResponse(
                                rr.Response, rr.Xid, resp)))
                        {
                            report.StreamResponsePort = resp.Port;
                            for (auto b : resp.StreamKey) if (b != 0) { report.StreamResponseHasKey = true; break; }
                        }
                        break;
                    }
                    case NativeRapportSocketRequestReport::Result::TimedOut:
                        report.StreamStartStatus = L"timed_out"; break;
                    case NativeRapportSocketRequestReport::Result::IoFailure:
                        report.StreamStartStatus = L"io_failure"; break;
                    case NativeRapportSocketRequestReport::Result::ProtocolFailure:
                    default:
                        report.StreamStartStatus = (rr.Error == E_ACCESSDENIED) ? L"rejected" : L"protocol_failure";
                        break;
                    }
                }
            }
        }

        report.PairVerifyStatus = result;
        report.Win32Error = ioError;
        report.OutputCount = outCount;
        report.InputCount = inCount;
        report.FinalStateLabel = Detail::RdlinkVerifyStateLabel(session.CurrentState());
        report.LinkStageLabel = session.LastLinkStageLabel();
        report.PeerClosed = session.LinkPeerClosed();
        report.RapportErrorPresent = session.RapportErrorCodePresent();
        report.RapportErrorCode = session.RapportErrorCode();

        ::closesocket(sock);
        return report;
    }
}
