#pragma once
#include "NativeNcmEstablishedSessionPump.h"
#include "NativeSidecarRelayDisplaySocketProbe.h"

namespace OpenSidecar
{
    // Both connections remain on the same USB channel. A correlated response
    // is protocol progress, never proof that ContinuityDisplay launched.
    // Keep both flows serviced for the bounded observation budget, including
    // peer-initiated stream requests arriving after the _systemInfo response.
    template<bool EnableRelay = false, class Channel, class RdLinkSession, class CompanionSession,
        class RequestHandler = NativeNcmEstablishedSessionNoRequestHandler>
    NativeNcmEstablishedSessionPumpReport RunNativeCallbackSystemInfoProbe(
        Channel& channel, RdLinkSession& rdlink, CompanionSession& companion,
        std::string_view localName, DWORD budgetMs,
        NativeCallbackSystemInfoSocketReport* relayReport = nullptr,
        const SidecarDisplayInit* displayInit = nullptr,
        std::string_view idsDeviceId = {},
        RequestHandler requestHandler = {},
        const std::atomic<bool>* mediaReadyStop = nullptr,
        uint64_t startWidthOverride = 0,
        uint64_t startHeightOverride = 0,
        uint64_t startScaleOverride = 0,
        const SidecarSessionId* requestedSessionUuid = nullptr)
    {
        std::atomic<bool> stop{ false };
        NativeSidecarRelayDisplaySocketProbe relay(displayInit, 0x08, requestedSessionUuid);
        if (relayReport)
        {
            *relayReport = {};
            relayReport->StartWidthOverride = startWidthOverride;
            relayReport->StartHeightOverride = startHeightOverride;
            relayReport->StartScaleOverride = startScaleOverride;
        }
        return RunNativeNcmEstablishedSessionPumpWithInitialOutput(
            channel, rdlink, companion, stop, budgetMs,
            std::move(requestHandler),
            NativeNcmEstablishedSessionNoEventHandler{},
            [&](auto& requested, auto&) -> HRESULT
            {
                (void)requested;
                if constexpr (!EnableRelay) return S_FALSE;
                else
                {
                if (!relayReport) return S_FALSE;
                auto& state = *relayReport;
                if (requested.CurrentState() == RdLinkSession::State::RapportResponseReceived)
                    state.ResponseReceived = true;
                state.PeerClosed = requested.LinkPeerClosed();
                state.PeerErrorPresent = requested.RapportErrorCodePresent();
                std::vector<uint8_t> output;
                HRESULT hr = relay(requested, state, output, GetTickCount64());
                state.RelayHr = hr;
                state.RelayPhase = static_cast<uint8_t>(relay.CurrentPhase());
                if (FAILED(hr)) return hr;
                for (unsigned step = 0; !output.empty() && step < 16; ++step)
                {
                    DWORD error = ERROR_SUCCESS;
                    if (!channel.WriteNtb(output.data(), output.size(), error))
                    {
                        state.IoError = error ? error : ERROR_WRITE_FAULT;
                        return HRESULT_FROM_WIN32(state.IoError);
                    }
                    ++state.OutputPacketCount;
                    requested.OutputWriteCompleted();
                    output.clear();
                    if (!requested.AdvanceAfterWrite(output)) return E_FAIL;
                }
                if (mediaReadyStop && mediaReadyStop->load() &&
                    state.AvcAnswerCorrelated && state.DisplayStartSent && state.HasMediaSessionId)
                    stop.store(true);
                return output.empty() ? S_OK : E_FAIL;
                }
            },
            [&](auto& requested, std::vector<uint8_t>& output) -> HRESULT
            {
                if constexpr (EnableRelay)
                {
                    if (!idsDeviceId.empty())
                    {
                        return requested.BeginRdlinkSystemInfo(
                            requested.ExpectedNextRapportXid(), localName, idsDeviceId, output)
                            ? S_OK : E_ACCESSDENIED;
                    }
                }
                return requested.BeginDiagnosticCallbackSystemInfo(
                    requested.ExpectedNextRapportXid(), localName, output)
                    ? S_OK : E_ACCESSDENIED;
            });
    }
}
