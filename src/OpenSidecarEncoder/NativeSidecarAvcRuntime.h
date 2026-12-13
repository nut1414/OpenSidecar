#pragma once

#include "NativeSidecarAvcIpcBridge.h"

#include <array>
#include <atomic>
#include <new>
#include <string>
#include <utility>

namespace OpenSidecar
{
    // Owns the production-side media-session lifetime and exposes the UMDF
    // AVC pipe only after the authenticated route and explicitly caller-
    // supplied media UUID have initialized successfully. The UUID type does
    // not certify same-session correlation. Construct on the native session worker; call
    // RunInputBridge there because accepting and pumping the pipe is blocking.
    // The USB writer context must remain alive until RunInputBridge returns
    // and this object is destroyed.
    class NativeSidecarAvcRuntime final
    {
    public:
        NativeSidecarAvcRuntime() noexcept
        {
            m_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_StopEvent) m_StopEventCreateError = GetLastError();
        }
        NativeSidecarAvcRuntime(const NativeSidecarAvcRuntime&) = delete;
        NativeSidecarAvcRuntime& operator=(const NativeSidecarAvcRuntime&) = delete;
        ~NativeSidecarAvcRuntime()
        {
            // The owner must join its media worker before destroying the
            // runtime. That keeps this cancellation event alive through every
            // synchronous pipe operation and the bridge's return path.
            if (m_StopEvent) CloseHandle(m_StopEvent);
        }

        // Call from the session owner before cancelling/joining the worker.
        // The event is owned by this runtime and remains valid until after the
        // bridge call has returned and the worker is joined.
        bool RequestInputBridgeStop() noexcept
        {
            m_StopRequested.store(true, std::memory_order_release);
            return m_StopEvent && SetEvent(m_StopEvent) != FALSE;
        }

        HRESULT InitializeFromAuthenticatedHandoffWithCallerSuppliedSessionId(
            const NativeUdpNwPathStreamStartReport& streamStart,
            const NativeNcmSidecarLinkHandoff& handoff,
            const CallerSuppliedSidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Initialized || m_BridgeRunning) return E_UNEXPECTED;
            if (!m_StopEvent) return StopEventCreationFailure();
            const HRESULT hr = m_MediaSession.InitializeFromAuthenticatedHandoffWithCallerSuppliedSessionId(
                streamStart, handoff, nativeSessionId, packetizer,
                rtpClearPrefixLength, localPort, ncm, initialNtbSequence,
                writer, writerContext);
            if (SUCCEEDED(hr)) m_Initialized = true;
            return hr;
        }

        // Use only when the stream-start was exchanged on the authenticated
        // peer's RDLink session. The caller-supplied UUID type carries no
        // proof that it belongs to that exact session. This overload binds the negotiated
        // route to the measured NCM peer tuple; it never derives the UUID from
        // the stream ID or Companion counters.
        HRESULT InitializeFromAuthenticatedRouteWithCallerSuppliedSessionId(
            const NativeUdpNwPathStreamStartReport& streamStart,
            const CallerSuppliedSidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress,
            const std::array<uint8_t, 6>& authenticatedPeerMac,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Initialized || m_BridgeRunning) return E_UNEXPECTED;
            if (!m_StopEvent) return StopEventCreationFailure();
            if (streamStart.IsComplete() && streamStart.Response.MacAddress &&
                *streamStart.Response.MacAddress != authenticatedPeerMac)
            {
                return E_ACCESSDENIED;
            }
            const HRESULT hr = m_MediaSession.InitializeWithCallerSuppliedSessionId(
                streamStart, nativeSessionId, packetizer, rtpClearPrefixLength,
                localPort, localMac, localAddress, authenticatedPeerMac, ncm,
                initialNtbSequence, writer, writerContext);
            if (SUCCEEDED(hr)) m_Initialized = true;
            return hr;
        }

        // Use after accepting an iPad-originated type-3 request on an
        // authenticated Rapport session. The fresh local key must be the
        // same key already placed in the encrypted response. The caller
        // supplies an explicitly caller-provided media UUID and measured peer
        // tuple; no UUID correlation is inferred from the stream request.
        HRESULT InitializeAsResponderWithCallerSuppliedSessionId(
            const UdpNwPathStreamStartRequest& streamRequest,
            const std::array<uint8_t, 32>& localStreamKey,
            const CallerSuppliedSidecarSessionId& nativeSessionId,
            const H264RtpPacketizerConfig& packetizer,
            size_t rtpClearPrefixLength,
            uint16_t localPort,
            const std::array<uint8_t, 6>& localMac,
            const std::array<uint8_t, 16>& localAddress,
            const std::array<uint8_t, 16>& observedPeerAddress,
            const std::array<uint8_t, 6>& observedPeerMac,
            const NcmNtb16Limits& ncm,
            uint16_t initialNtbSequence,
            NcmNtbWriteCallback writer,
            void* writerContext)
        {
            if (m_Initialized || m_BridgeRunning) return E_UNEXPECTED;
            if (!m_StopEvent) return StopEventCreationFailure();
            const HRESULT hr = m_MediaSession.InitializeAsResponderWithCallerSuppliedSessionId(
                streamRequest, localStreamKey, nativeSessionId, packetizer,
                rtpClearPrefixLength, localPort, localMac, localAddress,
                observedPeerAddress, observedPeerMac, ncm, initialNtbSequence,
                writer, writerContext);
            if (SUCCEEDED(hr)) m_Initialized = true;
            return hr;
        }

        // Blocks until the UMDF pipe closes or an IPC/transport error occurs.
        // The caller should run this on its dedicated media/session worker.
        // To stop it, signal StopEvent and repeatedly cancel that worker's
        // synchronous I/O while joining it; retain the worker HANDLE until
        // this method returns, then close it before destroying this runtime or
        // its USB writer context.
        HRESULT RunInputBridge(
            NativeSidecarAvcIpcPumpStats* finalStats = nullptr,
            std::wstring pipeName = kAvcAccessUnitIpcPipeName)
        {
            if (!m_Initialized || m_BridgeRunning || m_MediaSession.Failed())
                return E_UNEXPECTED;
            if (m_StopRequested.load(std::memory_order_acquire))
                return HRESULT_FROM_WIN32(ERROR_CANCELLED);

            m_BridgeRunning = true;
            HRESULT hr = E_FAIL;
            try
            {
                NativeSidecarAvcIpcBridge bridge(m_MediaSession, std::move(pipeName));
                hr = bridge.Run(finalStats, m_StopEvent);
            }
            catch (const std::bad_alloc&)
            {
                hr = E_OUTOFMEMORY;
            }
            catch (...)
            {
                hr = E_FAIL;
            }
            m_BridgeRunning = false;
            return hr;
        }

        bool IsReady() const noexcept
        {
            return m_Initialized && m_MediaSession.IsReady() && !m_MediaSession.Failed();
        }

        const NativeSidecarAvcNcmSession& MediaSession() const noexcept
        {
            return m_MediaSession;
        }

    private:
        HRESULT StopEventCreationFailure() const noexcept
        {
            return HRESULT_FROM_WIN32(m_StopEventCreateError != ERROR_SUCCESS
                ? m_StopEventCreateError : ERROR_GEN_FAILURE);
        }

        NativeSidecarAvcNcmSession m_MediaSession;
        HANDLE m_StopEvent = nullptr;
        DWORD m_StopEventCreateError = ERROR_SUCCESS;
        std::atomic<bool> m_StopRequested{ false };
        bool m_Initialized = false;
        bool m_BridgeRunning = false;
    };
}
