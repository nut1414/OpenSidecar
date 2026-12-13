#pragma once

#include "LiveAvcDecoder.h"
#include "NcmIpv6AvcRtpReceiver.h"
#include <memory>

namespace OpenSidecar
{
    struct NativeSidecarAvcPlaybackStats
    {
        uint64_t AccessUnitsReceived = 0;
        uint64_t FramesDecoded = 0;
        uint64_t UsbReadTimeouts = 0;
    };

    // Synchronous owner-thread bridge from an already-open USB NCM channel
    // through encrypted Sidecar AVC RTP reception to Media Foundation NV12.
    // The caller must initialize COM on this thread and own the USB session.
    class NativeSidecarAvcPlayback final
    {
    public:
        NativeSidecarAvcPlayback() = default;
        ~NativeSidecarAvcPlayback() { (void)End(); }
        NativeSidecarAvcPlayback(const NativeSidecarAvcPlayback&) = delete;
        NativeSidecarAvcPlayback& operator=(const NativeSidecarAvcPlayback&) = delete;

        HRESULT Begin(
            const NcmIpv6AvcRtpReceiverConfig& ReceiverConfig,
            const uint8_t* StreamKey,
            size_t StreamKeySize,
            const SidecarSessionId& SessionId,
            const LiveAvcDecoderConfig& DecoderConfig,
            Nv12FrameCallback OnFrame);

        // Reads one bounded USB completion. S_FALSE is an ordinary read timeout.
        HRESULT PumpOne(NcmBulkChannel& Channel, DWORD TimeoutMs);
        HRESULT End();

        const NativeSidecarAvcPlaybackStats& Stats() const noexcept { return m_Stats; }
        const wchar_t* DecoderName() const noexcept { return m_Decoder.DecoderName(); }

    private:
        HRESULT Decode(const std::vector<NcmIpv6AvcAccessUnit>& AccessUnits);

        std::unique_ptr<NcmIpv6AvcRtpReceiver> m_Receiver;
        LiveAvcDecoder m_Decoder;
        NativeSidecarAvcPlaybackStats m_Stats{};
        bool m_HaveFirstRtpTimestamp = false;
        uint32_t m_FirstRtpTimestamp = 0;
        bool m_Active = false;
    };
}
