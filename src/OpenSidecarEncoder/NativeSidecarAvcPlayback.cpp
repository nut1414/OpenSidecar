#include "NativeSidecarAvcPlayback.h"
#include "AvcRtpClock.h"

#include <new>
#include <utility>

namespace OpenSidecar
{
    HRESULT NativeSidecarAvcPlayback::Begin(
        const NcmIpv6AvcRtpReceiverConfig& receiverConfig,
        const uint8_t* streamKey,
        size_t streamKeySize,
        const SidecarSessionId& sessionId,
        const LiveAvcDecoderConfig& decoderConfig,
        Nv12FrameCallback onFrame)
    {
        if (m_Active || !streamKey || streamKeySize == 0 || !onFrame)
            return E_INVALIDARG;

        try { m_Receiver = std::make_unique<NcmIpv6AvcRtpReceiver>(receiverConfig); }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }

        HRESULT hr = m_Receiver->InitializeForSidecarSession(
            streamKey, streamKeySize, sessionId);
        if (FAILED(hr))
        {
            m_Receiver.reset();
            return hr;
        }

        hr = m_Decoder.Begin(decoderConfig,
            [this, callback = std::move(onFrame)](
                const uint8_t* nv12, size_t size, UINT width, UINT height,
                UINT stride, LONGLONG timeHns) -> HRESULT {
                const HRESULT callbackHr = callback(
                    nv12, size, width, height, stride, timeHns);
                if (SUCCEEDED(callbackHr)) ++m_Stats.FramesDecoded;
                return callbackHr;
            });
        if (FAILED(hr))
        {
            m_Receiver->Reset();
            m_Receiver.reset();
            return hr;
        }

        m_Stats = {};
        m_HaveFirstRtpTimestamp = false;
        m_FirstRtpTimestamp = 0;
        m_Active = true;
        return S_OK;
    }

    HRESULT NativeSidecarAvcPlayback::Decode(
        const std::vector<NcmIpv6AvcAccessUnit>& accessUnits)
    {
        for (const auto& accessUnit : accessUnits)
        {
            if (accessUnit.AnnexB.empty()) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            if (!m_HaveFirstRtpTimestamp)
            {
                m_FirstRtpTimestamp = accessUnit.RtpTimestamp;
                m_HaveFirstRtpTimestamp = true;
            }
            // RFC 6184 AVC uses a 90 kHz RTP clock. Unsigned subtraction
            // handles timestamp rollover for streams shorter than one wrap.
            LONGLONG timeHns = 0;
            const HRESULT clockHr = ConvertAvcRtpTimestampToHns(
                m_FirstRtpTimestamp, accessUnit.RtpTimestamp, timeHns);
            if (FAILED(clockHr)) return clockHr;

            ++m_Stats.AccessUnitsReceived;
            const HRESULT hr = m_Decoder.DecodeAccessUnit(
                accessUnit.AnnexB.data(), accessUnit.AnnexB.size(),
                timeHns);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }

    HRESULT NativeSidecarAvcPlayback::PumpOne(
        NcmBulkChannel& channel,
        DWORD timeoutMs)
    {
        if (!m_Active || !m_Receiver) return E_UNEXPECTED;
        std::vector<NcmIpv6AvcAccessUnit> accessUnits;
        const HRESULT hr = m_Receiver->ReadAndFeed(channel, timeoutMs, accessUnits);
        if (hr == S_FALSE)
        {
            ++m_Stats.UsbReadTimeouts;
            return S_FALSE;
        }
        if (FAILED(hr)) return hr;
        return Decode(accessUnits);
    }

    HRESULT NativeSidecarAvcPlayback::End()
    {
        if (!m_Active)
        {
            m_Receiver.reset();
            return S_OK;
        }

        const HRESULT hr = m_Decoder.End();
        if (m_Receiver) m_Receiver->Reset();
        m_Receiver.reset();
        m_Active = false;
        return hr;
    }
}
