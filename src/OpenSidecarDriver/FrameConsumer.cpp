#include "FrameConsumer.h"
#include "Log.h"

namespace OpenSidecar
{
    _Use_decl_annotations_
    void DiagnosticFrameConsumer::OnSwapChainStart(ID3D11Device* Device, LUID RenderAdapter)
    {
        UNREFERENCED_PARAMETER(Device);

        QueryPerformanceFrequency(&m_QpcFrequency);
        LARGE_INTEGER Now;
        QueryPerformanceCounter(&Now);

        m_StartQpc = m_IntervalStartQpc = (UINT64)Now.QuadPart;
        m_TotalFrames = m_IntervalFrames = 0;
        m_TotalSkipped = m_TotalRepeated = 0;
        m_HaveLast = false;
        m_Last = {};

        LOG_INFO("FrameConsumerStart", "diagnostic consumer attached, render adapter LUID %08lX:%08lX, QPC frequency %lld",
            RenderAdapter.HighPart, RenderAdapter.LowPart, m_QpcFrequency.QuadPart);
    }

    _Use_decl_annotations_
    void DiagnosticFrameConsumer::OnFrame(ID3D11Texture2D* Texture, const FrameInfo& Info)
    {
        UNREFERENCED_PARAMETER(Texture);

        if (!m_HaveLast)
        {
            LOG_INFO("FirstFrame",
                "frame=%llu presentQpc=%llu acquireQpc=%llu size=%ux%u format=%d dirtyRects=%u moveRegions=%u",
                Info.PresentationFrameNumber, Info.PresentDisplayQpcTime, Info.AcquireQpcTime,
                Info.Width, Info.Height, (int)Info.Format, Info.DirtyRectCount, Info.MoveRegionCount);
        }
        else
        {
            if (Info.PresentationFrameNumber == m_Last.PresentationFrameNumber)
            {
                m_TotalRepeated++;
            }
            else if (Info.PresentationFrameNumber > m_Last.PresentationFrameNumber + 1)
            {
                m_TotalSkipped += Info.PresentationFrameNumber - m_Last.PresentationFrameNumber - 1;
            }

            if (Info.Width != m_Last.Width || Info.Height != m_Last.Height || Info.Format != m_Last.Format)
            {
                LOG_INFO("FrameFormatChange", "frame=%llu size %ux%u -> %ux%u format %d -> %d",
                    Info.PresentationFrameNumber, m_Last.Width, m_Last.Height, Info.Width, Info.Height,
                    (int)m_Last.Format, (int)Info.Format);
            }
        }

        // Per-frame detail is ETW-only and costs nothing unless a verbose session is listening.
#if !defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
        TraceLoggingWrite(g_OpenSidecarProvider, "Frame",
            TraceLoggingLevel(WINEVENT_LEVEL_VERBOSE),
            TraceLoggingUInt64(Info.PresentationFrameNumber, "FrameNumber"),
            TraceLoggingUInt64(Info.PresentDisplayQpcTime, "PresentQpc"),
            TraceLoggingUInt64(Info.AcquireQpcTime, "AcquireQpc"),
            TraceLoggingUInt32(Info.Width, "Width"),
            TraceLoggingUInt32(Info.Height, "Height"),
            TraceLoggingUInt32((UINT32)Info.Format, "DxgiFormat"),
            TraceLoggingUInt32(Info.DirtyRectCount, "DirtyRects"));
#endif

        m_Last = Info;
        m_HaveLast = true;
        m_TotalFrames++;
        m_IntervalFrames++;

        if (m_QpcFrequency.QuadPart > 0 && Info.AcquireQpcTime - m_IntervalStartQpc >= (UINT64)m_QpcFrequency.QuadPart)
        {
            ReportInterval(Info.AcquireQpcTime, false);
        }
    }

    void DiagnosticFrameConsumer::OnSwapChainStop()
    {
        LARGE_INTEGER Now;
        QueryPerformanceCounter(&Now);
        ReportInterval((UINT64)Now.QuadPart, true);
    }

    void DiagnosticFrameConsumer::ReportInterval(UINT64 NowQpc, bool Final)
    {
        const double Frequency = m_QpcFrequency.QuadPart > 0 ? (double)m_QpcFrequency.QuadPart : 1.0;
        const double IntervalSeconds = (double)(NowQpc - m_IntervalStartQpc) / Frequency;
        const double TotalSeconds = (double)(NowQpc - m_StartQpc) / Frequency;
        const double Fps = IntervalSeconds > 0.0 ? (double)m_IntervalFrames / IntervalSeconds : 0.0;

        // fps is printed as an integer with two decimals to avoid floating-point printf in the log path.
        const unsigned FpsCenti = (unsigned)(Fps * 100.0 + 0.5);

        if (m_HaveLast)
        {
            LOG_INFO(Final ? "FrameStatsFinal" : "FrameStats",
                "frame=%llu presentQpc=%llu size=%ux%u format=%d fps=%u.%02u intervalFrames=%llu totalFrames=%llu "
                "skippedPresentNumbers=%llu repeatedPresentNumbers=%llu elapsedMs=%llu",
                m_Last.PresentationFrameNumber, m_Last.PresentDisplayQpcTime, m_Last.Width, m_Last.Height,
                (int)m_Last.Format, FpsCenti / 100, FpsCenti % 100, m_IntervalFrames, m_TotalFrames,
                m_TotalSkipped, m_TotalRepeated, (UINT64)(TotalSeconds * 1000.0));
        }
        else if (Final)
        {
            LOG_INFO("FrameStatsFinal", "no frames were received on this swap chain, elapsedMs=%llu",
                (UINT64)(TotalSeconds * 1000.0));
        }

        m_IntervalStartQpc = NowQpc;
        m_IntervalFrames = 0;
    }
}
