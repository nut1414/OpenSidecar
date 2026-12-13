#pragma once

//
// Frame consumers receive every frame IddCx hands to the swap-chain processor, as the D3D11 texture that Windows
// rendered the virtual monitor's desktop into. They are called on the swap-chain thread before the driver reports
// IddCxSwapChainFinishedProcessingFrame, so they must return quickly and must not keep the texture past OnFrame.
//
// A future encoder consumer would issue a GPU CopyResource from the texture into its own texture pool on the same
// ID3D11Device (OnSwapChainStart) and feed that pool to Media Foundation through an IMFDXGIDeviceManager, keeping
// the whole path on the GPU. The diagnostic consumer below reads only metadata and never copies pixels.
//

#include <windows.h>
#include <d3d11_2.h>

namespace OpenSidecar
{
    struct FrameInfo
    {
        UINT64 PresentationFrameNumber; // From IddCx metadata; consecutive presents differ by 1
        UINT64 PresentDisplayQpcTime;   // QPC time the OS intends the frame to be displayed
        UINT64 AcquireQpcTime;          // QPC time the driver acquired the buffer
        UINT DirtyRectCount;
        UINT MoveRegionCount;
        UINT Width;
        UINT Height;
        DXGI_FORMAT Format;
    };

    class IFrameConsumer
    {
    public:
        virtual ~IFrameConsumer() = default;

        virtual void OnSwapChainStart(_In_ ID3D11Device* Device, LUID RenderAdapter) = 0;
        virtual void OnFrame(_In_ ID3D11Texture2D* Texture, const FrameInfo& Info) = 0;
        virtual void OnSwapChainStop() = 0;
    };

    // Proves frame access for GREEN: logs the first frame of every swap chain and a 1 Hz summary (frame number,
    // timestamps, size, format, measured fps, presentation-number gaps).
    class DiagnosticFrameConsumer final : public IFrameConsumer
    {
    public:
        void OnSwapChainStart(_In_ ID3D11Device* Device, LUID RenderAdapter) override;
        void OnFrame(_In_ ID3D11Texture2D* Texture, const FrameInfo& Info) override;
        void OnSwapChainStop() override;

    private:
        void ReportInterval(UINT64 NowQpc, bool Final);

        LARGE_INTEGER m_QpcFrequency = {};
        UINT64 m_StartQpc = 0;
        UINT64 m_IntervalStartQpc = 0;
        UINT64 m_TotalFrames = 0;
        UINT64 m_IntervalFrames = 0;
        UINT64 m_TotalSkipped = 0;       // Sum of gaps in PresentationFrameNumber
        UINT64 m_TotalRepeated = 0;      // Same PresentationFrameNumber again: OS re-presenting an unchanged desktop
        bool m_HaveLast = false;
        FrameInfo m_Last = {};
    };
}
