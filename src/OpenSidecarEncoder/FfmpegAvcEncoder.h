#pragma once

#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include <cstdint>
#include <chrono>
#include <deque>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <string>
#include <thread>
#include <vector>

namespace OpenSidecar
{
    // Resolve the capture monitor selected by OPENSIDECAR_AVC_MONITOR
    // ("auto" = OpenSidecar virtual display, "primary", or a device-name /
    // DeviceID substring). Returns true when a non-primary monitor matched.
    bool ResolveSelectedMonitorRect(int& x, int& y, UINT& width, UINT& height);

    // Live desktop -> H.264 via an external ffmpeg/libx264 process.
    //
    // The Microsoft H.264 MFT's output is rejected by the iPad's hardware
    // decoder (kVTVideoDecoderBadDataErr) even when every SPS/PPS field matches
    // the reference stream, while a libx264 stream through the same RTP/SRTP
    // path renders. This class therefore captures the primary desktop with GDI
    // and pipes raw BGRA frames into ffmpeg, which returns an Annex-B H.264
    // stream with AUD-delimited access units. The probe then hands those access
    // units to the existing packetizer/SRTP/NCM pipeline.
    class FfmpegAvcEncoder
    {
    public:
        struct AccessUnit
        {
            std::vector<uint8_t> Data;
            uint32_t Sequence = 0;
            std::chrono::steady_clock::time_point ReadyAt{};
        };

        FfmpegAvcEncoder() = default;
        ~FfmpegAvcEncoder();
        FfmpegAvcEncoder(const FfmpegAvcEncoder&) = delete;
        FfmpegAvcEncoder& operator=(const FfmpegAvcEncoder&) = delete;

        // SrcWidth/SrcHeight is the desktop capture size; OutWidth/OutHeight the
        // negotiated Sidecar stream size (ffmpeg scales between them).
        HRESULT Begin(
            UINT SrcWidth, UINT SrcHeight,
            UINT OutWidth, UINT OutHeight,
            UINT Fps, UINT Bitrate, UINT KeyFrameSpacing,
            const wchar_t* FfmpegPath,
            bool SyntheticSource = false, bool TryGpu = true);
        bool GpuCapture() const noexcept { return m_GpuCapture; }
        void End();

        // Grabs the primary desktop and writes one BGRA frame to the encoder.
        HRESULT CaptureAndSubmit();
        unsigned long long TakePipeWriteUs() noexcept { return m_PipeWriteUs.exchange(0); }
        // Returns every complete access unit produced since the last call.
        size_t Drain(std::vector<AccessUnit>& AccessUnits,
            std::chrono::milliseconds wait = std::chrono::milliseconds::zero());
        // True when the encoder process is still running.
        bool Running() const { return m_Process != nullptr && m_Running; }
        const std::string& OutputTail() const { return m_OutputTail; }
        // Capture region diagnostics (primary screen or the selected virtual
        // display), reported by the probe.
        int CaptureX() const noexcept { return m_CaptureX; }
        int CaptureY() const noexcept { return m_CaptureY; }
        UINT CaptureWidth() const noexcept { return m_CaptureWidth; }
        UINT CaptureHeight() const noexcept { return m_CaptureHeight; }

    private:
        void ReaderLoop();
        void CloseHandles();
        HRESULT InitDesktopDuplication();

        HANDLE m_Process = nullptr;
        HANDLE m_CaptureJob = nullptr;
        bool m_GpuCapture = false;
        HANDLE m_Stdin = nullptr;
        HANDLE m_Stdout = nullptr;
        HANDLE m_Stderr = nullptr;
        std::atomic<bool> m_Running{false};
        std::atomic<unsigned long long> m_PipeWriteUs{0};
        bool m_Synthetic = false;
        std::thread m_Reader;
        std::mutex m_Mutex;
        std::condition_variable m_OutputReady;
        std::vector<uint8_t> m_Pending;
        std::deque<AccessUnit> m_Ready;
        bool m_StableDesktop = false;
        std::vector<uint8_t> m_LastDesktop;
        std::deque<bool> m_UnchangedInputs;
        std::vector<uint8_t> m_LastIntraPicture;
        uint32_t m_AccessUnitSequence = 0;
        std::string m_OutputTail;

        HDC m_ScreenDc = nullptr;
        HDC m_MemoryDc = nullptr;
        HBITMAP m_Bitmap = nullptr;
        BITMAPINFO m_BitmapInfo{};
        std::vector<uint8_t> m_Bgra;
        // Capture region: the primary screen by default, or the dedicated
        // OpenSidecar virtual display when present/selected.
        int m_CaptureX = 0;
        int m_CaptureY = 0;
        UINT m_CaptureWidth = 0;
        UINT m_CaptureHeight = 0;
        void ResolveCaptureRect();
        UINT m_SrcWidth = 0;
        UINT m_SrcHeight = 0;
        // DXGI Desktop Duplication (preferred: it reads the composed desktop
        // frame the user actually sees, and is far faster than GDI BitBlt).
        Microsoft::WRL::ComPtr<ID3D11Device> m_D3dDevice;
        Microsoft::WRL::ComPtr<ID3D11DeviceContext> m_D3dContext;
        Microsoft::WRL::ComPtr<IDXGIOutputDuplication> m_Duplication;
        Microsoft::WRL::ComPtr<ID3D11Texture2D> m_Staging;
        bool m_UseDuplication = false;
        // Capture path: the desktop is stretched straight into an
        // output-sized DIB, so the encoder never has to scale and the
        // pipe carries exactly one stream frame per iteration.
        UINT m_OutWidth = 0;
        UINT m_OutHeight = 0;
        // Capture path: the composed frame is written to ffmpeg at this size.
        // By default it equals the stream size; OPENSIDECAR_AVC_PIPE_SOURCE=1
        // writes the monitor's native size and lets ffmpeg scale, which halves
        // the pipe payload (the dominant per-frame cost).
        UINT m_DibWidth = 0;
        UINT m_DibHeight = 0;
        bool m_PipeSource = false;
        // 0 = stretch, 1 = fit (letterbox), 2 = crop (fill).
        int m_FitMode = 1;
        // Diagnostic: OPENSIDECAR_AVC_DUMP_FRAME persists the composed frame
        // at capture indices 0/60/180 so the capture path can be compared
        // offline with what the receiver displays. Operator-local BMPs.
        bool m_DumpFrames = false;
        uint64_t m_CaptureIndex = 0;
        std::vector<uint8_t> m_LastMotionSample;
        HBITMAP m_Dib = nullptr;
        void* m_DibBits = nullptr;
        UINT m_DuplicateWidth = 0;
        UINT m_DuplicateHeight = 0;
        uint64_t m_DuplicateFrames = 0;
        // On-screen FPS HUD (drawn into the composed frame the iPad receives).
        HFONT m_HudFont = nullptr;
        std::chrono::steady_clock::time_point m_FpsWindowStart{};
        UINT m_FpsFrames = 0;
        double m_LastFps = 0.0;
        uint8_t m_PreviousLuma[64 * 48]{};
        unsigned m_ChangedPeak = 0;
        unsigned m_BrightnessPeak = 0;
        unsigned m_PreviousSum = 0;
        unsigned m_SampleFrames = 0;
        double m_CopyTimeMs = 0;
    };
}
