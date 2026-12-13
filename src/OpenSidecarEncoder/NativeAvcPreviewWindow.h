#pragma once

#include "LiveAvcDecoder.h"

#include <atomic>
#include <mutex>

namespace OpenSidecar
{
    // CPU-backed preview sink for decoded NV12. Create/ProcessMessages/Close
    // must run on the owning UI thread; PresentNv12 may run on the receive thread.
    // Stop playback before Close/destruction so its callback cannot outlive this sink.
    class NativeAvcPreviewWindow final
    {
    public:
        NativeAvcPreviewWindow() = default;
        ~NativeAvcPreviewWindow();
        NativeAvcPreviewWindow(const NativeAvcPreviewWindow&) = delete;
        NativeAvcPreviewWindow& operator=(const NativeAvcPreviewWindow&) = delete;

        HRESULT Create(HINSTANCE Instance, int ShowCommand);
        HRESULT ProcessMessages(DWORD WaitMs = 16);
        void Close();

        HRESULT PresentNv12(
            const uint8_t* Nv12,
            size_t Size,
            UINT Width,
            UINT Height,
            UINT Stride,
            LONGLONG TimeHns);

        Nv12FrameCallback FrameCallback();
        HWND Window() const noexcept { return m_Window.load(); }

        static HRESULT ConvertNv12ToBgra(
            const uint8_t* Nv12,
            size_t Size,
            UINT Width,
            UINT Height,
            UINT Stride,
            std::vector<uint8_t>& Bgra);

    private:
        static LRESULT CALLBACK WindowProc(HWND Window, UINT Message,
            WPARAM WParam, LPARAM LParam);
        LRESULT HandleMessage(HWND Window, UINT Message, WPARAM WParam, LPARAM LParam);
        void Paint();

        std::atomic<HWND> m_Window{ nullptr };
        std::atomic<bool> m_FrameMessagePending{ false };
        std::mutex m_FrameMutex;
        std::vector<uint8_t> m_Bgra;
        UINT m_Width = 0;
        UINT m_Height = 0;
        bool m_HaveFrame = false;
    };
}
