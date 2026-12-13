#include "NativeAvcPreviewWindow.h"

#include <algorithm>
#include <limits>
#include <new>

namespace OpenSidecar
{
    namespace
    {
        constexpr wchar_t PreviewClassName[] = L"OpenSidecar.NativeAvcPreviewWindow";
        constexpr UINT FrameAvailableMessage = WM_APP + 0x351;
        constexpr uint64_t MaximumBgraBytes = 256ull * 1024 * 1024;

        uint8_t ClampByte(int value)
        {
            return static_cast<uint8_t>((std::min)((std::max)(value, 0), 255));
        }

        int DivideRoundNearest(int value)
        {
            return value >= 0 ? (value + 128) / 256 : (value - 128) / 256;
        }
    }

    NativeAvcPreviewWindow::~NativeAvcPreviewWindow()
    {
        Close();
    }

    HRESULT NativeAvcPreviewWindow::Create(HINSTANCE instance, int showCommand)
    {
        if (m_Window.load()) return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
        if (!instance) return E_INVALIDARG;

        WNDCLASSEXW windowClass{};
        windowClass.cbSize = sizeof(windowClass);
        windowClass.style = CS_HREDRAW | CS_VREDRAW;
        windowClass.lpfnWndProc = &NativeAvcPreviewWindow::WindowProc;
        windowClass.hInstance = instance;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hbrBackground = reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
        windowClass.lpszClassName = PreviewClassName;
        if (!RegisterClassExW(&windowClass) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
            return HRESULT_FROM_WIN32(GetLastError());

        m_Window = CreateWindowExW(0, PreviewClassName, L"OpenSidecar AVC Preview",
            WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1280, 800,
            nullptr, nullptr, instance, this);
        const HWND window = m_Window.load();
        if (!window) return HRESULT_FROM_WIN32(GetLastError());
        ShowWindow(window, showCommand);
        UpdateWindow(window);
        return S_OK;
    }

    HRESULT NativeAvcPreviewWindow::ProcessMessages(DWORD waitMs)
    {
        const HWND window = m_Window.load();
        if (!window) return S_FALSE;
        const DWORD wait = MsgWaitForMultipleObjectsEx(0, nullptr, waitMs,
            QS_PAINT | QS_POSTMESSAGE | QS_SENDMESSAGE, MWMO_INPUTAVAILABLE);
        if (wait == WAIT_FAILED) return HRESULT_FROM_WIN32(GetLastError());

        MSG message{};
        while (PeekMessageW(&message, window, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        return m_Window.load() ? S_OK : S_FALSE;
    }

    void NativeAvcPreviewWindow::Close()
    {
        const HWND window = m_Window.load();
        if (window && IsWindow(window)) DestroyWindow(window);
        m_Window.store(nullptr);
        std::lock_guard<std::mutex> lock(m_FrameMutex);
        m_Bgra.clear();
        m_Width = m_Height = 0;
        m_HaveFrame = false;
        m_FrameMessagePending.store(false);
    }

    HRESULT NativeAvcPreviewWindow::PresentNv12(
        const uint8_t* nv12,
        size_t size,
        UINT width,
        UINT height,
        UINT stride,
        LONGLONG timeHns)
    {
        const HWND window = m_Window.load();
        if (!window) return E_UNEXPECTED;
        if (timeHns < 0) return E_INVALIDARG;
        std::vector<uint8_t> bgra;
        const HRESULT hr = ConvertNv12ToBgra(nv12, size, width, height, stride, bgra);
        if (FAILED(hr)) return hr;

        {
            std::lock_guard<std::mutex> lock(m_FrameMutex);
            if (m_Window.load() != window) return E_UNEXPECTED;
            m_Bgra.swap(bgra);
            m_Width = width;
            m_Height = height;
            m_HaveFrame = true;
        }
        bool noMessagePending = false;
        if (!m_FrameMessagePending.compare_exchange_strong(noMessagePending, true))
            return S_OK;
        if (m_Window.load() != window)
        {
            m_FrameMessagePending.store(false);
            return E_UNEXPECTED;
        }
        if (!PostMessageW(window, FrameAvailableMessage, 0, 0))
        {
            const DWORD error = GetLastError();
            m_FrameMessagePending.store(false);
            return HRESULT_FROM_WIN32(error);
        }
        return S_OK;
    }

    Nv12FrameCallback NativeAvcPreviewWindow::FrameCallback()
    {
        return [this](const uint8_t* nv12, size_t size, UINT width, UINT height,
                   UINT stride, LONGLONG timeHns) {
            return PresentNv12(nv12, size, width, height, stride, timeHns);
        };
    }

    HRESULT NativeAvcPreviewWindow::ConvertNv12ToBgra(
        const uint8_t* nv12,
        size_t size,
        UINT width,
        UINT height,
        UINT stride,
        std::vector<uint8_t>& bgra)
    {
        bgra.clear();
        if (!nv12 || width < 2 || height < 2 || (width & 1) || (height & 1) ||
            width > 16384 || height > 16384 || stride < width || stride > 32768)
            return E_INVALIDARG;

        const uint64_t yBytes = static_cast<uint64_t>(stride) * height;
        const uint64_t requiredNv12Bytes = yBytes + yBytes / 2;
        const uint64_t bgraBytes = static_cast<uint64_t>(width) * height * 4;
        if (requiredNv12Bytes > size || bgraBytes > MaximumBgraBytes ||
            bgraBytes > static_cast<uint64_t>((std::numeric_limits<size_t>::max)()))
            return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);

        std::vector<uint8_t> output;
        try { output.resize(static_cast<size_t>(bgraBytes)); }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }

        const bool useBt709 = height >= 720;
        for (UINT y = 0; y < height; ++y)
        {
            const uint8_t* yRow = nv12 + static_cast<size_t>(y) * stride;
            const uint8_t* uvRow = nv12 + yBytes + static_cast<size_t>(y / 2) * stride;
            uint8_t* out = output.data() + static_cast<size_t>(y) * width * 4;
            for (UINT x = 0; x < width; x += 2)
            {
                const int u = static_cast<int>(uvRow[x]) - 128;
                const int v = static_cast<int>(uvRow[x + 1]) - 128;
                for (UINT pixel = 0; pixel < 2; ++pixel)
                {
                    const int luminance = (std::max)(0,
                        static_cast<int>(yRow[x + pixel]) - 16);
                    const int red = useBt709
                        ? DivideRoundNearest(298 * luminance + 459 * v)
                        : DivideRoundNearest(298 * luminance + 409 * v);
                    const int green = useBt709
                        ? DivideRoundNearest(298 * luminance - 55 * u - 136 * v)
                        : DivideRoundNearest(298 * luminance - 100 * u - 208 * v);
                    const int blue = useBt709
                        ? DivideRoundNearest(298 * luminance + 541 * u)
                        : DivideRoundNearest(298 * luminance + 516 * u);
                    const size_t offset = static_cast<size_t>(x + pixel) * 4;
                    out[offset] = ClampByte(blue);
                    out[offset + 1] = ClampByte(green);
                    out[offset + 2] = ClampByte(red);
                    out[offset + 3] = 255;
                }
            }
        }

        bgra.swap(output);
        return S_OK;
    }

    LRESULT CALLBACK NativeAvcPreviewWindow::WindowProc(
        HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        NativeAvcPreviewWindow* self = reinterpret_cast<NativeAvcPreviewWindow*>(
            GetWindowLongPtrW(window, GWLP_USERDATA));
        if (message == WM_NCCREATE)
        {
            const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
            self = static_cast<NativeAvcPreviewWindow*>(create->lpCreateParams);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        }
        if (self && message == WM_NCCREATE) self->m_Window.store(window);
        return self ? self->HandleMessage(window, message, wParam, lParam)
                    : DefWindowProcW(window, message, wParam, lParam);
    }

    LRESULT NativeAvcPreviewWindow::HandleMessage(
        HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        switch (message)
        {
        case FrameAvailableMessage:
            m_FrameMessagePending.store(false);
            if (window) InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_PAINT:
            Paint();
            return 0;
        case WM_CLOSE:
            DestroyWindow(window);
            return 0;
        case WM_NCDESTROY:
            SetWindowLongPtrW(window, GWLP_USERDATA, 0);
            m_Window.store(nullptr);
            return DefWindowProcW(window, message, wParam, lParam);
        default:
            return DefWindowProcW(window, message, wParam, lParam);
        }
    }

    void NativeAvcPreviewWindow::Paint()
    {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(m_Window.load(), &paint);
        RECT client{};
        GetClientRect(m_Window.load(), &client);
        FillRect(dc, &client, reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));

        std::lock_guard<std::mutex> lock(m_FrameMutex);
        if (m_HaveFrame && m_Width && m_Height)
        {
            const LONG clientWidth = client.right - client.left;
            const LONG clientHeight = client.bottom - client.top;
            const double scale = (std::min)(
                static_cast<double>(clientWidth) / m_Width,
                static_cast<double>(clientHeight) / m_Height);
            const LONG drawWidth = static_cast<LONG>(m_Width * scale);
            const LONG drawHeight = static_cast<LONG>(m_Height * scale);
            const LONG left = (clientWidth - drawWidth) / 2;
            const LONG top = (clientHeight - drawHeight) / 2;

            BITMAPINFO info{};
            info.bmiHeader.biSize = sizeof(info.bmiHeader);
            info.bmiHeader.biWidth = static_cast<LONG>(m_Width);
            info.bmiHeader.biHeight = -static_cast<LONG>(m_Height);
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            StretchDIBits(dc, left, top, drawWidth, drawHeight,
                0, 0, m_Width, m_Height, m_Bgra.data(), &info,
                DIB_RGB_COLORS, SRCCOPY);
        }
        EndPaint(m_Window.load(), &paint);
    }
}
