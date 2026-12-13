#include "GlassRenderer.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <dwmapi.h>

namespace sidecar::ui {
namespace {
using Clock = std::chrono::steady_clock;
constexpr wchar_t kClass[] = L"OpenSidecarMotionWindow";

BOOL CALLBACK FindDisplay(HMONITOR monitor, HDC, LPRECT, LPARAM param) {
    MONITORINFOEXW info{};
    info.cbSize = sizeof(info);
    if (!GetMonitorInfoW(monitor, &info)) return TRUE;
    DISPLAY_DEVICEW dev{};
    dev.cb = sizeof(dev);
    for (DWORD i = 0; EnumDisplayDevicesW(nullptr, i, &dev, 0); ++i) {
        if (_wcsicmp(dev.DeviceName, info.szDevice)) continue;
        DISPLAY_DEVICEW panel{};
        panel.cb = sizeof(panel);
        if (wcsstr(dev.DeviceString, L"OpenSidecar") ||
            (EnumDisplayDevicesW(dev.DeviceName, 0, &panel, 0) &&
             wcsstr(panel.DeviceID, L"OSC0001"))) {
            *reinterpret_cast<RECT*>(param) = info.rcMonitor;
            return FALSE;
        }
    }
    return TRUE;
}

struct Motion {
    GlassRenderer renderer;
    RECT restored{};
    bool full = false, paused = false;
    Clock::time_point last = Clock::now(), sample = last;
    double seconds = 0, rate = 0;
    unsigned draws = 0;
    LONG width = 0, height = 0;

    void Toggle(HWND window) {
        RECT rect = restored;
        if (!full) {
            GetWindowRect(window, &restored);
            MONITORINFO info{};
            info.cbSize = sizeof(info);
            GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &info);
            rect = info.rcMonitor;
        }
        full = !full;
        SetWindowLongPtrW(window, GWL_STYLE, (full ? WS_POPUP : WS_OVERLAPPEDWINDOW) | WS_VISIBLE);
        SetWindowPos(window, HWND_TOP, rect.left, rect.top, rect.right - rect.left,
            rect.bottom - rect.top, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    }

    bool Draw(HWND window) {
        RECT client{};
        GetClientRect(window, &client);
        if (width != client.right || height != client.bottom) {
            width = client.right;
            height = client.bottom;
            if (!renderer.Resize(width, height, 1)) return false;
        }
        if (!renderer.BeginFrame(1)) return false;
        const auto now = Clock::now();
        if (!paused) seconds += std::chrono::duration<double>(now - last).count();
        last = now;
        const double interval = std::chrono::duration<double>(now - sample).count();
        if (interval >= 1) {
            rate = draws / interval;
            sample = now;
            draws = 0;
        }
        const float w = static_cast<float>(width), h = static_cast<float>(height);
        const float u = (std::min)(w / 1000, h / 700);
        const auto mint = MakeColor(0x6CE7BE), white = MakeColor(0xF5FAFC);
        const auto muted = MakeColor(0x9EBDCB);
        renderer.Clear(MakeColor(0x0C1B29));
        auto label = [&](const wchar_t* text, float y, float size, D2D1_COLOR_F color) {
            renderer.Text(text, size * u, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                {0, y * h - size * u, w, size * u * 2}, color, TextHAlign::Center);
        };
        wchar_t text[128]{};
        const auto tick = static_cast<unsigned long long>(seconds * 60);
        swprintf_s(text, L"OPENSIDECAR    /    MOTION TEST      +%02llu", tick % 60);
        label(text, .09f, 18, mint);
        swprintf_s(text, L"%06llu", tick);
        label(text, .235f, 112, white);
        swprintf_s(text, L"60 Hz timeline     /     %.1f draws per second", rate);
        label(paused ? L"Paused" : text, .36f, 19, muted);
        for (int i = 0; i < 60; ++i) {
            const float dx = w * .88f / 60;
            renderer.FillRect({.06f*w + i*dx, .425f*h, dx*.82f, 19*u},
                i == static_cast<int>(tick % 60) ? mint : MakeColor(i%10 ? 0x254154 : 0x58788A));
        }
        for (int lane = 0; lane < 2; ++lane) {
            const float y = h * (.56f + lane * .13f);
            renderer.DrawLine(w*.06f, y, w*.94f, y, MakeColor(0x294558), 2*u);
            const double cycle = std::fmod(seconds * (lane ? 1.6 : .5), 2.);
            const float x = w * (.06f + .88f * static_cast<float>(1 - std::abs(cycle - 1)));
            renderer.FillEllipse(x, y, 22*u, 22*u, lane ? MakeColor(0xFFAF62) : mint);
            renderer.FillEllipse(x, y, 7*u, 7*u, MakeColor(0x0C1B29));
        }
        label(L"Static detail   Aa Bb 0123456789   | | | | | | | |   Move the pointer here", .81f, 16, white);
        label(L"Space   Pause / resume      F11   Fullscreen      Esc   Close", .925f, 17, muted);
        if (!renderer.EndFrame()) return false;
        ++draws;
        return true;
    }
};

LRESULT CALLBACK MotionProc(HWND window, UINT msg, WPARAM key, LPARAM data) {
    auto* test = reinterpret_cast<Motion*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* create = reinterpret_cast<CREATESTRUCTW*>(data);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
    }
    if (test && msg == WM_KEYDOWN && !(data & (1L << 30))) {
        if (key == VK_ESCAPE) DestroyWindow(window);
        if (key == VK_F11) test->Toggle(window);
        if (key == VK_SPACE) {
            test->paused = !test->paused;
            test->sample = test->last = Clock::now();
            test->draws = 0;
        }
        return 0;
    }
    if (msg == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcW(window, msg, key, data);
}
} // namespace

// Separate message loop so presentation cannot block the control panel.
int RunMotionTest(HINSTANCE instance) {
    if (HWND existing = FindWindowW(kClass, nullptr)) {
        ShowWindow(existing, SW_RESTORE);
        SetForegroundWindow(existing);
        return 0;
    }
    WNDCLASSW cls{};
    cls.lpfnWndProc = MotionProc;
    cls.hInstance = instance;
    cls.lpszClassName = kClass;
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (!RegisterClassW(&cls)) return 1;
    Motion test;
    RECT target{};
    EnumDisplayMonitors(nullptr, nullptr, FindDisplay, reinterpret_cast<LPARAM>(&target));
    HWND window = CreateWindowExW(WS_EX_NOREDIRECTIONBITMAP, kClass, L"OpenSidecar Motion Test",
        WS_OVERLAPPEDWINDOW, IsRectEmpty(&target) ? CW_USEDEFAULT : target.left + 20,
        target.top + 20, 960, 680, nullptr, nullptr, instance, &test);
    if (!window || !test.renderer.Initialize(window)) return 1;
    if (!IsRectEmpty(&target)) test.Toggle(window);
    ShowWindow(window, SW_SHOW);
    MSG msg{};
    for (;;) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return 0;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (IsIconic(window)) {
            WaitMessage();
            continue;
        }
        if (!test.Draw(window)) {
            if (!test.renderer.Recreate()) return 1;
            test.width = 0;
        }
        if (test.paused) MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);
        else if (FAILED(DwmFlush())) Sleep(16);
    }
}
} // namespace sidecar::ui
