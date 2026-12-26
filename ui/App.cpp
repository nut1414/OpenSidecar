#include "App.h"

#include "BrandAssets.h"
#include "JsonLineParser.h"

#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <cstdarg>
#include <cstdio>
#include <cwchar>
#include <iterator>
#include <vector>

namespace sidecar::ui {
namespace {

constexpr UINT kTimerIntervalMs = 16;
constexpr float kHoverSeconds = 0.150f;
constexpr DWORD kDwmUseImmersiveDarkMode = 20;
constexpr DWORD kDwmUseImmersiveDarkModeLegacy = 19;
constexpr DWORD kDwmWindowCornerPreference = 33;
constexpr DWORD kDwmBorderColor = 34;
constexpr DWORD kDwmCaptionColor = 35;
constexpr DWORD kDwmTextColor = 36;
constexpr DWORD kDwmSystemBackdropType = 38;
constexpr int kDwmBackdropMainWindow = 2;
constexpr int kDwmBackdropNone = 1;
constexpr int kDwmCornerRound = 2;
constexpr int kDwmCornerDoNotRound = 1;
constexpr COLORREF kDwmColorNone = 0xFFFFFFFE;
constexpr int kWindowCornerRadiusDip = 18;
constexpr float kMiniWidthDip = 340.0f;
constexpr float kMiniHeightDip = 56.0f;

void AppLog(const char* format, ...) {
    static const bool enabled = []() {
        wchar_t value[8] = {};
        return GetEnvironmentVariableW(L"OPENSIDECAR_UI_DEBUG", value, 8) > 0;
    }();
    if (!enabled) {
        return;
    }
    wchar_t tempPath[MAX_PATH] = {};
    const DWORD length = GetTempPathW(MAX_PATH, tempPath);
    if (length == 0 || length >= MAX_PATH) {
        return;
    }
    std::wstring path(tempPath, length);
    path += L"opensidecar-ui-debug.log";
    FILE* file = nullptr;
    if (_wfopen_s(&file, path.c_str(), L"a") != 0 || file == nullptr) {
        return;
    }
    va_list arguments;
    va_start(arguments, format);
    std::vfprintf(file, format, arguments);
    va_end(arguments);
    std::fputc('\n', file);
    std::fclose(file);
}

struct AccentPolicy {
    int accentState;
    int accentFlags;
    int gradientColor;
    int animationId;
};

struct WindowCompositionAttributeData {
    int attribute;
    void* data;
    SIZE_T sizeOfData;
};

using SetWindowCompositionAttributeFn =
    BOOL(WINAPI*)(HWND, WindowCompositionAttributeData*);

SetWindowCompositionAttributeFn GetSetWindowCompositionAttribute() {
    static const auto function = reinterpret_cast<SetWindowCompositionAttributeFn>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowCompositionAttribute"));
    return function;
}

bool ApplyAcrylic(HWND hwnd, bool dark, int tintAlpha = 0) {
    const SetWindowCompositionAttributeFn function = GetSetWindowCompositionAttribute();
    if (function == nullptr) {
        return false;
    }
    AccentPolicy policy{};
    policy.accentState = 4; // ACCENT_ENABLE_ACRYLICBLURBEHIND
    policy.accentFlags = 2;
    const int alpha = tintAlpha > 0 ? tintAlpha : (dark ? 0xB3 : 0xC8);
    const int red = dark ? 0x10 : 0xF2;
    const int green = dark ? 0x10 : 0xF2;
    const int blue = dark ? 0x16 : 0xF5;
    policy.gradientColor =
        (alpha << 24) | (blue << 16) | (green << 8) | red; // AABBGGRR
    WindowCompositionAttributeData data{};
    data.attribute = 19; // WCA_ACCENT_POLICY
    data.data = &policy;
    data.sizeOfData = sizeof(policy);
    return function(hwnd, &data) != FALSE;
}

void DisableAccent(HWND hwnd) {
    const SetWindowCompositionAttributeFn function = GetSetWindowCompositionAttribute();
    if (function == nullptr) {
        return;
    }
    AccentPolicy policy{};
    policy.accentState = 0; // ACCENT_DISABLED
    WindowCompositionAttributeData data{};
    data.attribute = 19;
    data.data = &policy;
    data.sizeOfData = sizeof(policy);
    function(hwnd, &data);
}

bool ApplyMiniBlur(HWND hwnd, float radiusDip, float dpiScale) {
    RECT client{};
    if (!GetClientRect(hwnd, &client) || client.right <= 0 || client.bottom <= 0) {
        return false;
    }
    const int radius = static_cast<int>(
        std::lround(radiusDip * (dpiScale > 0.0f ? dpiScale : 1.0f)));
    HRGN region = CreateRoundRectRgn(
        0, 0, client.right + 1, client.bottom + 1, radius * 2, radius * 2);
    if (region == nullptr) {
        return false;
    }
    DWM_BLURBEHIND blur{};
    blur.dwFlags = DWM_BB_ENABLE | DWM_BB_BLURREGION;
    blur.fEnable = TRUE;
    blur.hRgnBlur = region;
    const HRESULT hr = DwmEnableBlurBehindWindow(hwnd, &blur);
    DeleteObject(region);
    return SUCCEEDED(hr);
}

void DisableMiniBlur(HWND hwnd) {
    DWM_BLURBEHIND blur{};
    blur.dwFlags = DWM_BB_ENABLE;
    blur.fEnable = FALSE;
    DwmEnableBlurBehindWindow(hwnd, &blur);
}

bool GetFileWriteTime(const std::wstring& path, FILETIME* writeTime) {
    if (path.empty() || writeTime == nullptr) {
        return false;
    }
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return false;
    }
    *writeTime = data.ftLastWriteTime;
    return true;
}

double FileTimeAgeSeconds(const FILETIME& fileTime) {
    ULARGE_INTEGER value{};
    value.LowPart = fileTime.dwLowDateTime;
    value.HighPart = fileTime.dwHighDateTime;
    if (value.QuadPart == 0) {
        return 1.0e12;
    }
    FILETIME nowFileTime{};
    GetSystemTimeAsFileTime(&nowFileTime);
    ULARGE_INTEGER now{};
    now.LowPart = nowFileTime.dwLowDateTime;
    now.HighPart = nowFileTime.dwHighDateTime;
    if (now.QuadPart <= value.QuadPart) {
        return 0.0;
    }
    return static_cast<double>(now.QuadPart - value.QuadPart) / 10000000.0;
}

bool IsImmersiveColorMessage(LPARAM lParam) {
    if (lParam == 0) {
        return true;
    }
    const wchar_t* area = reinterpret_cast<const wchar_t*>(lParam);
    return _wcsicmp(area, L"ImmersiveColorSet") == 0 ||
           _wcsicmp(area, L"WindowsThemeElement") == 0 ||
           _wcsicmp(area, L"Environment") == 0;
}

float DpiScaleFromWindow(HWND hwnd) {
    UINT dpi = 96;
    if (hwnd != nullptr) {
        dpi = GetDpiForWindow(hwnd);
        if (dpi == 0) {
            dpi = 96;
        }
    }
    return static_cast<float>(dpi) / 96.0f;
}

} // namespace

App::App() = default;

App::~App() {
    Shutdown();
}

bool App::Initialize(
    HWND hwnd, HINSTANCE instance, std::optional<ThemeMode> themeOverride) {
    hwnd_ = hwnd;
    instance_ = instance;
    themeOverride_ = themeOverride;
    theme_ = themeOverride_.value_or(DetectSystemTheme());
    palette_ = MakePalette(theme_);

    if (!renderer_.Initialize(hwnd_)) {
        AppLog("App: renderer init failed");
        return false;
    }
    compositionMode_ = renderer_.IsComposition();
    AppLog("App: renderer mode=%d", compositionMode_ ? 1 : 0);

    paths_ = OpenSidecarPaths::Resolve();
    settings_ = ProbeSettings::Load(paths_.repoRoot);
    palette_ = MakePalette(theme_, settings_.glass);
    startupEnabled_ = StartsWithWindows();
    tailer_.SetPath(paths_.probeOutputPath);
    hostStats_.SetPath(paths_.probeOutputPath);
    rxStats_.SetPath(paths_.artifactDirectory + L"\\ipad-ostrace-sanitized.log");
    hostStats_.BeginAtEnd();
    rxStats_.BeginAtEnd();
    // Recover configuration only. Old samples must never look live.
    for (const auto& line : ReadRecentLogLines(paths_.probeOutputPath, 100, 65536)) {
        if (line.find("avc_tick") == std::string::npos) stats_.Host(line, 0);
    }
    LoadInitialState();

    UpdateLayout();
    ResizeRenderer();
    ApplyWindowAppearance();
    ApplyRoundedRegion();

    const auto now = std::chrono::steady_clock::now();
    lastFrame_ = now;
    lastLogPoll_ = now;
    lastStatusPoll_ = now;
    lastDeviceRetry_ = now;
    SetTimer(hwnd_, kTimerId, kTimerIntervalMs, nullptr);
    Invalidate();
    return true;
}

void App::Shutdown() {
    if (shuttingDown_) {
        return;
    }
    shuttingDown_ = true;
    if (hwnd_ != nullptr) {
        KillTimer(hwnd_, kTimerId);
    }
    taskController_.Wait();
    renderer_.Shutdown();
    hwnd_ = nullptr;
}

void App::LoadInitialState() {
    model_.SetPreviewLines(ReadRecentLogLines(paths_.probeOutputPath, 3, 65536));

    FILETIME statusWrite{};
    const bool hasStatusFile = GetFileWriteTime(paths_.statusPath, &statusWrite);
    if (hasStatusFile) {
        statusBaseline_ = statusWrite;
        hasStatusBaseline_ = true;
    }

    std::string statusText;
    if (!ReadTextFileUtf8(paths_.statusPath, &statusText)) {
        return;
    }
    JsonObject object;
    if (!JsonObject::Parse(statusText, &object, nullptr)) {
        return;
    }
    std::string finished;
    std::string started;
    int exitCode = 0;
    const bool hasExitCode = object.GetInt("ExitCode", &exitCode);
    if (object.GetString("Finished", &finished) && !finished.empty()) {
        model_.ApplyTaskStatus(true, hasExitCode, exitCode);
        return;
    }
    if (!object.GetString("Started", &started) || started.empty()) {
        return;
    }

    FILETIME logWrite{};
    const bool hasLog = GetFileWriteTime(paths_.probeOutputPath, &logWrite);
    const double statusAge = hasStatusFile ? FileTimeAgeSeconds(statusWrite) : 1.0e12;
    const double logAge = hasLog ? FileTimeAgeSeconds(logWrite) : 1.0e12;
    owned_ = paths_.RunnerActive();
    if (owned_ || (statusAge >= 0.0 && logAge < 4.0)) {
        object.GetString("Phase", &runnerPhase_);
        object.GetInt("Attempt", &attempt_);
        connection_.Suppress();
        model_.SetRunActive(true);
        runActive_ = true;
        tailActive_ = true;
        tailer_.BeginAtEnd();
    }
}

LRESULT CALLBACK App::WindowProc(
    HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        auto* app = static_cast<App*>(create->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
        if (app != nullptr) {
            app->hwnd_ = hwnd;
            app->instance_ = create->hInstance;
        }
    }
    auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (app != nullptr) {
        return app->HandleMessage(message, wParam, lParam);
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

LRESULT App::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        OnPaint();
        return 0;
    case WM_SIZE:
        OnSize();
        return 0;
    case WM_DPICHANGED:
        OnDpiChanged(wParam, lParam);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
        if (miniMode_) {
            info->ptMinTrackSize.x = 1;
            info->ptMinTrackSize.y = 1;
            return 0;
        }
        UINT dpi = GetDpiForWindow(hwnd_);
        if (dpi == 0) {
            dpi = 96;
        }
        const float scale = static_cast<float>(dpi) / 96.0f;
        RECT bounds{
            0,
            0,
            static_cast<LONG>(std::lround(720.0f * scale)),
            static_cast<LONG>(std::lround(520.0f * scale))};
        AdjustWindowRectExForDpi(
            &bounds, static_cast<DWORD>(GetWindowLongPtrW(hwnd_, GWL_STYLE)), FALSE,
            static_cast<DWORD>(GetWindowLongPtrW(hwnd_, GWL_EXSTYLE)), dpi);
        info->ptMinTrackSize.x = bounds.right - bounds.left;
        info->ptMinTrackSize.y = bounds.bottom - bounds.top;
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((wParam & 0xFFF0U) == SC_RESTORE && miniMode_) {
            ExitMiniMode();
            return 0;
        }
        // The caption minimize button becomes the floating mini bar.
        if ((wParam & 0xFFF0U) == SC_MINIMIZE) {
            if (!miniMode_) {
                EnterMiniMode();
            }
            return 0;
        }
        break;
    case WM_SETTINGCHANGE:
        if (IsImmersiveColorMessage(lParam)) {
            OnSettingChange();
        }
        return 0;
    case WM_THEMECHANGED:
    case WM_SYSCOLORCHANGE:
        ApplyTheme();
        return 0;
    case WM_DWMCOMPOSITIONCHANGED:
        ApplyWindowAppearance();
        Invalidate();
        return 0;
    case WM_MOUSEMOVE:
        OnMouseMove(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
        return 0;
    case WM_MOUSEWHEEL:
        OnMouseWheel(GET_WHEEL_DELTA_WPARAM(wParam));
        return 0;
    case WM_MOUSELEAVE:
        OnMouseLeave();
        return 0;
    case WM_LBUTTONDOWN:
        OnLeftButtonDown(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
        return 0;
    case WM_LBUTTONUP:
        OnLeftButtonUp(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
        return 0;
    case WM_KEYDOWN:
        if (OnKeyDown(wParam, (GetKeyState(VK_SHIFT) & 0x8000) != 0)) {
            return 0;
        }
        break;
    case kTaskResultMessage:
        OnTaskResult(
            static_cast<TaskOperation>(wParam), lParam != 0);
        return 0;
    case WM_POWERBROADCAST:
    case WM_DEVICECHANGE:
        nextScan_ = 0;
        break;
    case WM_TIMER:
        if (wParam == kTimerId) {
            OnTimer();
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd_);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd_, kTimerId);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd_, message, wParam, lParam);
}

void App::OnPaint() {
    PAINTSTRUCT paint{};
    BeginPaint(hwnd_, &paint);
    if (renderer_.IsReady() && !deviceLost_) {
        Render();
    }
    EndPaint(hwnd_, &paint);
}

void App::OnSize() {
    if (hwnd_ == nullptr) {
        return;
    }
    UpdateLayout();
    ResizeRenderer();
    ApplyRoundedRegion();
    Invalidate();
}

void App::UpdateLayout() {
    RECT client{};
    GetClientRect(hwnd_, &client);
    dpiScale_ = DpiScaleFromWindow(hwnd_);
    clientWidthPx_ = static_cast<UINT>(std::max<LONG>(1, client.right - client.left));
    clientHeightPx_ = static_cast<UINT>(std::max<LONG>(1, client.bottom - client.top));
    const float widthDip = static_cast<float>(clientWidthPx_) / dpiScale_;
    const float heightDip = static_cast<float>(clientHeightPx_) / dpiScale_;
    layout_ = ComputeLayout(widthDip, heightDip, dpiScale_, settingsOpen_, logsOpen_, inputsOpen_,
                            miniMode_, connectionOpen_, appearanceOpen_);
}

void App::ResizeRenderer() {
    if (!renderer_.IsReady()) {
        return;
    }
    RECT client{};
    GetClientRect(hwnd_, &client);
    clientWidthPx_ = static_cast<UINT>(std::max<LONG>(1, client.right - client.left));
    clientHeightPx_ = static_cast<UINT>(std::max<LONG>(1, client.bottom - client.top));
    dpiScale_ = DpiScaleFromWindow(hwnd_);
    if (!renderer_.Resize(clientWidthPx_, clientHeightPx_, dpiScale_)) {
        if (renderer_.deviceLost()) {
            deviceLost_ = true;
        }
    }
    compositionMode_ = renderer_.IsComposition();
}

void App::OnDpiChanged(WPARAM wParam, LPARAM lParam) {
    const UINT dpi = HIWORD(wParam);
    dpiScale_ = static_cast<float>(dpi != 0 ? dpi : 96) / 96.0f;
    if (miniMode_) {
        ApplyMiniWindowBounds();
        UpdateLayout();
        backdropActive_ = ApplyMiniBlur(hwnd_, layout_.cardRadius, dpiScale_);
        ResizeRenderer();
        ApplyRoundedRegion();
        Invalidate();
        return;
    }
    const auto* suggested = reinterpret_cast<const RECT*>(lParam);
    if (suggested != nullptr) {
        SetWindowPos(
            hwnd_, nullptr, suggested->left, suggested->top,
            suggested->right - suggested->left, suggested->bottom - suggested->top,
            SWP_NOZORDER | SWP_NOACTIVATE);
    }
    UpdateLayout();
    ResizeRenderer();
    ApplyRoundedRegion();
    Invalidate();
}

void App::OnSettingChange() {
    ApplyTheme();
}

void App::ApplyTheme() {
    theme_ = themeOverride_.value_or(DetectSystemTheme());
    palette_ = MakePalette(theme_, settings_.glass);
    ApplyWindowAppearance();
    Invalidate();
}

void App::ApplyWindowAppearance() {
    if (hwnd_ == nullptr) {
        return;
    }
    const BOOL darkMode = theme_ == ThemeMode::Dark ? TRUE : FALSE;
    if (FAILED(DwmSetWindowAttribute(
            hwnd_, kDwmUseImmersiveDarkMode, &darkMode, sizeof(darkMode)))) {
        DwmSetWindowAttribute(
            hwnd_, kDwmUseImmersiveDarkModeLegacy, &darkMode, sizeof(darkMode));
    }

    const int corner = miniMode_ ? kDwmCornerDoNotRound : kDwmCornerRound;
    dwmCorners_ =
        SUCCEEDED(DwmSetWindowAttribute(
            hwnd_, kDwmWindowCornerPreference, &corner, sizeof(corner)));

    // Brand the native caption bar where Windows 11 supports per-window colors.
    const COLORREF caption = theme_ == ThemeMode::Dark ? RGB(8, 38, 46)
                                                       : RGB(250, 245, 238);
    const COLORREF captionText = theme_ == ThemeMode::Dark ? RGB(250, 245, 238)
                                                           : RGB(8, 70, 83);
    const COLORREF border = theme_ == ThemeMode::Dark ? RGB(20, 62, 74)
                                                      : RGB(231, 221, 208);
    DwmSetWindowAttribute(hwnd_, kDwmCaptionColor, &caption, sizeof(caption));
    DwmSetWindowAttribute(hwnd_, kDwmTextColor, &captionText, sizeof(captionText));
    const COLORREF windowBorder = miniMode_ ? kDwmColorNone : border;
    DwmSetWindowAttribute(hwnd_, kDwmBorderColor, &windowBorder, sizeof(windowBorder));

    if (miniMode_) {
        MARGINS miniMargins{0, 0, 0, 0};
        DwmExtendFrameIntoClientArea(hwnd_, &miniMargins);
        int noBackdrop = kDwmBackdropNone;
        DwmSetWindowAttribute(hwnd_, kDwmSystemBackdropType, &noBackdrop, sizeof(noBackdrop));
        // Shape the blur to the capsule so no rectangular glass edge appears.
        DisableAccent(hwnd_);
        backdropActive_ = ApplyMiniBlur(hwnd_, layout_.cardRadius, dpiScale_);
        ApplyRoundedRegion();
        return;
    }

    if (!renderer_.IsComposition()) {
        MARGINS margins{0, 0, 0, 0};
        DwmExtendFrameIntoClientArea(hwnd_, &margins);
        DisableAccent(hwnd_);
        DisableMiniBlur(hwnd_);
        backdropActive_ = false;
        ApplyRoundedRegion();
        return;
    }

    DisableAccent(hwnd_);
    DisableMiniBlur(hwnd_);
    MARGINS margins{-1, -1, -1, -1};
    DwmExtendFrameIntoClientArea(hwnd_, &margins);
    int backdrop = kDwmBackdropMainWindow;
    const HRESULT micaResult =
        DwmSetWindowAttribute(hwnd_, kDwmSystemBackdropType, &backdrop, sizeof(backdrop));
    if (SUCCEEDED(micaResult)) {
        backdropActive_ = true;
    } else {
        backdropActive_ = ApplyAcrylic(hwnd_, theme_ == ThemeMode::Dark);
    }
    AppLog(
        "Appearance: dark=%d composition=%d mica=0x%08lX backdrop=%d corners=%d",
        theme_ == ThemeMode::Dark ? 1 : 0, renderer_.IsComposition() ? 1 : 0,
        static_cast<unsigned long>(micaResult), backdropActive_ ? 1 : 0,
        dwmCorners_ ? 1 : 0);
    ApplyRoundedRegion();
}

void App::ApplyRoundedRegion() {
    if (hwnd_ == nullptr) {
        return;
    }
    if (!miniMode_ && (IsZoomed(hwnd_) || IsIconic(hwnd_) || dwmCorners_)) {
        SetWindowRgn(hwnd_, nullptr, TRUE);
        return;
    }
    RECT window{};
    GetWindowRect(hwnd_, &window);
    const int width = window.right - window.left;
    const int height = window.bottom - window.top;
    if (width <= 0 || height <= 0) {
        return;
    }
    const float radiusDip = miniMode_
        ? std::min(layout_.height * 0.5f, 32.0f)
        : static_cast<float>(kWindowCornerRadiusDip);
    const int radius =
        static_cast<int>(std::lround(radiusDip * dpiScale_));
    HRGN region = CreateRoundRectRgn(
        0, 0, width + 1, height + 1, radius * 2, radius * 2);
    if (region == nullptr) {
        return;
    }
    if (!SetWindowRgn(hwnd_, region, TRUE)) {
        DeleteObject(region);
    }
}

void App::EnterMiniMode() {
    if (miniMode_ || hwnd_ == nullptr) {
        return;
    }
    fullPlacement_.length = sizeof(fullPlacement_);
    if (!GetWindowPlacement(hwnd_, &fullPlacement_)) {
        fullPlacement_ = WINDOWPLACEMENT{};
        fullPlacement_.length = sizeof(fullPlacement_);
    }
    fullStyle_ = GetWindowLongPtrW(hwnd_, GWL_STYLE);
    fullExStyle_ = GetWindowLongPtrW(hwnd_, GWL_EXSTYLE);

    settingsOpen_ = false;
    logsOpen_ = false;
    focusVisible_ = false;
    focusAction_ = Action::None;
    pressedAction_ = Action::None;
    hoverAction_ = Action::None;
    miniMode_ = true;

    SetWindowLongPtrW(hwnd_, GWL_STYLE, WS_POPUP | WS_CLIPCHILDREN);
    SetWindowLongPtrW(
        hwnd_, GWL_EXSTYLE, (fullExStyle_ & ~WS_EX_APPWINDOW) | WS_EX_TOPMOST);
    SetWindowPos(
        hwnd_, HWND_TOPMOST, 0, 0, 0, 0,
        SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    ApplyMiniWindowBounds();
    ApplyWindowAppearance();
    UpdateLayout();
    ResizeRenderer();
    ApplyRoundedRegion();
    Invalidate();
}

void App::ExitMiniMode() {
    if (!miniMode_ || hwnd_ == nullptr) {
        return;
    }
    miniMode_ = false;
    SetWindowLongPtrW(hwnd_, GWL_STYLE, fullStyle_);
    SetWindowLongPtrW(hwnd_, GWL_EXSTYLE, fullExStyle_);
    if (fullPlacement_.length == sizeof(fullPlacement_)) {
        if (fullPlacement_.showCmd == SW_SHOWMINIMIZED) {
            fullPlacement_.showCmd = SW_SHOWNORMAL;
        }
        SetWindowPlacement(hwnd_, &fullPlacement_);
    }
    SetWindowPos(
        hwnd_, (fullExStyle_ & WS_EX_TOPMOST) != 0 ? HWND_TOPMOST : HWND_NOTOPMOST,
        0, 0, 0, 0,
        SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    ApplyWindowAppearance();
    UpdateLayout();
    ResizeRenderer();
    ApplyRoundedRegion();
    SetForegroundWindow(hwnd_);
    Invalidate();
}

void App::ApplyMiniWindowBounds() {
    if (hwnd_ == nullptr) {
        return;
    }
    UINT dpi = GetDpiForWindow(hwnd_);
    if (dpi == 0) {
        dpi = 96;
    }
    const float scale = static_cast<float>(dpi) / 96.0f;
    const int width = static_cast<int>(std::lround(kMiniWidthDip * scale));
    const int height = static_cast<int>(std::lround(kMiniHeightDip * scale));

    RECT current{};
    GetWindowRect(hwnd_, &current);
    int x = static_cast<int>(current.right) - width;
    int y = static_cast<int>(current.top);
    MONITORINFO monitorInfo{};
    monitorInfo.cbSize = sizeof(monitorInfo);
    if (GetMonitorInfoW(MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST), &monitorInfo)) {
        const RECT& work = monitorInfo.rcWork;
        const int minX = static_cast<int>(work.left) + 8;
        const int minY = static_cast<int>(work.top) + 8;
        const int maxX = std::max(minX, static_cast<int>(work.right) - width - 8);
        const int maxY = std::max(minY, static_cast<int>(work.bottom) - height - 8);
        x = std::min(std::max(x, minX), maxX);
        y = std::min(std::max(y, minY), maxY);
    }
    SetWindowPos(
        hwnd_, HWND_TOPMOST, x, y, width, height,
        SWP_SHOWWINDOW | SWP_NOACTIVATE);
}

void App::OnTimer() {
    const auto now = std::chrono::steady_clock::now();
    float deltaSeconds =
        std::chrono::duration<float>(now - lastFrame_).count();
    lastFrame_ = now;
    if (deltaSeconds < 0.0f) {
        deltaSeconds = 0.0f;
    }
    if (deltaSeconds > 0.1f) {
        deltaSeconds = 0.1f;
    }
    timeSeconds_ += deltaSeconds;
    UpdateAnimations(deltaSeconds);

    if (now - lastLogPoll_ >= std::chrono::milliseconds(200)) {
        lastLogPoll_ = now;
        const auto ms = GetTickCount64();
        if (ms >= nextScan_) {
            usb_ = ScanUsb(presence_);
            nextScan_ = ms + 1200;
        }
        stats_.Expire(ms);
        for (const auto& line : hostStats_.Poll()) stats_.Host(line, ms);
        if (!stats_.ticks.empty() && !runActive_ && !startPending_ && !stopPending_ &&
            stats_.hostAt == ms) {
            // A probe started in PowerShell while the panel was already open.
            model_.SetRunActive(true);
            runActive_ = tailActive_ = true;
            connection_.Suppress();
            tailer_.BeginAtEnd();
        }
        for (const auto& line : rxStats_.Poll()) stats_.Receiver(line, ms);
        Invalidate();
        if (tailActive_) {
            PollLog();
        } else {
            model_.CommitPoll(now);
        }
    }
    if (logsOpen_ && now - lastLogRefresh_ >= std::chrono::milliseconds(500)) {
        RefreshLog();
        Invalidate();
    }

    if (now - lastStatusPoll_ >= std::chrono::milliseconds(600)) {
        lastStatusPoll_ = now;
        PollTaskStatus();
        if (connection_.ShouldStart(GetTickCount64(), presence_, settings_.autoConnect,
                startPending_ || stopPending_ || runActive_ || owned_ || taskController_.busy())) {
            StartProbe(true);
        }
    }

    if (deviceLost_) {
        RecoverDevice(now);
    }

    if (startPending_ || stopPending_ || model_.runActive()) {
        Invalidate();
    }
}

void App::UpdateAnimations(float deltaSeconds) {
    const float step = std::min(1.0f, deltaSeconds / kHoverSeconds);
    bool changed = false;
    for (int i = 0; i < kActionCount; ++i) {
        const float target = hoverTargets_[static_cast<std::size_t>(i)];
        float& current = hoverAmounts_[static_cast<std::size_t>(i)];
        if (std::fabs(target - current) <= 0.001f) {
            current = target;
            continue;
        }
        if (target > current) {
            current = std::min(target, current + step);
        } else {
            current = std::max(target, current - step);
        }
        changed = true;
    }
    if (changed) {
        Invalidate();
    }
}

void App::Render() {
    StatusSnapshot snapshot = model_.Snapshot();
    const bool sending = !stats_.ticks.empty();
    snapshot.deviceName = usb_ == UsbDevice::Ipad ? L"iPad connected" :
        usb_ == UsbDevice::Apple ? L"Apple USB device" :
        usb_ == UsbDevice::Absent ? L"No iPad detected" : L"USB unavailable";
    snapshot.fpsText = Metric(stats_.rx);
    if (runActive_ && !stopPending_ && runnerPhase_ == "ResumeUnavailable") {
        snapshot.overall = OverallState::Connecting;
        snapshot.stateLabel = L"Session interrupted";
        snapshot.stateDetail = L"Could not resume. Disconnect to end this session.";
    } else if (runActive_ && !stopPending_ && (runnerPhase_ == "WaitingForUsb" ||
            runnerPhase_ == "CheckingUsb" || runnerPhase_ == "Retrying" ||
            runnerPhase_ == "Preparing")) {
        snapshot.overall = OverallState::Connecting;
        const bool waiting = runnerPhase_ == "WaitingForUsb" || runnerPhase_ == "CheckingUsb";
        snapshot.stateLabel = waiting ? L"Waiting" :
            runnerPhase_ == "Retrying" || attempt_ > 1 ? L"Reconnecting" : L"Connecting";
        snapshot.stateDetail = runnerPhase_ == "CheckingUsb" ? L"Checking USB availability" :
            waiting ? L"Plug in the iPad to continue" :
            runnerPhase_ == "Retrying" ? L"Retrying the USB session" : L"Preparing USB";
    } else if (sending && runActive_ && !stopPending_) {
        snapshot.stateLabel = stats_.rx >= 0 ? L"Streaming" : L"Sending";
        snapshot.overall = OverallState::Streaming;
        snapshot.stateDetail = stats_.backend.empty() ? L"USB video" : stats_.backend;
        if (!stats_.resolution.empty()) snapshot.resolutionText = stats_.resolution;
    } else if (runActive_ && !stopPending_ && runnerPhase_ == "Connecting") {
        snapshot.overall = OverallState::Connecting;
        snapshot.stateLabel = attempt_ > 1 ? L"Reconnecting" : L"Connecting";
        snapshot.stateDetail = L"Waiting for iPad video";
    } else if (snapshot.overall == OverallState::Streaming) {
        snapshot.overall = OverallState::Connecting;
        snapshot.stateLabel = L"Waiting";
        snapshot.stateDetail = L"No recent video data";
    } else if (snapshot.overall == OverallState::Idle) {
        snapshot.stateDetail = usb_ == UsbDevice::Ipad ? L"Choose a profile and connect" : L"Connect your iPad via USB";
    }
    if (!renderer_.BeginFrame(dpiScale_)) {
        AppLog("Render: BeginFrame failed");
        deviceLost_ = true;
        return;
    }
    static int renderLogCount = 0;
    if (renderLogCount < 3) {
        AppLog(
            "Render: clientPx=%ux%u dpi=%.2f layout=%.0fx%.0f backdrop=%d",
            clientWidthPx_, clientHeightPx_, dpiScale_, layout_.width, layout_.height,
            backdropActive_ ? 1 : 0);
        ++renderLogCount;
    }
    const bool composition = compositionMode_ && renderer_.IsComposition();
    const bool transparent = composition && (miniMode_ || backdropActive_);
    renderer_.Clear(
        transparent ? D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.0f)
                    : WithAlpha(palette_.windowBase, 1.0f));
    if (!miniMode_) {
        const D2D1_COLOR_F windowFill = transparent
            ? palette_.windowBase
            : WithAlpha(palette_.windowBase, 1.0f);
        renderer_.FillRect({0, 0, layout_.width, layout_.height}, windowFill);
    }

    if (miniMode_) {
        RenderMini(snapshot);
    } else {
        RenderHeader(snapshot);
        RenderHero(snapshot);
        RenderMetrics(snapshot);
        RenderFooter(snapshot);
        if (settingsOpen_) {
            RenderSettings();
        }
        if (logsOpen_) {
            RenderLogs();
        }
    }
    if (!renderer_.EndFrame()) {
        AppLog("Render: EndFrame failed (deviceLost)");
        deviceLost_ = true;
    }
}

void App::DrawCard(const RectF& rect, float radius, bool hero) {
    if (hero) {
        renderer_.FillRoundedGradient(rect, radius, palette_.heroTop, palette_.heroBottom);
        return;
    }
    renderer_.FillRoundedGradient(rect, radius, palette_.cardTop, palette_.cardBottom);
    renderer_.StrokeRoundedRect(rect, radius, palette_.cardBorder, 1.0f);
}

void App::DrawOverlayCard(const RectF& rect, float radius) {
    // Modals sit above the live UI; keep them nearly opaque so the layers do
    // not visually double up, while the main window and mini bar stay glassy.
    const float alpha = settings_.glass == GlassLevel::Solid ? 1.0f : 0.95f;
    renderer_.FillRoundedGradient(
        rect, radius, WithAlpha(palette_.cardTop, alpha),
        WithAlpha(palette_.cardBottom, alpha));
    renderer_.StrokeRoundedRect(rect, radius, palette_.cardBorder, 1.0f);
}

void App::DrawLogo(const RectF& rect) {
    const UINT resource = theme_ == ThemeMode::Dark ? assets::kBrandIconDark
                                                    : assets::kBrandIconColor;
    if (renderer_.DrawImage(resource, rect, 1.0f)) {
        return;
    }
    // Fallback if the embedded brand resource cannot be decoded.
    const auto ink = MakeColor(0xCEFBEC);
    renderer_.FillRoundedRect(rect, 9.0f, palette_.heroTop);
    renderer_.StrokeRoundedRect({rect.x + 6, rect.y + 9, rect.w - 14, rect.h - 18},
                                2.5f, ink, 1.5f);
    const RectF tablet{rect.CenterX(), rect.CenterY() - 2, rect.w * 0.34f, rect.h * 0.32f};
    renderer_.FillRoundedRect(tablet, 2, palette_.heroTop);
    renderer_.StrokeRoundedRect(tablet, 2, ink, 1.5f);
}

void App::RenderHeader(const StatusSnapshot& snapshot) {
    DrawLogo(layout_.logo);
    const float titleSize = layout_.headerHeight < 52.0f ? 21.0f : 23.0f;
    const float openWidth = renderer_.MeasureText(
        L"Open", titleSize, DWRITE_FONT_WEIGHT_BOLD);
    const bool twoTone = openWidth > 0.0f && openWidth + 1.0f < layout_.title.w;
    if (twoTone) {
        RectF openRect = layout_.title;
        openRect.w = openWidth + 1.0f;
        RectF sidecarRect = layout_.title;
        sidecarRect.x += openWidth;
        sidecarRect.w -= openWidth;
        renderer_.Text(
            L"Open", titleSize, DWRITE_FONT_WEIGHT_BOLD, openRect,
            palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
        renderer_.Text(
            L"Sidecar", titleSize, DWRITE_FONT_WEIGHT_BOLD, sidecarRect,
            palette_.accent, TextHAlign::Leading, TextVAlign::Center);
    } else {
        renderer_.Text(
            L"OpenSidecar", titleSize, DWRITE_FONT_WEIGHT_BOLD, layout_.title,
            palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
    }
    renderer_.Text(
        L"USB display control", 11.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.subtitle,
        palette_.textTertiary, TextHAlign::Leading, TextVAlign::Center);

    DrawStatePill(snapshot);
    DrawButton(layout_.miniButton, Action::MiniMode, L"Mini", false, true);

    std::wstring connectLabel = L"Connect";
    bool destructive = false;
    bool primary = true;
    if (startPending_) {
        connectLabel = L"Starting\u2026";
        primary = false;
    } else if (stopPending_) {
        connectLabel = L"Stopping\u2026";
        primary = false;
    } else if (model_.runActive() || snapshot.phase == RunPhase::Stopping) {
        connectLabel = L"Disconnect";
        destructive = true;
        primary = false;
    }
    DrawButton(
        layout_.connectButton, Action::Connect, connectLabel, primary,
        ActionEnabled(Action::Connect), destructive);
}

void App::DrawStatePill(const StatusSnapshot& snapshot) {
    const D2D1_COLOR_F color = StateColor(snapshot.overall);
    renderer_.FillRoundedRect(
        layout_.statePill, layout_.statePill.h * 0.5f, WithAlpha(color, 0.14f));
    renderer_.StrokeRoundedRect(
        layout_.statePill, layout_.statePill.h * 0.5f, WithAlpha(color, 0.38f), 1.0f);
    float dotRadius = 3.2f;
    if (snapshot.overall == OverallState::Starting ||
        snapshot.overall == OverallState::Streaming ||
        snapshot.overall == OverallState::Stopping) {
        dotRadius += 0.7f * (0.5f + 0.5f * std::sin(static_cast<float>(timeSeconds_) * 5.0f));
    }
    renderer_.FillEllipse(
        layout_.statePill.x + 13.0f, layout_.statePill.CenterY(), dotRadius, dotRadius,
        color);
    const RectF textRect{
        layout_.statePill.x + 23.0f,
        layout_.statePill.y,
        layout_.statePill.w - 27.0f,
        layout_.statePill.h};
    renderer_.Text(
        snapshot.stateLabel, layout_.width < 760.0f ? 10.5f : 11.5f,
        DWRITE_FONT_WEIGHT_SEMI_BOLD, textRect, color, TextHAlign::Leading,
        TextVAlign::Center);
}

void App::RenderHero(const StatusSnapshot& snapshot) {
    DrawCard(layout_.hero, 16.0f, true);
    const bool shortHero = layout_.hero.h < 120.0f;
    const bool connected = usb_ == UsbDevice::Ipad;
    if (!layout_.heroArt.IsEmpty()) {
        const RectF& art = layout_.heroArt;
        const float scale = art.w / 123.0f;
        const float x = art.x;
        const float y = art.y;
        const auto outline = connected ? palette_.heroPanelOutline
                                       : WithAlpha(palette_.heroMuted, 0.62f);
        const float stroke = std::max(1.0f, 1.5f * scale);
        const float standStroke = std::max(1.0f, 2.0f * scale);
        renderer_.FillRoundedGradient(
            {x, y, 98.0f * scale, 61.0f * scale}, 5.0f * scale,
            palette_.heroPanelTop, palette_.heroPanelBottom);
        renderer_.StrokeRoundedRect(
            {x, y, 98.0f * scale, 61.0f * scale}, 5.0f * scale, outline, stroke);
        renderer_.DrawLine(
            x + 49.0f * scale, y + 61.0f * scale, x + 49.0f * scale,
            y + 71.0f * scale, outline, standStroke);
        renderer_.DrawLine(
            x + 33.0f * scale, y + 71.0f * scale, x + 65.0f * scale,
            y + 71.0f * scale, outline, standStroke);

        const RectF tablet{
            x + 69.0f * scale, y + 33.0f * scale, 54.0f * scale, 41.0f * scale};
        const RectF tabletScreen{
            tablet.x + 4.0f * scale, tablet.y + 4.0f * scale,
            tablet.w - 8.0f * scale, tablet.h - 8.0f * scale};
        renderer_.FillRoundedGradient(
            tablet, 5.0f * scale, palette_.heroPanelTop, palette_.heroPanelBottom);
        renderer_.StrokeRoundedRect(
            tablet, 5.0f * scale,
            connected ? palette_.heroText : WithAlpha(palette_.heroMuted, 0.62f), stroke);
        if (connected) {
            // The iPad is the "headlight": warm brand coral against the deep teal panel.
            renderer_.FillRoundedGradient(
                tabletScreen, 3.0f * scale, palette_.accent,
                MixColor(palette_.accent, MakeColor(0x000000), 0.18f));
        } else {
            renderer_.FillRoundedRect(
                tabletScreen, 3.0f * scale, WithAlpha(palette_.heroMuted, 0.12f));
            renderer_.DrawLine(
                tabletScreen.x + 5.0f * scale, tabletScreen.Bottom() - 5.0f * scale,
                tabletScreen.Right() - 5.0f * scale, tabletScreen.y + 5.0f * scale,
                WithAlpha(palette_.heroMuted, 0.72f), stroke);
        }
        const D2D1_COLOR_F linkDot = connected ? palette_.success
                                               : WithAlpha(palette_.heroMuted, 0.65f);
        renderer_.FillEllipse(
            x + 118.0f * scale, y + 27.0f * scale, 3.2f * scale, 3.2f * scale,
            linkDot);
    }
    renderer_.Text(
        L"WINDOWS  /  USB", 9.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.heroDeviceLabel,
        palette_.heroMuted, TextHAlign::Leading, TextVAlign::Center);
    renderer_.Text(
        snapshot.deviceName, shortHero ? 19.0f : 23.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
        layout_.heroDevice, palette_.heroText, TextHAlign::Leading, TextVAlign::Center);
    renderer_.Text(
        snapshot.stateLabel, shortHero ? 13.0f : 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
        layout_.heroState, palette_.heroAccent, TextHAlign::Leading,
        TextVAlign::Center);
    if (!layout_.heroTag.IsEmpty()) {
        renderer_.Text(
            snapshot.stateDetail, 10.5f, DWRITE_FONT_WEIGHT_NORMAL, layout_.heroTag,
            palette_.heroMuted, TextHAlign::Leading, TextVAlign::Center);
    }

    renderer_.FillRect(layout_.heroLeftDivider, palette_.heroLine);
    renderer_.FillRect(layout_.heroStatsDivider, palette_.heroLine);

    renderer_.Text(
        L"IPAD RX FPS", 9.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.heroFpsLabel,
        palette_.heroMuted, TextHAlign::Leading, TextVAlign::Center);
    renderer_.Text(
        snapshot.fpsText, shortHero ? 26.0f : 32.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
        layout_.heroFpsValue, palette_.heroText, TextHAlign::Leading,
        TextVAlign::Center);
    renderer_.Text(
        L"RESOLUTION", 9.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
        layout_.heroResolutionLabel, palette_.heroMuted, TextHAlign::Leading,
        TextVAlign::Center);
    renderer_.Text(
        snapshot.resolutionText, shortHero ? 17.0f : 20.0f,
        DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.heroResolutionValue,
        palette_.heroText, TextHAlign::Leading, TextVAlign::Center);
}

void App::RenderMetrics(const StatusSnapshot&) {
    const wchar_t* titles[] = {L"SENDER FPS", L"MAX GAP (MS)", L"IPAD DECODED", L"STALL (MS)"};
    const std::wstring values[] = {Metric(stats_.fps), Metric(stats_.gap),
        Metric(stats_.decoded, L"", 0), Metric(stats_.stall)};
    const std::wstring details[] = {L"Mbps   " + Metric(stats_.mbps),
        L"Skipped   " + Metric(stats_.skips, L"", 0),
        L"Erased   " + Metric(stats_.erased, L"", 0),
        L"Queue   " + Metric(stats_.jitter, L" ms")};
    for (size_t i = 0; i < 4; ++i) {
        const auto card = layout_.metricCards[i];
        DrawCard(card, 12, false);
        const auto dot = layout_.metricDots[i];
        const bool available = i < 2 ? stats_.fps >= 0 : stats_.rx >= 0;
        const bool warn = (i == 1 && stats_.skips > 0) || (i == 2 && stats_.erased > 0)
            || (i == 3 && stats_.stall > 0);
        renderer_.FillEllipse(dot.CenterX(), dot.CenterY(), 3, 3,
            !available ? palette_.cardBorder : warn ? StateColor(OverallState::Error) : palette_.accent);
        renderer_.Text(titles[i], 9.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.metricLabels[i],
            palette_.textSecondary);
        renderer_.Text(values[i], card.h < 82 ? 17.0f : 23.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
            layout_.metricValues[i], available ? palette_.textPrimary : palette_.textTertiary);
        renderer_.Text(details[i], 11, DWRITE_FONT_WEIGHT_NORMAL, layout_.metricDetails[i],
            palette_.textSecondary);
    }
    const wchar_t* labels[4] = {
#if defined(_M_ARM64)
        L"RESOLUTION", L"FRAME RATE", L"BITRATE (MBPS)", L"ENCODER"};
#else
        L"RESOLUTION", L"FRAME RATE", L"BITRATE (MBPS)", L"CAPTURE  /  ENCODER"};
#endif
    for (int i = 0; i < 4; ++i) {
        const std::size_t index = static_cast<std::size_t>(i);
        DrawCard(layout_.controlCards[index], 12.0f, false);
        renderer_.Text(
            labels[i], layout_.compact ? 8.5f : 9.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
            layout_.controlLabels[index], palette_.textTertiary, TextHAlign::Leading,
            TextVAlign::Center);
        renderer_.FillRoundedRect(layout_.controlTracks[index], 9.0f, palette_.segmentTrack);
        renderer_.StrokeRoundedRect(
            layout_.controlTracks[index], 9.0f, palette_.cardBorder, 1.0f);
    }

    DrawSegment(layout_.mainResolutionOptions[0], Action::ResolutionNative, L"Native",
        settings_.resolution == ProbeSettings::Resolution::Native);
    DrawSegment(layout_.mainResolutionOptions[1], Action::Resolution1920, L"1920",
        settings_.resolution == ProbeSettings::Resolution::P1920x1440);
    DrawSegment(layout_.mainResolutionOptions[2], Action::Resolution1440, L"1440",
        settings_.resolution == ProbeSettings::Resolution::P1440x1080);
    DrawSegment(layout_.mainResolutionOptions[3], Action::ResolutionAnswer, L"iPad",
        settings_.resolution == ProbeSettings::Resolution::Answer);

    DrawSegment(layout_.mainFpsOptions[0], Action::Fps30, L"30",
        settings_.fps == 30);
    DrawSegment(layout_.mainFpsOptions[1], Action::Fps50, L"50",
        settings_.fps == 50);
    DrawSegment(layout_.mainFpsOptions[2], Action::Fps60, L"60",
        settings_.fps == 60);

    DrawSegment(layout_.mainBitrateOptions[0], Action::Bitrate8, L"8",
        settings_.bitrateMbps == 8);
    DrawSegment(layout_.mainBitrateOptions[1], Action::Bitrate12, L"12",
        settings_.bitrateMbps == 12);
    DrawSegment(layout_.mainBitrateOptions[2], Action::Bitrate16, L"16",
        settings_.bitrateMbps == 16);
    DrawSegment(layout_.mainBitrateOptions[3], Action::Bitrate20, L"20",
        settings_.bitrateMbps == 20);
    DrawSegment(layout_.mainBitrateOptions[4], Action::Bitrate30, L"30",
        settings_.bitrateMbps == 30);
    DrawSegment(layout_.mainBitrateOptions[5], Action::Bitrate36, L"36",
        settings_.bitrateMbps == 36);
    DrawSegment(layout_.mainBitrateOptions[6], Action::Bitrate40, L"40",
        settings_.bitrateMbps == 40);

#if defined(_M_ARM64)
    DrawSegment(layout_.mainEncoderOptions[0], Action::EncoderFfmpeg, L"CPU",
#else
    DrawSegment(layout_.mainEncoderOptions[0], Action::EncoderFfmpeg, L"GDI",
#endif
        settings_.encoder == ProbeSettings::Encoder::Ffmpeg);
    DrawSegment(layout_.mainEncoderOptions[1], Action::EncoderBuiltin, L"MFT",
        settings_.encoder == ProbeSettings::Encoder::Builtin);
#if !defined(_M_ARM64)
    DrawSegment(layout_.mainEncoderOptions[2], Action::EncoderGpu, L"GPU",
        settings_.encoder == ProbeSettings::Encoder::Gpu);
#endif
}

void App::RenderFooter(const StatusSnapshot& snapshot) {
    DrawCard(layout_.footer, 12.0f, false);

    std::wstring status;
    const auto append = [&status](const wchar_t* label, const std::wstring& value) {
        if (value.empty()) {
            return;
        }
        if (!status.empty()) {
            status += L"   \u00b7   ";
        }
        status += label;
        status += L" ";
        status += value;
    };
    append(L"Next connection", std::to_wstring(settings_.fps) + L" FPS");
    append(L"", std::to_wstring(settings_.bitrateMbps) + L" Mbps");
    if (settings_.autoConnect) append(L"Auto-connect",
        connection_.Suppressed() && !runActive_ && !startPending_ ? L"paused" : L"on");
    if (settings_.fps == 60) append(L"60 FPS", L"experimental");
    if (runActive_) append(L"Decoder errors", std::to_wstring(stats_.errors));
    if (!settingsError_.empty()) status = settingsError_;
    const float dotCenterY = layout_.statusLine.CenterY();
    renderer_.FillEllipse(layout_.statusLine.x + 4.0f, dotCenterY, 3.0f, 3.0f,
        StateColor(snapshot.overall));
    const float statusWidth =
        layout_.statusLine.w > 14.0f ? layout_.statusLine.w - 14.0f : 0.0f;
    const RectF statusText{
        layout_.statusLine.x + 14.0f, layout_.statusLine.y, statusWidth,
        layout_.statusLine.h};
    renderer_.Text(
        status, 10.5f, DWRITE_FONT_WEIGHT_NORMAL, statusText, palette_.textSecondary,
        TextHAlign::Leading, TextVAlign::Center);

    DrawButton(layout_.buttons[0], Action::OpenLogs, L"Logs", false, true);
    DrawButton(layout_.buttons[1], Action::Settings, L"All settings", false, true);
    DrawButton(layout_.buttons[2], Action::MotionTest, L"Motion test", false, true);
}

void App::RenderMini(const StatusSnapshot& snapshot) {
    const float radius = layout_.cardRadius;
    const float miniAlpha = settings_.glass == GlassLevel::Solid ? 0.86f
        : settings_.glass == GlassLevel::Tinted ? 0.62f : 0.45f;
    renderer_.FillRoundedGradient(
        layout_.miniBar, radius, WithAlpha(palette_.cardTop, miniAlpha),
        WithAlpha(palette_.cardBottom, miniAlpha));

    const UINT statusIcon = MiniStatusResource(snapshot);
    if (!renderer_.DrawImage(statusIcon, layout_.miniLogo, 1.0f)) {
        renderer_.FillEllipse(
            layout_.miniLogo.CenterX(), layout_.miniLogo.CenterY(),
            layout_.miniLogo.h * 0.32f, layout_.miniLogo.h * 0.32f,
            StateColor(snapshot.overall));
    }
    renderer_.Text(
        snapshot.stateLabel, 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.miniState,
        palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
    renderer_.Text(
        snapshot.deviceName, 9.5f, DWRITE_FONT_WEIGHT_NORMAL, layout_.miniDetail,
        palette_.textTertiary, TextHAlign::Leading, TextVAlign::Center);

    const bool running = model_.runActive() || snapshot.phase == RunPhase::Stopping;
    const bool primary = !running && !startPending_ && !stopPending_;
    DrawMiniIconButton(
        layout_.miniConnect, Action::Connect, running ? MiniGlyph::Stop : MiniGlyph::Play,
        primary, ActionEnabled(Action::Connect), running || stopPending_);
    DrawMiniIconButton(
        layout_.miniAuto, Action::AutoConnect, MiniGlyph::Bolt, settings_.autoConnect,
        true);
    DrawMiniIconButton(
        layout_.miniSettings, Action::MiniSettings, MiniGlyph::Gear, false, true);
    DrawMiniIconButton(
        layout_.miniClose, Action::CloseWindow, MiniGlyph::Close, false, true, true);
}

void App::RenderInputSettings() {
    for (size_t row = 0; row < std::size(kInputControls); ++row) {
        const auto& option = kInputControls[row];
        const int selected = SelectedInput(settings_.input, row);
        renderer_.Text(row == 0 && selected < 0 ? L"Preset (custom)" : option.name,
            12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.settingsLabels[row],
            palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
        const auto& track = layout_.settingsControls[row];
        renderer_.FillRoundedRect(track, 10.0f, palette_.segmentTrack);
        renderer_.StrokeRoundedRect(track, 10.0f, palette_.cardBorder, 1.0f);
        for (int i = 0; i < option.count; ++i)
            DrawSegment(layout_.inputOptions[row][static_cast<size_t>(i)], InputAction(row, i),
                option.choices[i], selected == i);
    }
}

void App::RenderVideoSettings() {
    const wchar_t* rowLabels[7] = {
        L"Capture / encoder", L"Source", L"Resolution", L"Frame rate",
        L"Bitrate (Mbps)", L"Aspect fit", L"Sidecar bar"};
    for (int i = 0; i < 7; ++i) {
        renderer_.Text(
            rowLabels[i], 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
            layout_.settingsLabels[static_cast<std::size_t>(i)], palette_.textPrimary,
            TextHAlign::Leading, TextVAlign::Center);
        const RectF& control = layout_.settingsControls[static_cast<std::size_t>(i)];
        renderer_.FillRoundedRect(control, 10.0f, palette_.segmentTrack);
        renderer_.StrokeRoundedRect(control, 10.0f, palette_.cardBorder, 1.0f);
    }

#if defined(_M_ARM64)
    DrawSegment(layout_.encoderOptions[0], Action::EncoderFfmpeg, L"Software",
#else
    DrawSegment(layout_.encoderOptions[0], Action::EncoderFfmpeg, L"GDI",
#endif
        settings_.encoder == ProbeSettings::Encoder::Ffmpeg);
    DrawSegment(layout_.encoderOptions[1], Action::EncoderBuiltin, L"MFT",
        settings_.encoder == ProbeSettings::Encoder::Builtin);
#if !defined(_M_ARM64)
    DrawSegment(layout_.encoderOptions[2], Action::EncoderGpu, L"GPU",
        settings_.encoder == ProbeSettings::Encoder::Gpu);
#endif
    DrawSegment(
        layout_.sourceOptions[0], Action::SourceDesktop, L"Desktop",
        settings_.source == ProbeSettings::Source::Desktop);
    DrawSegment(
        layout_.sourceOptions[1], Action::SourceTestsrc, L"Test pattern",
        settings_.source == ProbeSettings::Source::TestPattern);
    DrawSegment(
        layout_.resolutionOptions[0], Action::ResolutionNative, L"Native",
        settings_.resolution == ProbeSettings::Resolution::Native);
    DrawSegment(
        layout_.resolutionOptions[1], Action::Resolution1920, L"1920",
        settings_.resolution == ProbeSettings::Resolution::P1920x1440);
    DrawSegment(
        layout_.resolutionOptions[2], Action::Resolution1440, L"1440",
        settings_.resolution == ProbeSettings::Resolution::P1440x1080);
    DrawSegment(
        layout_.resolutionOptions[3], Action::ResolutionAnswer, L"iPad",
        settings_.resolution == ProbeSettings::Resolution::Answer);
    DrawSegment(layout_.fpsOptions[0], Action::Fps30, L"30",
        settings_.fps == 30);
    DrawSegment(layout_.fpsOptions[1], Action::Fps50, L"50",
        settings_.fps == 50);
    DrawSegment(layout_.fpsOptions[2], Action::Fps60, L"60",
        settings_.fps == 60);
    DrawSegment(layout_.bitrateOptions[0], Action::Bitrate8, L"8",
        settings_.bitrateMbps == 8);
    DrawSegment(layout_.bitrateOptions[1], Action::Bitrate12, L"12",
        settings_.bitrateMbps == 12);
    DrawSegment(layout_.bitrateOptions[2], Action::Bitrate16, L"16",
        settings_.bitrateMbps == 16);
    DrawSegment(layout_.bitrateOptions[3], Action::Bitrate20, L"20",
        settings_.bitrateMbps == 20);
    DrawSegment(layout_.bitrateOptions[4], Action::Bitrate30, L"30",
        settings_.bitrateMbps == 30);
    DrawSegment(layout_.bitrateOptions[5], Action::Bitrate36, L"36",
        settings_.bitrateMbps == 36);
    DrawSegment(layout_.bitrateOptions[6], Action::Bitrate40, L"40",
        settings_.bitrateMbps == 40);
    DrawSegment(
        layout_.fitOptions[0], Action::FitStretch, L"Stretch",
        settings_.fit == ProbeSettings::Fit::Stretch);
    DrawSegment(
        layout_.fitOptions[1], Action::FitFit, L"Fit",
        settings_.fit == ProbeSettings::Fit::Fit);
    DrawSegment(
        layout_.fitOptions[2], Action::FitCrop, L"Crop",
        settings_.fit == ProbeSettings::Fit::Crop);
    DrawSegment(
        layout_.barOptions[0], Action::BarHide, L"Hidden", !settings_.sidecarBar);
    DrawSegment(
        layout_.barOptions[1], Action::BarShow, L"Shown", settings_.sidecarBar);
}

void App::RenderConnectionSettings() {
    const auto toggle = [&](size_t row, const wchar_t* name, bool on,
                            const std::array<RectF, 2>& options, Action offAction, Action onAction) {
        renderer_.Text(name, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.settingsLabels[row],
            palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
        const auto& track = layout_.settingsControls[row];
        renderer_.FillRoundedRect(track, 10.0f, palette_.segmentTrack);
        renderer_.StrokeRoundedRect(track, 10.0f, palette_.cardBorder, 1.0f);
        DrawSegment(options[0], offAction, L"Off", !on);
        DrawSegment(options[1], onAction, L"On", on);
    };
    toggle(0, L"Auto-connect over USB", settings_.autoConnect, layout_.autoOptions,
        Action::AutoOff, Action::AutoOn);
    toggle(1, L"Start with Windows", startupEnabled_, layout_.startupOptions,
        Action::StartupOff, Action::StartupOn);
    const auto line = [&](size_t row, const wchar_t* text, bool heading) {
        auto rect = layout_.settingsLabels[row];
        rect.w = layout_.settingsSubtitle.w;
        if (!heading) { rect.y += 21; rect.h = 24; }
        renderer_.Text(text, heading ? 12.5f : 11.5f,
            heading ? DWRITE_FONT_WEIGHT_SEMI_BOLD : DWRITE_FONT_WEIGHT_NORMAL,
            rect, heading ? palette_.textPrimary : palette_.textSecondary,
            TextHAlign::Leading, TextVAlign::Center);
    };
    line(2, L"At sign-in", true);
    line(2, L"Windows opens the mini bar. Turn on both options to connect as soon as the iPad is ready.", false);
    line(4, L"During a session", true);
    line(4, L"Plug the cable back in to resume. Disconnect pauses Auto until you unplug and reconnect.", false);
    line(6, L"Automatic connections", true);
    line(6, L"Keep the panel open. Auto uses the registered probe task and never prompts for elevation.", false);
}

void App::RenderAppearanceSettings() {
    renderer_.Text(
        L"Window surface", 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.settingsLabels[0],
        palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
    const auto& track = layout_.settingsControls[0];
    renderer_.FillRoundedRect(track, 10.0f, palette_.segmentTrack);
    renderer_.StrokeRoundedRect(track, 10.0f, palette_.cardBorder, 1.0f);
    DrawSegment(layout_.glassOptions[0], Action::SurfaceSolid, L"Solid",
        settings_.glass == GlassLevel::Solid);
    DrawSegment(layout_.glassOptions[1], Action::SurfaceTinted, L"Tinted",
        settings_.glass == GlassLevel::Tinted);
    DrawSegment(layout_.glassOptions[2], Action::SurfaceGlass, L"Glass",
        settings_.glass == GlassLevel::Glass);

    const auto line = [&](size_t row, const wchar_t* text, bool heading) {
        auto rect = layout_.settingsLabels[row];
        rect.w = layout_.settingsSubtitle.w;
        if (!heading) { rect.y += 21; rect.h = 24; }
        renderer_.Text(text, heading ? 12.5f : 11.5f,
            heading ? DWRITE_FONT_WEIGHT_SEMI_BOLD : DWRITE_FONT_WEIGHT_NORMAL,
            rect, heading ? palette_.textPrimary : palette_.textSecondary,
            TextHAlign::Leading, TextVAlign::Center);
    };
    line(2, L"Backdrop", true);
    line(2, L"Tinted and Glass reveal the Windows Mica or acrylic backdrop behind the window and cards.", false);
    line(4, L"Mini bar", true);
    line(4, L"The floating bar uses a lighter glass tint so it stays readable over the desktop.", false);
}

void App::RenderSettings() {
    renderer_.FillRect(layout_.settingsScrim, palette_.scrim);
    DrawOverlayCard(layout_.settingsCard, 24.0f);
    renderer_.Text(
        L"Settings", 24.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.settingsTitle,
        palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
    renderer_.Text(
        appearanceOpen_ ? L"Choose how much of the desktop shows through." :
        connectionOpen_ ? L"Choose when OpenSidecar starts and connects." :
        inputsOpen_ ? L"Mix controls freely. Input changes apply during a connection."
#if defined(_M_ARM64)
                    : L"FFmpeg software is recommended. MFT is experimental. Changes apply next connection.",
#else
                    : L"Video changes apply to the next connection.",
#endif
        11.5f, DWRITE_FONT_WEIGHT_NORMAL,
        layout_.settingsSubtitle, palette_.textSecondary, TextHAlign::Leading,
        TextVAlign::Center);

    DrawSegment(layout_.settingsTabs[0], Action::VideoTab, L"Video",
        !inputsOpen_ && !connectionOpen_ && !appearanceOpen_);
    DrawSegment(layout_.settingsTabs[1], Action::InputTab, L"Input", inputsOpen_);
    DrawSegment(layout_.settingsTabs[2], Action::ConnectionTab, L"Connection", connectionOpen_);
    DrawSegment(layout_.settingsTabs[3], Action::AppearanceTab, L"Appearance", appearanceOpen_);
    if (connectionOpen_) RenderConnectionSettings();
    else if (appearanceOpen_) RenderAppearanceSettings();
    else if (inputsOpen_) RenderInputSettings();
    else RenderVideoSettings();

    DrawButton(
        layout_.settingsDone, Action::SettingsDone, L"Done", true,
        ActionEnabled(Action::SettingsDone));
    if (!settingsError_.empty()) {
        renderer_.Text(
            settingsError_, 10.0f, DWRITE_FONT_WEIGHT_NORMAL, layout_.settingsNote,
            palette_.danger, TextHAlign::Leading, TextVAlign::Center);
    } else if (appearanceOpen_) {
        renderer_.Text(L"Changes apply immediately.", 10.0f, DWRITE_FONT_WEIGHT_NORMAL,
            layout_.settingsNote, palette_.textSecondary, TextHAlign::Leading, TextVAlign::Center);
    } else if (connectionOpen_) {
        renderer_.Text(L"Changes apply immediately.", 10.0f, DWRITE_FONT_WEIGHT_NORMAL,
            layout_.settingsNote, palette_.textSecondary, TextHAlign::Leading, TextVAlign::Center);
    } else if (inputsOpen_) {
        renderer_.Text(
            settings_.input.Finger ? L"Enable finger touches on the iPad too. Swipe crosses a shared edge."
                                   : L"Swipe crosses a shared edge. Relative moves freely across displays.",
            10.0f, DWRITE_FONT_WEIGHT_NORMAL, layout_.settingsNote,
            palette_.textSecondary, TextHAlign::Leading, TextVAlign::Center);
    } else {
        const wchar_t* resolution = L"Native capture";
        switch (settings_.resolution) {
        case ProbeSettings::Resolution::P1920x1440: resolution = L"1920\u00d71440"; break;
        case ProbeSettings::Resolution::P1440x1080: resolution = L"1440\u00d71080"; break;
        case ProbeSettings::Resolution::Answer: resolution = L"iPad answer"; break;
        case ProbeSettings::Resolution::Native: break;
        }
        wchar_t summary[160]{};
        swprintf_s(summary, L"%ls  \u00b7  %d fps  \u00b7  %d Mbps  \u00b7  keyframe 0.5 s",
            resolution, settings_.fps, settings_.bitrateMbps);
        renderer_.Text(
            summary, 10.0f, DWRITE_FONT_WEIGHT_NORMAL, layout_.settingsNote,
            palette_.textTertiary, TextHAlign::Leading, TextVAlign::Center);
    }
}

void App::RenderLogs() {
    renderer_.FillRect(layout_.logsScrim, palette_.scrim);
    DrawOverlayCard(layout_.logsCard, 24.0f);
    renderer_.Text(
        L"Logs", 24.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, layout_.logsTitle,
        palette_.textPrimary, TextHAlign::Leading, TextVAlign::Center);
    renderer_.Text(
        L"Live probe output \u00b7 sanitized \u00b7 scroll with the mouse wheel",
        11.5f, DWRITE_FONT_WEIGHT_NORMAL, layout_.logsSubtitle,
        palette_.textSecondary, TextHAlign::Leading, TextVAlign::Center);

    renderer_.FillRoundedRect(layout_.logsArea, 10.0f, palette_.segmentTrack);
    renderer_.StrokeRoundedRect(layout_.logsArea, 10.0f, palette_.cardBorder, 1.0f);
    renderer_.PushClip(layout_.logsArea);
    constexpr float kLineHeight = 16.0f;
    const std::size_t visible = VisibleLogLines();
    const std::size_t start = std::min(logScroll_, logLines_.size());
    for (std::size_t i = 0; i < visible && start + i < logLines_.size(); ++i) {
        const RectF row{
            layout_.logsArea.x + 10.0f,
            layout_.logsArea.y + 6.0f + static_cast<float>(i) * kLineHeight,
            std::max(0.0f, layout_.logsArea.w - 20.0f),
            kLineHeight};
        renderer_.Text(
            logLines_[start + i], 10.0f, DWRITE_FONT_WEIGHT_NORMAL, row,
            palette_.logText, TextHAlign::Leading, TextVAlign::Center);
    }
    renderer_.PopClip();
    if (logLines_.empty()) {
        renderer_.Text(
            L"No log output yet \u2014 connect to start.", 12.0f,
            DWRITE_FONT_WEIGHT_NORMAL, layout_.logsArea, palette_.textTertiary,
            TextHAlign::Center, TextVAlign::Center);
    }

    const auto now = std::chrono::steady_clock::now();
    if (!logStatus_.empty() && now < logStatusUntil_) {
        renderer_.Text(
            logStatus_, 10.0f, DWRITE_FONT_WEIGHT_NORMAL, layout_.logsStatus,
            palette_.success, TextHAlign::Leading, TextVAlign::Center);
    } else {
        wchar_t summary[128]{};
        const std::size_t first = logLines_.empty() ? 0 : start + 1;
        const std::size_t last = std::min(logLines_.size(), start + visible);
        swprintf_s(summary, L"%zu lines \u00b7 showing %zu\u2013%zu",
            logLines_.size(), first, last);
        renderer_.Text(
            summary, 10.0f, DWRITE_FONT_WEIGHT_NORMAL, layout_.logsStatus,
            palette_.textTertiary, TextHAlign::Leading, TextVAlign::Center);
    }

    DrawButton(layout_.logsCopy, Action::LogsCopy, L"Copy", false, true);
    DrawButton(layout_.logsFolder, Action::LogsFolder, L"Explorer folder", false, true);
    DrawButton(layout_.logsClose, Action::LogsClose, L"Close", true, true);
}

void App::DrawButton(
    const RectF& rect, Action action, std::wstring_view label, bool primary,
    bool enabled, bool destructive) {
    const float hover = enabled ? HoverAmount(action) : 0.0f;
    D2D1_COLOR_F fill = primary ? palette_.accent : palette_.secondaryButton;
    if (primary) {
        fill = MixColor(fill, MakeColor(kBrandOrangeHex), hover * 0.35f);
    } else {
        fill = MixColor(fill, palette_.secondaryButtonHover, hover);
        if (destructive) {
            fill = MixColor(fill, WithAlpha(palette_.danger, 0.18f), hover * 0.8f);
        }
    }
    if (pressedAction_ == action && enabled) {
        fill = MixColor(fill, D2D1::ColorF(D2D1::ColorF::Black), 0.08f);
    }
    const float alpha = enabled ? 1.0f : 0.36f;
    renderer_.FillRoundedRect(rect, 10.0f, WithAlpha(fill, fill.a * alpha));
    if (!primary) {
        renderer_.StrokeRoundedRect(
            rect, 10.0f, WithAlpha(palette_.secondaryBorder, palette_.secondaryBorder.a * alpha),
            1.0f);
    }

    D2D1_COLOR_F textColor = primary ? palette_.onAccent
                                     : (destructive ? palette_.danger : palette_.textPrimary);
    if (!enabled) {
        textColor = palette_.textTertiary;
    }
    renderer_.Text(
        label, rect.h < 36.0f ? 11.0f : 12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, rect,
        textColor, TextHAlign::Center, TextVAlign::Center);
    if (focusVisible_ && focusAction_ == action) {
        renderer_.StrokeRoundedRect(rect.Inflate(2.0f), 12.0f, palette_.accent, 2.0f);
    }
}

void App::DrawMiniIconButton(
    const RectF& rect, Action action, MiniGlyph glyph, bool primary, bool enabled,
    bool destructive) {
    const float hover = enabled ? HoverAmount(action) : 0.0f;
    D2D1_COLOR_F fill = primary ? palette_.accent : palette_.secondaryButton;
    if (primary) {
        fill = MixColor(fill, MakeColor(kBrandOrangeHex), hover * 0.35f);
    } else {
        fill = MixColor(fill, palette_.secondaryButtonHover, hover);
        if (destructive) {
            fill = MixColor(fill, WithAlpha(palette_.danger, 0.18f), hover * 0.8f);
        }
    }
    if (pressedAction_ == action && enabled) {
        fill = MixColor(fill, D2D1::ColorF(D2D1::ColorF::Black), 0.08f);
    }
    const float alpha = enabled ? 1.0f : 0.36f;
    renderer_.FillRoundedRect(
        rect, rect.h * 0.5f, WithAlpha(fill, fill.a * alpha));

    D2D1_COLOR_F icon = primary ? palette_.onAccent
                                : (destructive ? palette_.danger : palette_.textPrimary);
    if (!enabled) {
        icon = palette_.textTertiary;
    }
    const float cx = rect.CenterX();
    const float cy = rect.CenterY();
    const float u = std::min(rect.w, rect.h);
    switch (glyph) {
    case MiniGlyph::Play: {
        const D2D1_POINT_2F points[3] = {
            {cx - u * 0.10f, cy - u * 0.18f},
            {cx - u * 0.10f, cy + u * 0.18f},
            {cx + u * 0.20f, cy}};
        renderer_.FillPolygon(points, 3, icon);
        break;
    }
    case MiniGlyph::Stop: {
        const float side = u * 0.24f;
        renderer_.FillRoundedRect(
            {cx - side * 0.5f, cy - side * 0.5f, side, side}, 2.0f, icon);
        break;
    }
    case MiniGlyph::Bolt: {
        const D2D1_POINT_2F points[7] = {
            {cx - u * 0.05f, cy - u * 0.22f},
            {cx + u * 0.11f, cy - u * 0.22f},
            {cx + u * 0.02f, cy - u * 0.02f},
            {cx + u * 0.13f, cy - u * 0.02f},
            {cx - u * 0.06f, cy + u * 0.22f},
            {cx + u * 0.01f, cy + u * 0.03f},
            {cx - u * 0.10f, cy + u * 0.03f}};
        renderer_.FillPolygon(points, 7, icon);
        break;
    }
    case MiniGlyph::Gear: {
        constexpr float kPi = 3.14159265358979323846f;
        const float ring = u * 0.15f;
        const float stroke = std::max(1.0f, u * 0.05f);
        renderer_.StrokeEllipse(cx, cy, ring, ring, icon, stroke);
        for (int i = 0; i < 8; ++i) {
            const float angle = static_cast<float>(i) * kPi / 4.0f;
            const float c = std::cos(angle);
            const float s = std::sin(angle);
            renderer_.DrawLine(
                cx + c * ring * 1.25f, cy + s * ring * 1.25f,
                cx + c * ring * 1.75f, cy + s * ring * 1.75f, icon, stroke);
        }
        renderer_.FillEllipse(cx, cy, ring * 0.32f, ring * 0.32f, icon);
        break;
    }
    case MiniGlyph::Close: {
        const float r = u * 0.17f;
        const float stroke = std::max(1.0f, u * 0.055f);
        renderer_.DrawLine(cx - r, cy - r, cx + r, cy + r, icon, stroke);
        renderer_.DrawLine(cx - r, cy + r, cx + r, cy - r, icon, stroke);
        break;
    }
    }
    if (focusVisible_ && focusAction_ == action) {
        renderer_.StrokeRoundedRect(
            rect.Inflate(1.5f), rect.h * 0.5f + 1.5f, palette_.accent, 2.0f);
    }
}

UINT App::MiniStatusResource(const StatusSnapshot& snapshot) const {
    switch (snapshot.overall) {
    case OverallState::Error:
        return assets::kSidecarStatusRed;
    case OverallState::Starting:
    case OverallState::Connecting:
    case OverallState::Display:
    case OverallState::Stopping:
        return assets::kSidecarStatusYellow;
    case OverallState::Streaming:
    case OverallState::Connected:
    case OverallState::Finished:
        return usb_ == UsbDevice::Ipad ? assets::kSidecarStatusGreen
                                       : assets::kSidecarStatusRed;
    case OverallState::Idle:
        return usb_ == UsbDevice::Ipad ? assets::kSidecarStatusGreen
                                       : assets::kSidecarStatusRed;
    }
    return assets::kSidecarStatusRed;
}

void App::DrawSegment(
    const RectF& rect, Action action, std::wstring_view label, bool selected) {
    const float hover = HoverAmount(action);
    if (selected) {
        renderer_.FillRoundedRect(
            rect, 8.0f, MixColor(palette_.segmentSelected, MakeColor(kBrandOrangeHex), hover * 0.25f));
    } else {
        const D2D1_COLOR_F fill =
            MixColor(palette_.secondaryButton, palette_.secondaryButtonHover, hover);
        renderer_.FillRoundedRect(rect, 8.0f, fill);
    }
    const D2D1_COLOR_F color =
        selected ? palette_.segmentSelectedText : palette_.textPrimary;
    renderer_.Text(
        label, 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, rect, color, TextHAlign::Center,
        TextVAlign::Center);
    if (focusVisible_ && focusAction_ == action) {
        renderer_.StrokeRoundedRect(rect.Inflate(1.5f), 9.0f, palette_.accent, 2.0f);
    }
}

D2D1_COLOR_F App::StateColor(OverallState state) const {
    switch (state) {
    case OverallState::Idle: return palette_.textSecondary;
    case OverallState::Starting:
    case OverallState::Connecting:
    case OverallState::Connected: return palette_.accent;
    case OverallState::Display: return palette_.warning;
    case OverallState::Streaming:
    case OverallState::Finished: return palette_.success;
    case OverallState::Stopping: return palette_.warning;
    case OverallState::Error: return palette_.danger;
    }
    return palette_.textSecondary;
}

D2D1_COLOR_F App::LinkColor(const StatusSnapshot& snapshot) const {
    if (snapshot.linkVerified) {
        return palette_.success;
    }
    if (snapshot.linkConnected) {
        return palette_.accent;
    }
    return palette_.textTertiary;
}

D2D1_COLOR_F App::DisplayColor(const StatusSnapshot& snapshot) const {
    if (snapshot.displayAccepted) {
        return palette_.success;
    }
    if (snapshot.displayProbe) {
        return palette_.warning;
    }
    return palette_.textTertiary;
}

D2D1_COLOR_F App::MediaColor(const StatusSnapshot& snapshot) const {
    if (snapshot.mediaStreaming) {
        return palette_.success;
    }
    if (snapshot.mediaReady) {
        return palette_.accent;
    }
    return palette_.textTertiary;
}

D2D1_COLOR_F App::RtcpColor(const StatusSnapshot& snapshot) const {
    return snapshot.rtcpActive ? palette_.success : palette_.textTertiary;
}

void App::SetHoverAction(Action action) {
    if (hoverAction_ == action) {
        return;
    }
    hoverAction_ = action;
    for (int i = 0; i < kActionCount; ++i) {
        const Action candidate = static_cast<Action>(i);
        hoverTargets_[static_cast<std::size_t>(i)] =
            (candidate == action && ActionEnabled(candidate)) ? 1.0f : 0.0f;
    }
    Invalidate();
}

void App::OnMouseMove(int xPx, int yPx) {
    if (!trackingMouse_) {
        TRACKMOUSEEVENT track{};
        track.cbSize = sizeof(track);
        track.dwFlags = TME_LEAVE;
        track.hwndTrack = hwnd_;
        TrackMouseEvent(&track);
        trackingMouse_ = true;
    }
    const float x = static_cast<float>(xPx) / dpiScale_;
    const float y = static_cast<float>(yPx) / dpiScale_;
    Action hit = layout_.HitTest(x, y);
    if (!ActionEnabled(hit)) {
        hit = Action::None;
    }
    SetHoverAction(hit);
    const bool showHand = hit != Action::None && hit != Action::SettingsClose;
    SetCursor(LoadCursorW(nullptr, showHand ? IDC_HAND : IDC_ARROW));
}

void App::OnMouseLeave() {
    trackingMouse_ = false;
    SetHoverAction(Action::None);
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
}

void App::OnLeftButtonDown(int xPx, int yPx) {
    const float x = static_cast<float>(xPx) / dpiScale_;
    const float y = static_cast<float>(yPx) / dpiScale_;
    const Action rawHit = layout_.HitTest(x, y);
    if (miniMode_ && rawHit == Action::None) {
        ReleaseCapture();
        SendMessageW(hwnd_, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        return;
    }
    Action hit = rawHit;
    if (!ActionEnabled(hit)) {
        hit = Action::None;
    }
    pressedAction_ = hit;
    focusVisible_ = false;
    if (hit != Action::None) {
        SetCapture(hwnd_);
    }
    Invalidate();
}

void App::OnLeftButtonUp(int xPx, int yPx) {
    const float x = static_cast<float>(xPx) / dpiScale_;
    const float y = static_cast<float>(yPx) / dpiScale_;
    Action hit = layout_.HitTest(x, y);
    if (!ActionEnabled(hit)) {
        hit = Action::None;
    }
    const Action pressed = pressedAction_;
    pressedAction_ = Action::None;
    if (GetCapture() == hwnd_) {
        ReleaseCapture();
    }
    if (pressed != Action::None && pressed == hit) {
        HandleAction(pressed);
    }
    Invalidate();
}

bool App::OnKeyDown(WPARAM key, bool shift) {
    if (key == VK_TAB) {
        focusVisible_ = true;
        focusAction_ = FocusNext(focusAction_, shift);
        Invalidate();
        return true;
    }
    if (key == VK_RETURN || key == VK_SPACE) {
        if (focusVisible_ && focusAction_ != Action::None &&
            ActionEnabled(focusAction_)) {
            HandleAction(focusAction_);
            return true;
        }
    }
    if (key == VK_ESCAPE) {
        if (miniMode_) {
            ExitMiniMode();
            return true;
        }
        if (settingsOpen_) {
            settingsOpen_ = false;
            focusVisible_ = false;
            UpdateLayout();
            Invalidate();
            return true;
        }
        if (logsOpen_) {
            CloseLogs();
            return true;
        }
    }
    return false;
}

Action App::FocusNext(Action current, bool backwards) const {
    static const Action miniOrder[] = {
        Action::Connect, Action::AutoConnect, Action::MiniSettings, Action::CloseWindow};
    static const Action mainOrder[] = {
        Action::Connect, Action::MiniMode, Action::ResolutionNative,
        Action::Resolution1920, Action::Resolution1440, Action::ResolutionAnswer,
        Action::Fps30, Action::Fps50, Action::Fps60, Action::Bitrate8,
        Action::Bitrate12, Action::Bitrate16, Action::Bitrate20, Action::Bitrate30,
        Action::Bitrate36, Action::Bitrate40, Action::EncoderFfmpeg,
        Action::EncoderBuiltin, Action::EncoderGpu, Action::OpenLogs,
        Action::Settings, Action::MotionTest};
    // Use the active overlay hit list for keyboard navigation as well.
    std::array<Action, kActionCount> overlay{};
    int count = 0;
    const Action* order = mainOrder;
    if (layout_.mini) {
        order = miniOrder;
        count = static_cast<int>(std::size(miniOrder));
    } else if (layout_.overlayHitStart >= 0) {
        order = overlay.data();
        for (int i = layout_.overlayHitStart; i < layout_.hitCount; ++i)
            overlay[static_cast<size_t>(count++)] = layout_.hits[static_cast<size_t>(i)].action;
    } else {
        count = static_cast<int>(std::size(mainOrder));
    }
    int currentIndex = -1;
    for (int i = 0; i < count; ++i) {
        if (order[i] == current) {
            currentIndex = i;
            break;
        }
    }
    const int direction = backwards ? -1 : 1;
    for (int step = 1; step <= count; ++step) {
        const int index = ((currentIndex + direction * step) % count + count) % count;
        if (ActionEnabled(order[index])) {
            return order[index];
        }
    }
    return Action::None;
}

bool App::ActionEnabled(Action action) const {
    if (action >= Action::InputFirst && action < Action::Count) return settingsOpen_ && inputsOpen_;
    switch (action) {
    case Action::AutoOff:
    case Action::AutoOn:
    case Action::StartupOff:
    case Action::StartupOn:
        return settingsOpen_ && connectionOpen_;
    case Action::SurfaceSolid:
    case Action::SurfaceTinted:
    case Action::SurfaceGlass:
        return settingsOpen_ && appearanceOpen_;
    case Action::ConnectionTab:
    case Action::AppearanceTab:
    case Action::VideoTab:
    case Action::InputTab:
        return settingsOpen_;
    case Action::InputFirst:
        return inputsOpen_;
    case Action::None:
    case Action::SettingsClose:
        return action == Action::SettingsClose;
    case Action::Connect:
        return !startPending_ && !stopPending_;
    case Action::MiniMode:
        return !miniMode_;
    case Action::MiniRestore:
        return miniMode_;
    case Action::MiniSettings:
        return miniMode_;
    case Action::AutoConnect:
    case Action::CloseWindow:
        return true;
    case Action::EncoderGpu:
#if defined(_M_ARM64)
        return false;
#else
        return true;
#endif
    case Action::MotionTest:
    case Action::OpenLogs:
    case Action::Settings:
    case Action::SettingsDone:
    case Action::EncoderFfmpeg:
    case Action::EncoderBuiltin:
    case Action::SourceDesktop:
    case Action::SourceTestsrc:
    case Action::ResolutionNative:
    case Action::Resolution1920:
    case Action::Resolution1440:
    case Action::ResolutionAnswer:
    case Action::Fps30:
    case Action::Fps50:
    case Action::Fps60:
    case Action::Bitrate8:
    case Action::Bitrate12:
    case Action::Bitrate16:
    case Action::Bitrate30:
    case Action::Bitrate36:
    case Action::Bitrate40:
    case Action::Bitrate20:
    case Action::LogsCopy:
    case Action::LogsFolder:
    case Action::LogsClose:
    case Action::FitStretch:
    case Action::FitFit:
    case Action::FitCrop:
    case Action::BarHide:
    case Action::BarShow:
        return true;
    case Action::Count:
        break;
    }
    return false;
}

float App::HoverAmount(Action action) const {
    const int index = static_cast<int>(action);
    if (index < 0 || index >= kActionCount) {
        return 0.0f;
    }
    return hoverAmounts_[static_cast<std::size_t>(index)];
}

void App::HandleAction(Action action) {
    if (action >= Action::InputFirst && action < Action::Count) {
        const int index = static_cast<int>(action) - static_cast<int>(Action::InputFirst);
        auto updated = settings_;
        ChooseInput(updated.input, static_cast<size_t>(index / 4), index % 4);
        settingsError_.clear();
        if (updated.SaveInput(paths_.repoRoot, &settingsError_)) settings_.input = updated.input;
        Invalidate();
        return;
    }
    switch (action) {
    case Action::InputFirst:
        break;
    case Action::AppearanceTab:
    case Action::ConnectionTab:
    case Action::VideoTab:
    case Action::InputTab:
        connectionOpen_ = action == Action::ConnectionTab;
        appearanceOpen_ = action == Action::AppearanceTab;
        inputsOpen_ = action == Action::InputTab;
        focusAction_ = action;
        UpdateLayout();
        Invalidate();
        break;
    case Action::Connect:
        ToggleProbe();
        break;
    case Action::MiniMode:
        EnterMiniMode();
        break;
    case Action::MiniRestore:
        ExitMiniMode();
        break;
    case Action::MiniSettings:
        ExitMiniMode();
        settingsOpen_ = true;
        logsOpen_ = false;
        inputsOpen_ = false;
        connectionOpen_ = false;
        appearanceOpen_ = false;
        settingsError_.clear();
        focusAction_ = Action::None;
        UpdateLayout();
        Invalidate();
        break;
    case Action::AutoConnect:
        SetAutoConnect(!settings_.autoConnect);
        break;
    case Action::AutoOff:
    case Action::AutoOn:
        SetAutoConnect(action == Action::AutoOn);
        break;
    case Action::StartupOff:
    case Action::StartupOn:
        settingsError_.clear();
        if (!SetStartWithWindows(action == Action::StartupOn))
            settingsError_ = L"Could not change Windows startup for this account.";
        startupEnabled_ = StartsWithWindows();
        Invalidate();
        break;
    case Action::SurfaceSolid:
    case Action::SurfaceTinted:
    case Action::SurfaceGlass:
        SetGlass(action == Action::SurfaceSolid ? GlassLevel::Solid
            : action == Action::SurfaceTinted ? GlassLevel::Tinted : GlassLevel::Glass);
        break;
    case Action::CloseWindow:
        PostMessageW(hwnd_, WM_CLOSE, 0, 0);
        break;
    case Action::MotionTest: {
        wchar_t exe[32768]{};
        if (!GetModuleFileNameW(nullptr, exe, 32768) ||
            reinterpret_cast<INT_PTR>(ShellExecuteW(hwnd_, L"open", exe, L"--motion-test",
                nullptr, SW_SHOWNORMAL)) <= 32) {
            MessageBoxW(hwnd_, L"Could not open the motion test.", L"OpenSidecar", MB_ICONERROR);
        }
        break;
    }
    case Action::OpenLogs:
        OpenLogs();
        break;
    case Action::Settings:
        settingsOpen_ = true;
        logsOpen_ = false;
        settingsError_.clear();
        focusAction_ = Action::None;
        UpdateLayout();
        Invalidate();
        break;
    case Action::LogsCopy:
        CopyLog();
        break;
    case Action::LogsFolder:
        OpenLogFolder();
        break;
    case Action::LogsClose:
        CloseLogs();
        break;
    case Action::SettingsDone:
    case Action::SettingsClose:
        settingsOpen_ = false;
        focusAction_ = Action::None;
        UpdateLayout();
        Invalidate();
        break;
    case Action::EncoderFfmpeg:
        SetEncoder(ProbeSettings::Encoder::Ffmpeg);
        break;
    case Action::EncoderGpu:
#if defined(_M_ARM64)
        break;
#else
        SetEncoder(ProbeSettings::Encoder::Gpu);
        break;
#endif
    case Action::EncoderBuiltin:
        SetEncoder(ProbeSettings::Encoder::Builtin);
        break;
    case Action::SourceDesktop:
        SetSource(ProbeSettings::Source::Desktop);
        break;
    case Action::SourceTestsrc:
        SetSource(ProbeSettings::Source::TestPattern);
        break;
    case Action::ResolutionNative:
        SetResolution(ProbeSettings::Resolution::Native);
        break;
    case Action::Resolution1920:
        SetResolution(ProbeSettings::Resolution::P1920x1440);
        break;
    case Action::Resolution1440:
        SetResolution(ProbeSettings::Resolution::P1440x1080);
        break;
    case Action::ResolutionAnswer:
        SetResolution(ProbeSettings::Resolution::Answer);
        break;
    case Action::Fps30:
        SetFps(30);
        break;
    case Action::Fps50:
        SetFps(50);
        break;
    case Action::Fps60:
        SetFps(60);
        break;
    case Action::Bitrate8:
        SetBitrate(8);
        break;
    case Action::Bitrate12:
        SetBitrate(12);
        break;
    case Action::Bitrate16:
        SetBitrate(16);
        break;
    case Action::Bitrate30:
        SetBitrate(30);
        break;
    case Action::Bitrate36:
        SetBitrate(36);
        break;
    case Action::Bitrate40:
        SetBitrate(40);
        break;
    case Action::Bitrate20:
        SetBitrate(20);
        break;
    case Action::FitStretch:
        SetFit(ProbeSettings::Fit::Stretch);
        break;
    case Action::FitFit:
        SetFit(ProbeSettings::Fit::Fit);
        break;
    case Action::FitCrop:
        SetFit(ProbeSettings::Fit::Crop);
        break;
    case Action::BarHide:
        SetSidecarBar(false);
        break;
    case Action::BarShow:
        SetSidecarBar(true);
        break;
    case Action::None:
    case Action::Count:
        break;
    }
}

void App::SetEncoder(ProbeSettings::Encoder encoder) {
#if defined(_M_ARM64)
    if (encoder == ProbeSettings::Encoder::Gpu) {
        encoder = ProbeSettings::Encoder::Ffmpeg;
    }
#endif
    settings_.encoder = encoder;
    if (encoder == ProbeSettings::Encoder::Gpu) {
        settings_.source = ProbeSettings::Source::Desktop;
        settings_.resolution = ProbeSettings::Resolution::Answer;
        settings_.bitrateMbps = settings_.fps == 30 ? 36 : 40;
    }
    SaveSettings();
}

void App::SetSource(ProbeSettings::Source source) {
    if (source != ProbeSettings::Source::Desktop && settings_.encoder == ProbeSettings::Encoder::Gpu)
        settings_.encoder = ProbeSettings::Encoder::Ffmpeg;
    settings_.source = source;
    SaveSettings();
}

void App::SetFit(ProbeSettings::Fit fit) {
    settings_.fit = fit;
    SaveSettings();
}

void App::SetResolution(ProbeSettings::Resolution resolution) {
    if (resolution != ProbeSettings::Resolution::Answer && settings_.encoder == ProbeSettings::Encoder::Gpu)
        settings_.encoder = ProbeSettings::Encoder::Ffmpeg;
    settings_.resolution = resolution;
    SaveSettings();
}

void App::SetFps(int fps) {
    if (settings_.encoder == ProbeSettings::Encoder::Gpu &&
        settings_.bitrateMbps == (settings_.fps == 30 ? 36 : 40))
        settings_.bitrateMbps = fps == 30 ? 36 : 40;
    settings_.fps = fps;
    SaveSettings();
}

void App::SetBitrate(int bitrateMbps) {
    settings_.bitrateMbps = bitrateMbps;
    SaveSettings();
}

void App::SetSidecarBar(bool shown) {
    settings_.sidecarBar = shown;
    SaveSettings();
}

void App::SetAutoConnect(bool enabled) {
    const auto directory = paths_.artifactDirectory;
    const auto path = JoinPath(directory, L"autoconnect-kind.txt");
    CreateDirectoryW(JoinPath(paths_.repoRoot, L"artifacts").c_str(), nullptr);
    CreateDirectoryW(directory.c_str(), nullptr);
    if (WriteTextFileUtf8(path, enabled ? "on\n" : "off\n")) {
        settings_.autoConnect = enabled;
        settingsError_.clear();
        if (enabled) connection_.Arm();
    } else {
        settingsError_ = L"Could not save auto-connect.";
    }
    Invalidate();
}

void App::SetGlass(GlassLevel glass) {
    settings_.glass = glass;
    SaveSettings();
    palette_ = MakePalette(theme_, settings_.glass);
    ApplyWindowAppearance();
    Invalidate();
}

void App::SaveSettings() {
    std::wstring error;
    if (!settings_.Save(paths_.repoRoot, &error)) {
        settingsError_ = error.empty() ? L"Could not save settings." : error;
    } else {
        settingsError_.clear();
    }
    Invalidate();
}

void App::ToggleProbe() {
    if (startPending_ || stopPending_) {
        return;
    }
    if (runActive_ || model_.runActive()) {
        StopProbe();
    } else {
        StartProbe();
    }
}

void App::StartProbe(bool automatic) {
    if (startPending_ || stopPending_ || runActive_ || model_.runActive() ||
        paths_.RunnerActive()) return;
    connection_.Suppress();
    hasStatusBaseline_ = GetFileWriteTime(paths_.statusPath, &statusBaseline_);
    model_.BeginRun(std::chrono::steady_clock::now());
    std::wstring error;
    if (!settings_.Save(paths_.repoRoot, &error)) {
        model_.SetTaskError(error);
        return;
    }
    // Leave the previous report intact until the runner starts a fresh attempt.
    tailer_.BeginAtEnd();
    hostStats_.BeginAtEnd();
    rxStats_.BeginAtEnd();
    stats_ = LiveStats{};
    runnerPhase_.clear();
    attempt_ = 0;
    launchDeadline_ = 0;
    startPending_ = tailActive_ = true;
    if (!taskController_.StartAsync(hwnd_, automatic)) {
        startPending_ = tailActive_ = false;
        model_.SetTaskError(L"Could not start the probe task.");
    }
    Invalidate();
}

void App::StopProbe() {
    if (!runActive_ || stopPending_) return;
    connection_.Suppress();
    // The launcher must run its finally blocks and release the interfaces
    // before another Connect. This also works for a manual elevated launch.
    if (!WriteTextFileUtf8(JoinPath(paths_.artifactDirectory, L"session-stop.txt"), "stop\n")) {
        model_.SetTaskError(L"Could not request a disconnect.", true);
        return;
    }
    stopDeadline_ = GetTickCount64() + 45000;
    stopPending_ = true;
    model_.MarkStopping();
    Invalidate();
}

void App::OpenLogs() {
    settingsOpen_ = false;
    logsOpen_ = true;
    logFollow_ = true;
    logStatus_.clear();
    focusAction_ = Action::None;
    RefreshLog();
    UpdateLayout();
    Invalidate();
}

void App::CloseLogs() {
    logsOpen_ = false;
    focusVisible_ = false;
    focusAction_ = Action::None;
    UpdateLayout();
    Invalidate();
}

void App::RefreshLog() {
    const std::wstring& path = paths_.probeOutputPath.empty()
        ? paths_.logPath
        : paths_.probeOutputPath;
    const std::vector<std::string> raw = ReadRecentLogLines(path, 600, 256 * 1024);
    logLines_.clear();
    logLines_.reserve(raw.size());
    for (const std::string& line : raw) {
        logLines_.push_back(SanitizeLogLine(line));
    }
    const std::size_t visible = VisibleLogLines();
    const std::size_t maximum =
        logLines_.size() > visible ? logLines_.size() - visible : 0;
    if (logFollow_) {
        logScroll_ = maximum;
    } else if (logScroll_ > maximum) {
        logScroll_ = maximum;
    }
    lastLogRefresh_ = std::chrono::steady_clock::now();
}

std::size_t App::VisibleLogLines() const {
    const float lineHeight = 16.0f;
    if (layout_.logsArea.h <= 12.0f) {
        return 1;
    }
    return static_cast<std::size_t>(
        std::max(1.0f, std::floor((layout_.logsArea.h - 12.0f) / lineHeight)));
}

void App::CopyLog() {
    std::wstring text;
    text.reserve(logLines_.size() * 80);
    for (const std::wstring& line : logLines_) {
        text += line;
        text += L"\r\n";
    }
    if (OpenClipboard(hwnd_)) {
        EmptyClipboard();
        const SIZE_T bytes = (text.size() + 1) * sizeof(wchar_t);
        HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (memory != nullptr) {
            void* target = GlobalLock(memory);
            if (target != nullptr) {
                std::memcpy(target, text.c_str(), bytes);
                GlobalUnlock(memory);
                if (SetClipboardData(CF_UNICODETEXT, memory) == nullptr) {
                    GlobalFree(memory);
                } else {
                    memory = nullptr;
                }
            } else {
                GlobalFree(memory);
            }
        }
        CloseClipboard();
        logStatus_ = L"Copied " + std::to_wstring(logLines_.size()) + L" lines.";
        logStatusUntil_ = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    } else {
        logStatus_ = L"Could not open the clipboard.";
        logStatusUntil_ = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    }
    Invalidate();
}

void App::OpenLogFolder() {
    std::wstring target = paths_.artifactDirectory;
    const DWORD attributes = GetFileAttributesW(target.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        target = paths_.repoRoot;
    }
    std::wstring arguments;
    const std::wstring& selected = paths_.logPath.empty()
        ? paths_.probeOutputPath
        : paths_.logPath;
    const DWORD logAttributes = GetFileAttributesW(selected.c_str());
    if (logAttributes != INVALID_FILE_ATTRIBUTES &&
        (logAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        arguments = L"/select,\"" + selected + L"\"";
    } else {
        arguments = L"\"" + target + L"\"";
    }
    ShellExecuteW(
        hwnd_, L"open", L"explorer.exe", arguments.c_str(), nullptr, SW_SHOWNORMAL);
}

void App::OnMouseWheel(int delta) {
    if (!logsOpen_) {
        return;
    }
    const std::size_t visible = VisibleLogLines();
    const std::size_t maximum =
        logLines_.size() > visible ? logLines_.size() - visible : 0;
    const long steps = static_cast<long>(delta) * 3 / WHEEL_DELTA;
    if (steps > 0) {
        logScroll_ = logScroll_ > static_cast<std::size_t>(steps)
            ? logScroll_ - static_cast<std::size_t>(steps)
            : 0;
    } else if (steps < 0) {
        const std::size_t amount = static_cast<std::size_t>(-steps);
        logScroll_ = std::min(maximum, logScroll_ + amount);
    }
    logFollow_ = logScroll_ >= maximum;
    Invalidate();
}

void App::OnTaskResult(TaskOperation operation, bool success) {
    if (!startPending_) return;
    if (success) {
        // schtasks success only means the request was accepted.
        launchDeadline_ = GetTickCount64() + 15000;
        PollTaskStatus();
    } else {
        startPending_ = tailActive_ = false;
        model_.SetTaskError(operation == TaskOperation::AutoStart ?
            L"Auto needs the probe task. Select Connect." :
            L"Probe start failed or elevation cancelled.");
    }
    Invalidate();
}

void App::PollLog() {
    const std::vector<std::string> lines = tailer_.Poll();
    for (const std::string& line : lines) {
        model_.ApplyLogLine(line);
    }
    model_.CommitPoll(std::chrono::steady_clock::now());
    if (!lines.empty()) {
        Invalidate();
    }
}

void App::PollTaskStatus() {
    const auto now = GetTickCount64();
    const bool previouslyOwned = owned_;
    owned_ = paths_.RunnerActive();
    FILETIME writeTime{};
    JsonObject object;
    std::string text, finished, phase;
    const bool fresh = GetFileWriteTime(paths_.statusPath, &writeTime) &&
        (!hasStatusBaseline_ || CompareFileTime(&writeTime, &statusBaseline_) > 0) &&
        ReadTextFileUtf8(paths_.statusPath, &text) && JsonObject::Parse(text, &object, nullptr);
    const bool done = fresh && object.GetString("Finished", &finished) && !finished.empty();
    // Wait until the old owner actually releases its lock before enabling Connect.
    if (done && owned_) return;
    if (fresh) {
        statusBaseline_ = writeTime;
        hasStatusBaseline_ = true;
    }
    if (done || (previouslyOwned && !owned_)) {
        int exitCode = 0;
        const bool hasExit = object.GetInt("ExitCode", &exitCode);
        if (tailActive_) PollLog();
        if (!done) model_.SetTaskError(L"Session runner stopped unexpectedly.");
        else if (stopPending_ && exitCode == 0) model_.MarkStopped(true, 0);
        else model_.ApplyTaskStatus(true, hasExit, exitCode);
        runActive_ = startPending_ = stopPending_ = tailActive_ = false;
        runnerPhase_.clear();
        stats_ = LiveStats{};
        Invalidate();
        return;
    }
    if (owned_ && !runActive_ && !taskController_.busy()) {
        startPending_ = false;
        runActive_ = tailActive_ = true;
        model_.SetRunActive(true);
        connection_.Suppress();
    }
    if (owned_ && fresh && object.GetString("Phase", &phase)) {
        int attempt = 0;
        object.GetInt("Attempt", &attempt);
        if (!stopPending_ && (attempt != attempt_ || phase == "WaitingForUsb" || phase == "Retrying")) {
            stats_ = LiveStats{};
            model_.BeginRun(std::chrono::steady_clock::now());
            model_.SetRunActive(runActive_);
        }
        attempt_ = attempt;
        runnerPhase_ = phase;
    }
    if (startPending_ && launchDeadline_ && now >= launchDeadline_) {
        startPending_ = tailActive_ = false;
        model_.SetTaskError(L"Probe did not start. Check the scheduled task.");
    }
    if (stopPending_ && now >= stopDeadline_) {
        stopPending_ = false;
        model_.SetTaskError(L"Still waiting for the probe to stop.", true);
    }
}

void App::RecoverDevice(std::chrono::steady_clock::time_point now) {
    if (now - lastDeviceRetry_ < std::chrono::seconds(1)) {
        return;
    }
    lastDeviceRetry_ = now;
    if (renderer_.Recreate()) {
        deviceLost_ = false;
        compositionMode_ = renderer_.IsComposition();
        UpdateLayout();
        ResizeRenderer();
        ApplyWindowAppearance();
        ApplyRoundedRegion();
        Invalidate();
    }
}

void App::Invalidate() {
    if (hwnd_ != nullptr) {
        InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

} // namespace sidecar::ui
