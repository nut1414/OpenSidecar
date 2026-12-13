#include "App.h"
#include "BrandAssets.h"
#include "Theme.h"

#include <commctrl.h>
#include <shellapi.h>
#include <windows.h>

#include <algorithm>
#include <cmath>
#include <optional>
#include <string>

namespace sidecar::ui {
int RunUiSelfTest();
int RunMotionTest(HINSTANCE instance);
}

namespace {

struct CommandLineOptions {
    bool selfTest = false;
    bool motion = false;
    bool startup = false;
    std::optional<sidecar::ui::ThemeMode> themeOverride;
};

CommandLineOptions ParseCommandLine() {
    CommandLineOptions options;
    int argumentCount = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argumentCount);
    if (arguments == nullptr) {
        return options;
    }
    for (int i = 1; i < argumentCount; ++i) {
        const std::wstring argument = arguments[i];
        if (_wcsicmp(argument.c_str(), L"--self-test") == 0) {
            options.selfTest = true;
        } else if (argument == L"--startup") {
            options.startup = true;
        } else if (argument == L"--motion-test") {
            options.motion = true;
        } else if (_wcsicmp(argument.c_str(), L"--theme") == 0 &&
                   i + 1 < argumentCount) {
            const wchar_t* value = arguments[++i];
            if (_wcsicmp(value, L"dark") == 0) {
                options.themeOverride = sidecar::ui::ThemeMode::Dark;
            } else if (_wcsicmp(value, L"light") == 0) {
                options.themeOverride = sidecar::ui::ThemeMode::Light;
            }
        }
    }
    LocalFree(arguments);
    return options;
}

SIZE InitialWindowSize(UINT dpi) {
    RECT workArea{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    const float scale = static_cast<float>(dpi != 0 ? dpi : 96) / 96.0f;
    int clientWidth = static_cast<int>(std::lround(1120.0f * scale));
    int clientHeight = static_cast<int>(std::lround(760.0f * scale));
    const int availableWidth = workArea.right - workArea.left;
    const int availableHeight = workArea.bottom - workArea.top;
    if (availableWidth > 160) {
        clientWidth = std::min(clientWidth, availableWidth - 80);
    }
    if (availableHeight > 160) {
        clientHeight = std::min(clientHeight, availableHeight - 80);
    }
    clientWidth = std::max(clientWidth, static_cast<int>(std::lround(720.0f * scale)));
    clientHeight = std::max(clientHeight, static_cast<int>(std::lround(520.0f * scale)));
    RECT bounds{0, 0, clientWidth, clientHeight};
    AdjustWindowRectExForDpi(
        &bounds, WS_OVERLAPPEDWINDOW, FALSE, WS_EX_NOREDIRECTIONBITMAP, dpi);
    SIZE size{};
    size.cx = bounds.right - bounds.left;
    size.cy = bounds.bottom - bounds.top;
    return size;
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    const CommandLineOptions options = ParseCommandLine();
    if (options.selfTest) {
        return sidecar::ui::RunUiSelfTest();
    }

    if (!SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) {
        SetProcessDPIAware();
    }
    const HRESULT comResult =
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (options.motion) {
        const int result = sidecar::ui::RunMotionTest(instance);
        if (SUCCEEDED(comResult)) CoUninitialize();
        return result;
    }
    // Login and a simultaneous shortcut must not both start a session. The
    // process holds this handle until exit. Motion tests run independently.
    const HANDLE instanceLock = CreateMutexW(nullptr, FALSE, L"Local\\OpenSidecarUi.Panel");
    if (!instanceLock || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (!options.startup) {
            if (HWND existing = FindWindowW(sidecar::ui::App::kWindowClassName, nullptr)) {
                PostMessageW(existing, WM_SYSCOMMAND, SC_RESTORE, 0);
                SetForegroundWindow(existing);
            }
        }
        if (instanceLock) CloseHandle(instanceLock);
        if (SUCCEEDED(comResult)) CoUninitialize();
        return instanceLock ? 0 : 1;
    }
    INITCOMMONCONTROLSEX controls{};
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&controls);

    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.style = CS_HREDRAW | CS_VREDRAW;
    windowClass.lpfnWndProc = sidecar::ui::App::WindowProc;
    windowClass.hInstance = instance;
    const HICON largeIcon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(sidecar::ui::assets::kAppIcon), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    const HICON smallIcon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(sidecar::ui::assets::kAppIcon), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    windowClass.hIcon = largeIcon != nullptr ? largeIcon : LoadIconW(nullptr, IDI_APPLICATION);
    windowClass.hIconSm = smallIcon != nullptr ? smallIcon : windowClass.hIcon;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = sidecar::ui::App::kWindowClassName;
    if (RegisterClassExW(&windowClass) == 0) {
        if (SUCCEEDED(comResult)) {
            CoUninitialize();
        }
        return 1;
    }

    sidecar::ui::App app;
    UINT dpi = GetDpiForSystem();
    if (dpi == 0) {
        dpi = 96;
    }
    const SIZE windowSize = InitialWindowSize(dpi);
    RECT workArea{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    const int x = workArea.left + static_cast<int>(
                                        std::max<LONG>(
                                            0,
                                            (workArea.right - workArea.left - windowSize.cx) / 2));
    const int y = workArea.top + static_cast<int>(
                                       std::max<LONG>(
                                           0,
                                           (workArea.bottom - workArea.top - windowSize.cy) / 2));

    HWND hwnd = CreateWindowExW(
        WS_EX_NOREDIRECTIONBITMAP, sidecar::ui::App::kWindowClassName, L"OpenSidecar",
        WS_OVERLAPPEDWINDOW, x, y,
        windowSize.cx, windowSize.cy, nullptr, nullptr, instance, &app);
    if (hwnd == nullptr) {
        if (SUCCEEDED(comResult)) {
            CoUninitialize();
        }
        return 1;
    }
    if (!app.Initialize(hwnd, instance, options.themeOverride)) {
        MessageBoxW(
            hwnd,
            L"The OpenSidecar control panel could not initialize Direct2D. "
            L"DirectComposition and Direct2D are required on this system.",
            L"OpenSidecar", MB_OK | MB_ICONERROR);
        DestroyWindow(hwnd);
        if (SUCCEEDED(comResult)) {
            CoUninitialize();
        }
        return 1;
    }

    if (options.startup) SendMessageW(hwnd, WM_SYSCOMMAND, SC_MINIMIZE, 0);
    else ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG message{};
    while (true) {
        const BOOL result = GetMessageW(&message, nullptr, 0, 0);
        if (result <= 0) {
            break;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    app.Shutdown();
    CloseHandle(instanceLock);
    if (SUCCEEDED(comResult)) {
        CoUninitialize();
    }
    return static_cast<int>(message.wParam);
}
