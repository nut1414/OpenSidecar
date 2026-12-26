#pragma once

#include "GlassRenderer.h"
#include "Layout.h"
#include "LiveStats.h"
#include "StatusModel.h"
#include "TaskController.h"
#include "Theme.h"
#include "JsonLineParser.h"

#include <windows.h>

#include <array>
#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace sidecar::ui {

enum class MiniGlyph {
    Play,
    Stop,
    Bolt,
    Gear,
    Close,
};

class App {
public:
    static constexpr wchar_t kWindowClassName[] = L"OpenSidecarUiWindow";

    App();
    ~App();

    App(const App&) = delete;
    App& operator=(const App&) = delete;

    bool Initialize(
        HWND hwnd, HINSTANCE instance, std::optional<ThemeMode> themeOverride);
    void Shutdown();

    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

private:
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam);

    void OnPaint();
    void OnSize();
    void OnTimer();
    void OnDpiChanged(WPARAM wParam, LPARAM lParam);
    void OnSettingChange();
    void OnMouseMove(int xPx, int yPx);
    void OnMouseLeave();
    void OnMouseWheel(int delta);
    void OnLeftButtonDown(int xPx, int yPx);
    void OnLeftButtonUp(int xPx, int yPx);
    bool OnKeyDown(WPARAM key, bool shift);
    void OnTaskResult(TaskOperation operation, bool success);

    void UpdateLayout();
    void ResizeRenderer();
    void Render();
    void RenderHeader(const StatusSnapshot& snapshot);
    void RenderHero(const StatusSnapshot& snapshot);
    void RenderMetrics(const StatusSnapshot& snapshot);
    void RenderFooter(const StatusSnapshot& snapshot);
    void RenderMini(const StatusSnapshot& snapshot);
    void RenderSettings();
    void RenderVideoSettings();
    void RenderConnectionSettings();
    void RenderAppearanceSettings();
    void RenderInputSettings();
    void RenderLogs();
    std::size_t VisibleLogLines() const;
    void DrawCard(const RectF& rect, float radius, bool hero);
    void DrawOverlayCard(const RectF& rect, float radius);
    void DrawLogo(const RectF& rect);
    void DrawStatePill(const StatusSnapshot& snapshot);
    void DrawButton(
        const RectF& rect, Action action, std::wstring_view label, bool primary,
        bool enabled, bool destructive = false);
    void DrawMiniIconButton(
        const RectF& rect, Action action, MiniGlyph glyph, bool primary,
        bool enabled, bool destructive = false);
    UINT MiniStatusResource(const StatusSnapshot& snapshot) const;
    void DrawEncoderOptions(const std::array<RectF, 3>& options, bool compact);
    void DrawSegment(
        const RectF& rect, Action action, std::wstring_view label, bool selected);
    D2D1_COLOR_F StateColor(OverallState state) const;
    D2D1_COLOR_F LinkColor(const StatusSnapshot& snapshot) const;
    D2D1_COLOR_F DisplayColor(const StatusSnapshot& snapshot) const;
    D2D1_COLOR_F MediaColor(const StatusSnapshot& snapshot) const;
    D2D1_COLOR_F RtcpColor(const StatusSnapshot& snapshot) const;

    void ApplyWindowAppearance();
    void ApplyRoundedRegion();
    void ApplyTheme();
    void EnterMiniMode();
    void ExitMiniMode();
    void ApplyMiniWindowBounds();
    void StartProbe(bool automatic = false);
    void StopProbe();
    void ToggleProbe();
    void OpenLogs();
    void CloseLogs();
    void RefreshLog();
    void CopyLog();
    void OpenLogFolder();
    void HandleAction(Action action);
    void SetEncoder(ProbeSettings::Encoder encoder);
    void SetSource(ProbeSettings::Source source);
    void SetFit(ProbeSettings::Fit fit);
    void SetResolution(ProbeSettings::Resolution resolution);
    void SetFps(int fps);
    void SetBitrate(int bitrateMbps);
    void SetSidecarBar(bool shown);
    void SetAutoConnect(bool enabled);
    void SetGlass(GlassLevel glass);
    void SaveSettings();
    void PollLog();
    void PollTaskStatus();
    void RecoverDevice(std::chrono::steady_clock::time_point now);
    void LoadInitialState();
    void SetHoverAction(Action action);
    void UpdateAnimations(float deltaSeconds);
    bool ActionEnabled(Action action) const;
    Action FocusNext(Action current, bool backwards) const;
    float HoverAmount(Action action) const;
    void Invalidate();

    HWND hwnd_ = nullptr;
    HINSTANCE instance_ = nullptr;
    GlassRenderer renderer_;
    ThemeMode theme_ = ThemeMode::Dark;
    std::optional<ThemeMode> themeOverride_;
    Palette palette_{};
    Layout layout_{};
    StatusModel model_;
    ProbeSettings settings_{};
    OpenSidecarPaths paths_{};
    ProbeLogTailer tailer_, hostStats_, rxStats_;
    LiveStats stats_;
    UsbDevice usb_ = UsbDevice::Unknown;
    ConnectionPolicy::Presence presence_ = ConnectionPolicy::Presence::Unknown;
    ConnectionPolicy connection_;
    bool connectionOpen_ = false;
    bool appearanceOpen_ = false;
    bool startupEnabled_ = false;
    bool owned_ = false;
    std::string runnerPhase_;
    int attempt_ = 0;
    ULONGLONG launchDeadline_ = 0, stopDeadline_ = 0;
    ULONGLONG nextScan_ = 0;
    TaskController taskController_;

    bool settingsOpen_ = false;
    bool inputsOpen_ = false;
    bool logsOpen_ = false;
    bool miniMode_ = false;
    bool deviceLost_ = false;
    bool backdropActive_ = false;
    bool compositionMode_ = true;
    bool dwmCorners_ = false;
    bool startPending_ = false;
    bool stopPending_ = false;
    bool tailActive_ = false;
    bool runActive_ = false;
    bool trackingMouse_ = false;
    bool focusVisible_ = false;
    bool shuttingDown_ = false;

    Action hoverAction_ = Action::None;
    Action pressedAction_ = Action::None;
    Action focusAction_ = Action::None;
    std::array<float, kActionCount> hoverAmounts_{};
    std::array<float, kActionCount> hoverTargets_{};

    float dpiScale_ = 1.0f;
    UINT clientWidthPx_ = 1;
    UINT clientHeightPx_ = 1;
    double timeSeconds_ = 0.0;

    FILETIME statusBaseline_{};
    bool hasStatusBaseline_ = false;

    WINDOWPLACEMENT fullPlacement_{};
    LONG_PTR fullStyle_ = 0;
    LONG_PTR fullExStyle_ = 0;

    std::wstring settingsError_;

    std::vector<std::wstring> logLines_;
    std::size_t logScroll_ = 0;
    bool logFollow_ = true;
    std::wstring logStatus_;
    std::chrono::steady_clock::time_point logStatusUntil_{};
    std::chrono::steady_clock::time_point lastLogRefresh_{};

    std::chrono::steady_clock::time_point lastFrame_{};
    std::chrono::steady_clock::time_point lastLogPoll_{};
    std::chrono::steady_clock::time_point lastStatusPoll_{};
    std::chrono::steady_clock::time_point lastDeviceRetry_{};

    static constexpr UINT_PTR kTimerId = 1;
};

} // namespace sidecar::ui
