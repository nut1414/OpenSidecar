#pragma once

#include <array>
#include "InputControls.h"
#include <string>

namespace sidecar::ui {

struct RectF {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;

    float Right() const { return x + w; }
    float Bottom() const { return y + h; }
    float CenterX() const { return x + w * 0.5f; }
    float CenterY() const { return y + h * 0.5f; }

    bool IsEmpty() const { return w <= 0.0f || h <= 0.0f; }
    bool Contains(float px, float py) const {
        return px >= x && py >= y && px < x + w && py < y + h;
    }
    bool Intersects(const RectF& other) const {
        return x < other.Right() && other.x < Right() && y < other.Bottom() && other.y < Bottom();
    }

    RectF Inflate(float amount) const {
        return RectF{x - amount, y - amount, w + amount * 2.0f, h + amount * 2.0f};
    }
    RectF Offset(float dx, float dy) const {
        return RectF{x + dx, y + dy, w, h};
    }
};

enum class Action : int {
    None = 0,
    Connect,
    MotionTest,
    OpenLogs,
    Settings,
    SettingsDone,
    EncoderAuto,
    EncoderHardware,
    EncoderFfmpeg,
    EncoderBuiltin,
    EncoderGpu,
    SourceDesktop,
    SourceTestsrc,
    FitStretch,
    FitFit,
    FitCrop,
    BarHide,
    BarShow,
    ResolutionNative,
    Resolution1920,
    Resolution1440,
    ResolutionAnswer,
    Fps30,
    Fps60,
    Fps50,
    Bitrate8,
    Bitrate12,
    Bitrate16,
    Bitrate20,
    Bitrate30,
    Bitrate36,
    Bitrate40,
    LogsCopy,
    LogsFolder,
    LogsClose,
    MiniMode,
    MiniRestore,
    MiniSettings,
    AutoConnect,
    CloseWindow,
    SettingsClose,
    VideoTab,
    InputTab,
    ConnectionTab,
    AutoOff,
    AutoOn,
    StartupOff,
    StartupOn,
    AppearanceTab,
    SurfaceSolid,
    SurfaceTinted,
    SurfaceGlass,
    InputFirst,
    Count = InputFirst + 4 * std::size(kInputControls),

};

inline constexpr std::array<Action, 3> kEncoderActions = {
#if defined(_M_ARM64)
    Action::EncoderAuto, Action::EncoderHardware, Action::EncoderFfmpeg
#else
    Action::EncoderFfmpeg, Action::EncoderBuiltin, Action::EncoderGpu
#endif
};

constexpr int kActionCount = static_cast<int>(Action::Count);

constexpr Action InputAction(size_t row, int choice) {
    return static_cast<Action>(static_cast<int>(Action::InputFirst) + static_cast<int>(row) * 4 + choice);
}

struct HitRegion {
    RectF rect;
    Action action = Action::None;
};

struct Layout {
    float width = 0.0f;
    float height = 0.0f;
    float dpiScale = 1.0f;
    bool compact = false;
    bool settingsOpen = false;
    bool inputsOpen = false;
    bool logsOpen = false;
    bool mini = false;

    float outerPadding = 20.0f;
    float sectionGap = 16.0f;
    float headerHeight = 56.0f;
    float footerHeight = 0.0f;
    float cardRadius = 22.0f;

    RectF header;
    RectF logo;
    RectF title;
    RectF subtitle;
    RectF statePill;
    RectF miniButton;
    RectF connectButton;

    RectF hero;
    RectF heroArt;
    RectF heroDeviceLabel;
    RectF heroDevice;
    RectF heroState;
    RectF heroTag;
    RectF heroFpsLabel;
    RectF heroFpsValue;
    RectF heroResolutionLabel;
    RectF heroResolutionValue;
    RectF heroLeftDivider;
    RectF heroStatsDivider;

    std::array<RectF, 4> metricCards;
    std::array<RectF, 4> metricLabels;
    std::array<RectF, 4> metricValues;
    std::array<RectF, 4> metricDetails;
    std::array<RectF, 4> metricDots;

    // First-page profile controls (resolution / frame rate / bitrate / encoder).
    std::array<RectF, 4> controlCards;
    std::array<RectF, 4> controlLabels;
    std::array<RectF, 4> controlTracks;
    std::array<RectF, 4> mainResolutionOptions;
    std::array<RectF, 3> mainFpsOptions;
    std::array<RectF, 7> mainBitrateOptions;
    std::array<RectF, 3> mainEncoderOptions;

    RectF footer;
    RectF statusLine;
    RectF logArea;
    std::array<RectF, 3> logRows;
    RectF buttonRow;
    std::array<RectF, 3> buttons;

    RectF settingsScrim;
    RectF settingsCard;
    RectF settingsTitle;
    RectF settingsSubtitle;
    std::array<RectF, 8> settingsLabels;
    std::array<RectF, 8> settingsControls;
    std::array<RectF, 3> encoderOptions;
    std::array<RectF, 2> sourceOptions;
    std::array<RectF, 4> resolutionOptions;
    std::array<RectF, 3> fpsOptions;
    std::array<RectF, 7> bitrateOptions;
    std::array<RectF, 3> fitOptions;
    std::array<RectF, 2> barOptions;
    std::array<RectF, 4> settingsTabs;
    std::array<RectF, 2> autoOptions, startupOptions;
    std::array<RectF, 3> glassOptions;
    std::array<std::array<RectF, 4>, std::size(kInputControls)> inputOptions;
    RectF settingsDone;
    RectF settingsNote;

    RectF logsScrim;
    RectF logsCard;
    RectF logsTitle;
    RectF logsSubtitle;
    RectF logsArea;
    RectF logsStatus;
    RectF logsCopy;
    RectF logsFolder;
    RectF logsClose;

    // Floating mini bar (same window, WS_POPUP when active).
    RectF miniBar;
    RectF miniLogo;
    RectF miniState;
    RectF miniDetail;
    RectF miniConnect;
    RectF miniAuto;
    RectF miniSettings;
    RectF miniClose;

    std::array<HitRegion, 56> hits;
    int hitCount = 0;
    int mainHitCount = 0;
    int overlayHitStart = -1;

    Action HitTest(float x, float y) const;
};

Layout ComputeLayout(
    float widthDip, float heightDip, float dpiScale, bool settingsOpen,
    bool logsOpen = false, bool inputsOpen = false, bool mini = false, bool connectionOpen = false,
    bool appearanceOpen = false);
bool ValidateLayout(const Layout& layout, std::string* error);

const char* ActionDebugName(Action action);

} // namespace sidecar::ui
