#pragma once

#include <windows.h>
#include "../src/OpenSidecarEncoder/DisplayInitProfilePath.h"
#include "InputControls.h"
#include "Theme.h"

#include <atomic>
#include <string>
#include <string_view>
#include <thread>

namespace sidecar::ui {

constexpr UINT kTaskResultMessage = WM_APP + 1;

enum class TaskOperation : WPARAM {
    None = 0,
    Start = 1,
    AutoStart = 2,
};

struct OpenSidecarPaths {
    std::wstring repoRoot;
    std::wstring artifactDirectory;
    std::wstring logPath;
    std::wstring probeOutputPath;
    std::wstring statusPath;
    std::wstring transcriptPath;
    bool RunnerActive() const;
    std::wstring SessionSetupError(
        const std::wstring& displayProfile = OpenSidecar::DisplayInitProfilePath()) const;

    static OpenSidecarPaths Resolve();
};

struct ProbeSettings {
    enum class Encoder {
        Auto,
        Hardware,
        Ffmpeg,
        Builtin,
        Gpu,
    };
    enum class Source {
        Desktop,
        TestPattern,
    };
    enum class Fit {
        Stretch,
        Fit,
        Crop,
    };
    enum class Resolution {
        Native,
        P1920x1440,
        P1440x1080,
        Answer,
    };

    Source source = Source::Desktop;
    Fit fit = Fit::Fit;
#if defined(_M_ARM64)
    Encoder encoder = Encoder::Auto;
    Resolution resolution = Resolution::P1440x1080;
#else
    Encoder encoder = Encoder::Ffmpeg;
    Resolution resolution = Resolution::Native;
#endif
    int fps = 30;
    int bitrateMbps = 12;
    bool sidecarBar = false;
    bool autoConnect = false;
    GlassLevel glass = GlassLevel::Tinted;
    InputProfile input;
    bool SaveInput(const std::wstring& repoRoot, std::wstring* error) const;

    static ProbeSettings Load(const std::wstring& repoRoot);
    bool Save(const std::wstring& repoRoot, std::wstring* error) const;
};

class TaskController {
public:
    explicit TaskController(std::wstring taskName = L"OpenSidecar-FirstFrame-Probe");
    ~TaskController();

    TaskController(const TaskController&) = delete;
    TaskController& operator=(const TaskController&) = delete;

    bool StartAsync(HWND notifyWindow, bool automatic);
    bool busy() const;
    void Wait();

    static bool RunScheduledTask(const std::wstring& taskName, DWORD* exitCode);

private:
    void Launch(HWND notifyWindow, TaskOperation operation);
    void JoinFinishedWorker();

    std::wstring taskName_;
    std::thread worker_;
    std::atomic<bool> busy_{false};
};

std::wstring JoinPath(std::wstring_view base, std::wstring_view child);
std::wstring StartupCommand(std::wstring_view executable);
bool StartsWithWindows();
bool SetStartWithWindows(bool enabled);
bool ReadTextFileUtf8(const std::wstring& path, std::string* text);
bool WriteTextFileUtf8(const std::wstring& path, std::string_view text);

} // namespace sidecar::ui
