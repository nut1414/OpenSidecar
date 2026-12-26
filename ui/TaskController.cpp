#include "TaskController.h"
#include <shellapi.h>
#include <objbase.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <vector>

namespace sidecar::ui {
namespace {

bool FileExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool DirectoryExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool EnsureDirectory(const std::wstring& path) {
    if (DirectoryExists(path)) {
        return true;
    }
    if (CreateDirectoryW(path.c_str(), nullptr)) {
        return true;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS && DirectoryExists(path);
}

std::wstring ParentDirectory(const std::wstring& path) {
    const std::wstring::size_type slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return path;
    }
    if (slash == 0) {
        return path.substr(0, 1);
    }
    return path.substr(0, slash);
}

std::wstring ModulePath() {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        return std::wstring();
    }
    return std::wstring(buffer.data(), length);
}

std::wstring ModuleDirectory() { return ParentDirectory(ModulePath()); }

constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kStartupName[] = L"OpenSidecarUi";

std::wstring CurrentDirectory() {
    const DWORD required = GetCurrentDirectoryW(0, nullptr);
    if (required == 0) {
        return std::wstring();
    }
    std::vector<wchar_t> buffer(required + 1, L'\0');
    const DWORD length = GetCurrentDirectoryW(required + 1, buffer.data());
    if (length == 0 || length >= buffer.size()) {
        return std::wstring();
    }
    return std::wstring(buffer.data(), length);
}

std::string TrimAsciiWhitespace(std::string text) {
    const auto notSpace = [](unsigned char c) { return std::isspace(c) == 0; };
    const auto first = std::find_if(text.begin(), text.end(), notSpace);
    const auto last = std::find_if(text.rbegin(), text.rend(), notSpace).base();
    if (first >= last) {
        return std::string();
    }
    return std::string(first, last);
}

std::string LowerAscii(std::string text) {
    for (char& character : text) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
    return text;
}

} // namespace

std::wstring StartupCommand(std::wstring_view executable) {
    if (executable.empty()) return {};
    return L"\"" + std::wstring(executable) + L"\" --startup";
}

bool StartsWithWindows() {
    wchar_t value[261]{};
    DWORD size = sizeof(value);
    return RegGetValueW(HKEY_CURRENT_USER, kRunKey, kStartupName, RRF_RT_REG_SZ,
        nullptr, value, &size) == ERROR_SUCCESS && value[0] &&
        StartupCommand(ModulePath()) == value;
}

bool SetStartWithWindows(bool enabled) {
    if (!enabled) {
        if (!StartsWithWindows()) return true;
        return RegDeleteKeyValueW(HKEY_CURRENT_USER, kRunKey, kStartupName) == ERROR_SUCCESS;
    }
    const auto command = StartupCommand(ModulePath());
    if (command.empty() || command.size() > 260) return false;
    return RegSetKeyValueW(HKEY_CURRENT_USER, kRunKey, kStartupName, REG_SZ, command.c_str(),
        static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS &&
        StartsWithWindows();
}

std::wstring OpenSidecarPaths::SessionSetupError(const std::wstring& displayProfile) const {
    // Only check file attributes. The runner validates the media profile and
    // the native probe handles the user's pairing during an actual connection.
    const bool pairing =
        (FileExists(JoinPath(repoRoot, L".phase-a-private\\windows-import\\target.json")) &&
         FileExists(JoinPath(repoRoot, L".phase-a-private\\pairing-export\\identity-rapport-self-clone.dpapi"))) ||
        (FileExists(JoinPath(repoRoot, L"artifacts\\usb-debug\\credential-target.json")) &&
         FileExists(JoinPath(repoRoot, L"artifacts\\native-credentials\\paired-ipad.result.dpapi")));
    const bool display = FileExists((std::filesystem::path(repoRoot) / displayProfile).native());
    if (!pairing && !display) return L"Pairing and display profile needed";
    if (!pairing) return L"iPad pairing needed";
    if (!display) return L"Display profile needed";
    return {};
}

bool OpenSidecarPaths::RunnerActive() const {
    const auto lock = JoinPath(artifactDirectory, L"session.lock");
    HANDLE file = CreateFileW(lock.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_SHARING_VIOLATION;
    CloseHandle(file);
    return false;
}

std::wstring JoinPath(std::wstring_view base, std::wstring_view child) {
    if (base.empty()) {
        return std::wstring(child);
    }
    if (child.empty()) {
        return std::wstring(base);
    }
    std::wstring result(base);
    if (result.back() != L'\\' && result.back() != L'/') {
        result.push_back(L'\\');
    }
    result.append(child);
    return result;
}

bool ReadTextFileUtf8(const std::wstring& path, std::string* text) {
    if (text == nullptr) {
        return false;
    }
    text->clear();
    HANDLE handle = CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart < 0 ||
        size.QuadPart > 4 * 1024 * 1024) {
        CloseHandle(handle);
        return false;
    }
    const std::size_t length = static_cast<std::size_t>(size.QuadPart);
    std::string buffer(length, '\0');
    DWORD bytesRead = 0;
    if (length > 0 &&
        !ReadFile(handle, buffer.data(), static_cast<DWORD>(length), &bytesRead, nullptr)) {
        CloseHandle(handle);
        return false;
    }
    CloseHandle(handle);
    buffer.resize(bytesRead);
    if (buffer.size() >= 3 && static_cast<unsigned char>(buffer[0]) == 0xEF &&
        static_cast<unsigned char>(buffer[1]) == 0xBB &&
        static_cast<unsigned char>(buffer[2]) == 0xBF) {
        buffer.erase(0, 3);
    }
    *text = std::move(buffer);
    return true;
}

bool WriteTextFileUtf8(const std::wstring& path, std::string_view text) {
    HANDLE handle = CreateFileW(
        path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    bool success = true;
    if (!text.empty()) {
        success = WriteFile(
                      handle, text.data(), static_cast<DWORD>(text.size()), &written,
                      nullptr) != 0 &&
                  written == text.size();
    }
    CloseHandle(handle);
    return success;
}

OpenSidecarPaths OpenSidecarPaths::Resolve() {
    OpenSidecarPaths paths;
    std::wstring directory = ModuleDirectory();
    if (directory.empty()) {
        directory = CurrentDirectory();
    }
    for (int depth = 0; depth < 10 && !directory.empty(); ++depth) {
        if (FileExists(JoinPath(directory, L"scripts\\build-native-probe.ps1")) &&
            FileExists(JoinPath(directory, L"OpenSidecar.sln"))) {
            paths.repoRoot = directory;
            break;
        }
        const std::wstring parent = ParentDirectory(directory);
        if (parent == directory) {
            break;
        }
        directory = parent;
    }
    if (paths.repoRoot.empty()) {
        const std::wstring current = CurrentDirectory();
        if (!current.empty() && DirectoryExists(JoinPath(current, L"scripts"))) {
            paths.repoRoot = current;
        } else {
            paths.repoRoot = ModuleDirectory();
        }
    }
    paths.artifactDirectory = JoinPath(paths.repoRoot, L"artifacts\\usb-debug");
    paths.logPath = JoinPath(paths.artifactDirectory, L"first-frame-current-usb.log");
    // The runner redirects the live probe stdout here and only appends it to
    // the main report when the probe exits; the UI tails this file for live
    // status during long sessions.
    paths.probeOutputPath = paths.logPath + L".rdlink-verify.out";
    paths.statusPath = JoinPath(paths.artifactDirectory, L"first-frame-task-status.json");
    paths.transcriptPath = JoinPath(paths.artifactDirectory, L"first-frame-task-transcript.log");
    return paths;
}

ProbeSettings ProbeSettings::Load(const std::wstring& repoRoot) {
    ProbeSettings settings;
    const std::wstring artifactDirectory = JoinPath(repoRoot, L"artifacts\\usb-debug");

    std::string text;
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"input-kind.txt"), &text))
        settings.input = InputProfile::Decode(text);
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-encoder-kind.txt"), &text)) {
        const std::string encoder = LowerAscii(TrimAsciiWhitespace(text));
#if defined(_M_ARM64)
        if (encoder == "hardware") settings.encoder = Encoder::Hardware;
        else if (encoder == "ffmpeg") settings.encoder = Encoder::Ffmpeg;
#else
        settings.encoder = (encoder == "builtin" || encoder == "mft")
                               ? Encoder::Builtin
                               : Encoder::Ffmpeg;
#endif
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-source-kind.txt"), &text)) {
        settings.source = LowerAscii(TrimAsciiWhitespace(text)) == "testsrc"
                              ? Source::TestPattern
                              : Source::Desktop;
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-fit-kind.txt"), &text)) {
        const std::string fit = LowerAscii(TrimAsciiWhitespace(text));
        if (fit == "stretch") {
            settings.fit = Fit::Stretch;
        } else if (fit == "crop") {
            settings.fit = Fit::Crop;
        } else {
            settings.fit = Fit::Fit;
        }
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"sidecar-bar-kind.txt"), &text)) {
        const std::string bar = LowerAscii(TrimAsciiWhitespace(text));
        settings.sidecarBar = bar == "show" || bar == "true" || bar == "1";
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"autoconnect-kind.txt"), &text)) {
        const std::string autoConnect = LowerAscii(TrimAsciiWhitespace(text));
        settings.autoConnect =
            autoConnect == "on" || autoConnect == "true" || autoConnect == "1";
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"glass-kind.txt"), &text)) {
        const std::string glass = LowerAscii(TrimAsciiWhitespace(text));
        if (glass == "solid") {
            settings.glass = GlassLevel::Solid;
        } else if (glass == "glass") {
            settings.glass = GlassLevel::Glass;
        } else {
            settings.glass = GlassLevel::Tinted;
        }
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-geometry-kind.txt"), &text)) {
        const std::string geometry = LowerAscii(TrimAsciiWhitespace(text));
        if (geometry == "1920x1440") {
            settings.resolution = Resolution::P1920x1440;
        } else if (geometry == "1440x1080") {
            settings.resolution = Resolution::P1440x1080;
        } else if (geometry == "answer") {
            settings.resolution = Resolution::Answer;
        } else {
            settings.resolution = Resolution::Native;
        }
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-fps-kind.txt"), &text)) {
        settings.fps = TrimAsciiWhitespace(text) == "60" ? 60 : (TrimAsciiWhitespace(text) == "50" ? 50 : 30);
    }
    if (ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-bitrate-kind.txt"), &text)) {
        const long value = std::strtol(TrimAsciiWhitespace(text).c_str(), nullptr, 10);
        if (value >= 8'000'000 && value <= 40'000'000) {
            settings.bitrateMbps = static_cast<int>(value / 1'000'000);
        }
    }
    const bool gpuCapture =
        ReadTextFileUtf8(JoinPath(artifactDirectory, L"avc-capture-kind.txt"), &text) &&
        LowerAscii(TrimAsciiWhitespace(text)) == "gpu";
    if (gpuCapture) {
#if defined(_M_ARM64)
        // A saved NVENC profile cannot drive a Snapdragon encoder.
        settings.encoder = Encoder::Auto;
        settings.source = Source::Desktop;
#else
        settings.encoder = Encoder::Gpu;
        settings.source = Source::Desktop;
        settings.resolution = Resolution::Answer;
#endif
    }
    return settings;
}

bool ProbeSettings::SaveInput(const std::wstring& repoRoot, std::wstring* error) const {
    const auto artifacts = JoinPath(repoRoot, L"artifacts");
    const auto directory = JoinPath(artifacts, L"usb-debug");
    const auto path = JoinPath(directory, L"input-kind.txt");
    const auto next = path + L".tmp";
    if (!EnsureDirectory(artifacts) || !EnsureDirectory(directory) ||
        !WriteTextFileUtf8(next, input.Encode() + "\n") ||
        !MoveFileExW(next.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        if (error) *error = L"Could not save input controls.";
        return false;
    }
    return true;
}

bool ProbeSettings::Save(const std::wstring& repoRoot, std::wstring* error) const {
    const std::wstring artifactRoot = JoinPath(repoRoot, L"artifacts");
    const std::wstring artifactDirectory = JoinPath(artifactRoot, L"usb-debug");
    if (!EnsureDirectory(artifactRoot) || !EnsureDirectory(artifactDirectory)) {
        if (error != nullptr) {
            *error = L"Could not create the artifacts directory.";
        }
        return false;
    }

    const std::wstring encoderPath = JoinPath(artifactDirectory, L"avc-encoder-kind.txt");
#if defined(_M_ARM64)
    const char* encoderValue = encoder == Encoder::Hardware ? "hardware\n" :
        encoder == Encoder::Ffmpeg ? "ffmpeg\n" : "auto\n";
    constexpr const char* captureValue = "cpu\n";
#else
    const char* encoderValue = encoder != Encoder::Builtin ? "nvenc\n" : "builtin\n";
    const char* captureValue = encoder == Encoder::Gpu ? "gpu\n" : "cpu\n";
#endif
    if (!WriteTextFileUtf8(JoinPath(artifactDirectory, L"avc-capture-kind.txt"), captureValue) ||
        !WriteTextFileUtf8(encoderPath, encoderValue)) {
        if (error != nullptr) {
            *error = L"Could not write the encoder setting.";
        }
        return false;
    }

    const std::wstring sourcePath = JoinPath(artifactDirectory, L"avc-source-kind.txt");
    const char* sourceValue = source == Source::TestPattern ? "testsrc\n" : "desktop\n";
    if (!WriteTextFileUtf8(sourcePath, sourceValue)) {
        if (error != nullptr) {
            *error = L"Could not write the source setting.";
        }
        return false;
    }

    const std::wstring fitPath = JoinPath(artifactDirectory, L"avc-fit-kind.txt");
    const char* fitValue = "fit\n";
    if (fit == Fit::Stretch) {
        fitValue = "stretch\n";
    } else if (fit == Fit::Crop) {
        fitValue = "crop\n";
    }
    if (!WriteTextFileUtf8(fitPath, fitValue)) {
        if (error != nullptr) {
            *error = L"Could not write the fit setting.";
        }
        return false;
    }

    const std::wstring barPath = JoinPath(artifactDirectory, L"sidecar-bar-kind.txt");
    if (!WriteTextFileUtf8(barPath, sidecarBar ? "show\n" : "hide\n")) {
        if (error != nullptr) {
            *error = L"Could not write the Sidecar bar setting.";
        }
        return false;
    }

    const std::wstring autoConnectPath =
        JoinPath(artifactDirectory, L"autoconnect-kind.txt");
    if (!WriteTextFileUtf8(autoConnectPath, autoConnect ? "on\n" : "off\n")) {
        if (error != nullptr) {
            *error = L"Could not write the auto-connect setting.";
        }
        return false;
    }

    const std::wstring glassPath = JoinPath(artifactDirectory, L"glass-kind.txt");
    const char* glassValue = glass == GlassLevel::Solid ? "solid\n"
        : glass == GlassLevel::Glass ? "glass\n" : "tinted\n";
    if (!WriteTextFileUtf8(glassPath, glassValue)) {
        if (error != nullptr) {
            *error = L"Could not write the surface glass setting.";
        }
        return false;
    }

    const std::wstring geometryPath =
        JoinPath(artifactDirectory, L"avc-geometry-kind.txt");
    const char* geometryValue = "native\n";
    if (resolution == Resolution::P1920x1440) {
        geometryValue = "1920x1440\n";
    } else if (resolution == Resolution::P1440x1080) {
        geometryValue = "1440x1080\n";
    } else if (resolution == Resolution::Answer) {
        geometryValue = "answer\n";
    }
    if (!WriteTextFileUtf8(geometryPath, geometryValue)) {
        if (error != nullptr) {
            *error = L"Could not write the resolution setting.";
        }
        return false;
    }

    const std::wstring fpsPath = JoinPath(artifactDirectory, L"avc-fps-kind.txt");
    if (!WriteTextFileUtf8(fpsPath, fps >= 60 ? "60\n" : fps == 50 ? "50\n" : "30\n")) {
        if (error != nullptr) {
            *error = L"Could not write the frame rate setting.";
        }
        return false;
    }

    const std::wstring bitratePath =
        JoinPath(artifactDirectory, L"avc-bitrate-kind.txt");
    const int clampedBitrate = bitrateMbps < 8 ? 8 : (bitrateMbps > 40 ? 40 : bitrateMbps);
    char bitrateText[32]{};
    snprintf(bitrateText, sizeof(bitrateText), "%d000000\n", clampedBitrate);
    if (!WriteTextFileUtf8(bitratePath, bitrateText)) {
        if (error != nullptr) {
            *error = L"Could not write the bitrate setting.";
        }
        return false;
    }

    // A UI-managed session stays up until Disconnect is pressed.
    if (!WriteTextFileUtf8(JoinPath(artifactDirectory, L"avc-seconds.txt"), "86400\n")) {
        if (error != nullptr) {
            *error = L"Could not write the session duration setting.";
        }
        return false;
    }
    if (error != nullptr) {
        error->clear();
    }
    return true;
}

TaskController::TaskController(std::wstring taskName) : taskName_(std::move(taskName)) {}

TaskController::~TaskController() {
    Wait();
}

bool TaskController::StartAsync(HWND notifyWindow, bool automatic) {
    if (busy_.load()) {
        return false;
    }
    JoinFinishedWorker();
    if (busy_.exchange(true)) {
        return false;
    }
    Launch(notifyWindow, automatic ? TaskOperation::AutoStart : TaskOperation::Start);
    return true;
}

bool TaskController::busy() const {
    return busy_.load();
}

void TaskController::Wait() {
    if (worker_.joinable()) {
        worker_.join();
    }
}

void TaskController::JoinFinishedWorker() {
    if (worker_.joinable() && !busy_.load()) {
        worker_.join();
    }
}

void TaskController::Launch(HWND notifyWindow, TaskOperation operation) {
    worker_ = std::thread([this, notifyWindow, operation]() {
        DWORD exitCode = 1;
        bool success = RunScheduledTask(taskName_, &exitCode);
        // A missing or inaccessible task can still be launched interactively.
        // Only the runner gets the normal Windows elevation prompt.
        if (!success && operation == TaskOperation::Start && exitCode != ERROR_TIMEOUT) {
            const auto paths = OpenSidecarPaths::Resolve();
            const auto runner = JoinPath(paths.repoRoot, L"scripts\\run-first-frame-probe-elevated.ps1");
            wchar_t system[MAX_PATH]{};
            const UINT length = GetSystemDirectoryW(system, MAX_PATH);
            if (length && length < MAX_PATH && FileExists(runner)) {
                const auto shell = JoinPath(system, L"WindowsPowerShell\\v1.0\\powershell.exe");
                const std::wstring args = L"-NoProfile -File \"" + runner + L"\"";
                const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
                SHELLEXECUTEINFOW launch{};
                launch.cbSize = sizeof(launch);
                launch.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                launch.lpVerb = L"runas";
                launch.lpFile = shell.c_str();
                launch.lpParameters = args.c_str();
                launch.lpDirectory = paths.repoRoot.c_str();
                launch.nShow = SW_SHOWNORMAL;
                if (ShellExecuteExW(&launch) && launch.hProcess) {
                    success = WaitForSingleObject(launch.hProcess, 1800) == WAIT_TIMEOUT;
                    CloseHandle(launch.hProcess);
                }
                if (SUCCEEDED(com)) CoUninitialize();
            }
        }
        busy_.store(false);
        if (notifyWindow != nullptr && IsWindow(notifyWindow)) {
            PostMessageW(
                notifyWindow, kTaskResultMessage, static_cast<WPARAM>(operation),
                success ? 1 : 0);
        }
    });
}

bool TaskController::RunScheduledTask(const std::wstring& taskName, DWORD* exitCode) {
    if (exitCode != nullptr) {
        *exitCode = 1;
    }
    std::vector<wchar_t> systemDirectory(MAX_PATH + 1, L'\0');
    UINT length = GetSystemDirectoryW(systemDirectory.data(), MAX_PATH);
    if (length == 0 || length > MAX_PATH) {
        return false;
    }
    const std::wstring executable =
        JoinPath(std::wstring(systemDirectory.data(), length), L"schtasks.exe");
    std::wstring commandLine = L"\"" + executable + L"\" /Run /TN \"" + taskName + L"\"";
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(
            executable.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        if (exitCode != nullptr) {
            *exitCode = GetLastError();
        }
        return false;
    }
    const DWORD waitResult = WaitForSingleObject(process.hProcess, 15000);
    DWORD processExitCode = 1;
    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(process.hProcess, 1);
        processExitCode = ERROR_TIMEOUT;
    } else if (waitResult == WAIT_OBJECT_0) {
        GetExitCodeProcess(process.hProcess, &processExitCode);
    } else {
        processExitCode = GetLastError();
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (exitCode != nullptr) {
        *exitCode = processExitCode;
    }
    return waitResult == WAIT_OBJECT_0 && processExitCode == 0;
}

} // namespace sidecar::ui
