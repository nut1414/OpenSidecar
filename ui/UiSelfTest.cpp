#include "LiveStats.h"
#include "BrandAssets.h"
#include "JsonLineParser.h"
#include "Layout.h"
#include "StatusModel.h"
#include "TaskController.h"
#include "Theme.h"

#include <windows.h>

#include <chrono>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

namespace sidecar::ui {
namespace {

int g_checks = 0;
int g_failures = 0;

void EnsureConsole() {
    const HANDLE standardOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    if (standardOutput != nullptr && standardOutput != INVALID_HANDLE_VALUE) {
        return;
    }
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        if (!AllocConsole()) {
            return;
        }
    }
    FILE* stream = nullptr;
    freopen_s(&stream, "CONOUT$", "w", stdout);
    freopen_s(&stream, "CONOUT$", "w", stderr);
    SetConsoleOutputCP(CP_UTF8);
}

void Check(bool condition, const char* name, const std::string& detail = std::string()) {
    ++g_checks;
    if (!condition) {
        ++g_failures;
        std::printf("[FAIL] %s", name);
        if (!detail.empty()) {
            std::printf(" (%s)", detail.c_str());
        }
        std::printf("\n");
    }
}

void CheckParserValid(const char* name, const char* line) {
    JsonObject object;
    std::string error;
    const bool parsed = JsonObject::Parse(line, &object, &error);
    Check(parsed, name, error);
}

void CheckParserInvalid(const char* name, const char* line) {
    JsonObject object;
    std::string error;
    const bool parsed = JsonObject::Parse(line, &object, &error);
    Check(!parsed, name);
}

void RunParserTests() {
    const char* validLines[] = {
        R"({"rdlink_tcp":"connected","rdlink_pairverify":"verified","m1_sent":true,"sidecar_admitted":false})",
        R"({"usb_relay_display_probe":true,"relay_open_sent":true,"display_request_sent":false,"display_accept_correlated":false,"matching_relay_packets":2,"peer_closed":true,"video_sent":false})",
        R"({"rdlink_inbound_streams":true,"hid_tcp_accepted":true,"hid_msgs":0,"hid_read_failures":2,"udp_accepted":true,"udp_local_port":53501,"udp_peer_port":50996,"other_request_ids":""})",
        R"({"ffmpeg_avc":true,"src_w":1920,"src_h":1080,"out_w":1288,"out_h":1024,"synthetic":true})",
        R"({"usb_avc_media_stream":true,"avc_session_hr":"0x00000000","enc_w":1288,"enc_h":1024,"rtp_packets_written":15536,"rtcp_sender_reports":60,"srtcp_index":60,"video_sent":true})",
        R"({"rdlink_stream_start":true,"index":0})",
        R"({"avc_capture_motion":true,"frame":885,"changed_samples":18})",
        R"({"nested":{"key":[1,2,{"ok":true}]},"nothing":null,"number":-12.5e2})",
        R"({"escaped":"quote:\" slash:/ tab:\t unicode:\u00E9"})",
    };
    for (const char* line : validLines) {
        CheckParserValid("valid JSON fixture", line);
    }

    const char* invalidLines[] = {
        "",
        "not json",
        R"({"a":})",
        R"({"a":"unterminated})",
        R"({"a":1}x)",
        R"({"a":tru})",
        R"({"a":01})",
        R"({"a":1,})",
        R"([1,2,3])",
        R"({"a":"\q"})",
        R"({"a":1)",
        R"({"a":1 "b":2})",
    };
    for (const char* line : invalidLines) {
        CheckParserInvalid("malformed JSON rejected", line);
    }

    JsonObject object;
    std::string error;
    const char* relayLine =
        R"({"usb_relay_display_probe":true,"display_accept_correlated":true,"matching_relay_packets":2})";
    if (JsonObject::Parse(relayLine, &object, &error)) {
        bool accepted = false;
        std::uint64_t packets = 0;
        Check(object.GetBool("display_accept_correlated", &accepted) && accepted,
              "boolean field parsed");
        Check(object.GetUInt64("matching_relay_packets", &packets) && packets == 2,
              "integer field parsed");
    } else {
        Check(false, "relay JSON parsed", error);
    }

    const char* statusText = R"({
        "Started":  "2026-12-10T00:45:53.9308866+01:00",
        "Finished": "2026-12-10T00:48:06.2869935+01:00",
        "ExitCode": 0,
        "Error": null
    })";
    JsonObject status;
    if (JsonObject::Parse(statusText, &status, &error)) {
        std::string finished;
        int exitCode = -1;
        Check(status.GetString("Finished", &finished) && !finished.empty(),
              "task status finished parsed");
        Check(status.GetInt("ExitCode", &exitCode) && exitCode == 0,
              "task status exit code parsed");
    } else {
        Check(false, "task status JSON parsed", error);
    }
}

void RunModelTests() {
    StatusModel model;
    const auto now = std::chrono::steady_clock::now();
    model.BeginRun(now);
    Check(model.Snapshot().overall == OverallState::Starting, "model starts in Starting");

    model.ApplyLogLine(
        R"({"rdlink_tcp":"connected","rdlink_pairverify":"verified","m1_sent":true,"sidecar_admitted":false,"video_verified":false})");
    Check(model.rdlinkTcpConnected(), "model tracks RDLink TCP");
    Check(model.pairVerifyVerified(), "model tracks Pair-Verify");
    Check(model.Snapshot().overall == OverallState::Connected, "model shows Connected");

    model.ApplyLogLine(
        R"({"usb_relay_display_probe":true,"relay_open_sent":true,"display_request_sent":true,"display_accept_correlated":true,"matching_relay_packets":7,"peer_closed":false,"video_sent":false})");
    Check(model.displayAccepted(), "model tracks display acceptance");
    Check(model.matchingRelayPackets() == 7, "model tracks relay packet count");
    Check(model.Snapshot().overall == OverallState::Display, "model shows Display");

    model.ApplyLogLine(
        R"({"ffmpeg_avc":true,"src_w":1920,"src_h":1080,"out_w":1288,"out_h":1024,"synthetic":true})");
    model.ApplyLogLine(
        R"({"usb_avc_media_stream":true,"enc_w":1288,"enc_h":1024,"rtp_packets_written":15536,"rtcp_sender_reports":60,"srtcp_index":60,"video_sent":true})");
    Check(model.videoSent(), "model tracks video_sent");
    const StatusSnapshot streaming = model.Snapshot();
    Check(streaming.overall == OverallState::Streaming, "model shows Streaming");
    Check(streaming.resolutionText == L"1288 \u00D7 1024", "model shows resolution");
    Check(streaming.rtcpValue == L"60 reports", "model shows RTCP report count");
    Check(streaming.fpsText == L"\u2014", "model FPS unknown before samples");

    model.ApplyLogLine(R"({"avc_capture_motion":true,"frame":100,"changed_samples":1})");
    model.CommitPoll(now);
    model.ApplyLogLine(R"({"avc_capture_motion":true,"frame":150,"changed_samples":1})");
    model.CommitPoll(now + std::chrono::seconds(1));
    Check(model.Snapshot().fpsText == L"50", "model estimates FPS from motion frames");

    model.ApplyTaskStatus(true, true, 0);
    Check(model.Snapshot().overall == OverallState::Finished, "model shows Finished");

    StatusModel failure;
    failure.BeginRun(now);
    failure.ApplyTaskStatus(true, true, 3);
    Check(failure.Snapshot().overall == OverallState::Error, "model reports task failure");

    StatusModel running;
    running.BeginRun(now);
    running.SetRunActive(true);
    running.SetTaskError(L"Stop failed.", true);
    Check(running.Snapshot().overall == OverallState::Error, "stop failure visible");
    Check(running.Snapshot().canStop, "stop failure keeps stop available");

    model.ApplyLogLine("{malformed");
    Check(true, "malformed log line does not crash");
}

void RunSanitizerTests() {
    const std::string dirty =
        R"({"peer_address":"192.0.2.10","note":"contact 2001:db8::1 and 02:00:5e:10:00:01",)"
        R"("udid":"0123456789abcdef0123456789abcdef01234567",)"
        R"("uuid":"123e4567-e89b-12d3-a456-426614174000",)"
        R"("path":"C:\\Users\\SyntheticUser\\secret.txt"})";
    const std::wstring clean = SanitizeLogLine(dirty);
    Check(clean.find(L"192.0.2.10") == std::wstring::npos, "sanitizer removes IPv4");
    Check(clean.find(L"2001:db8::1") == std::wstring::npos, "sanitizer removes IPv6");
    Check(clean.find(L"02:00:5e:10:00:01") == std::wstring::npos, "sanitizer removes MAC");
    Check(clean.find(L"0123456789abcdef0123456789abcdef01234567") == std::wstring::npos,
          "sanitizer removes UDID-like hex");
    Check(clean.find(L"123e4567-e89b-12d3-a456-426614174000") == std::wstring::npos,
          "sanitizer removes UUID");
    Check(clean.find(L"SyntheticUser") == std::wstring::npos, "sanitizer removes user path");
    Check(clean.find(L"<ip>") != std::wstring::npos, "sanitizer marks IPs");
    Check(!SanitizeLogLine(std::string(9000, 'x')).empty(),
          "oversized line returns a placeholder");
}

void RunThemeTests() {
    const D2D1_COLOR_F accent = MakeColor(kAccentHex);
    Check(std::fabs(accent.r - 255.0f / 255.0f) < 0.0001f, "accent red channel");
    Check(std::fabs(accent.g - 108.0f / 255.0f) < 0.0001f, "accent green channel");
    Check(std::fabs(accent.b - 75.0f / 255.0f) < 0.0001f, "accent blue channel");
    const Palette dark = MakePalette(ThemeMode::Dark);
    const Palette light = MakePalette(ThemeMode::Light);
    Check(dark.textPrimary.r > light.textPrimary.r, "dark/light palettes differ");
    Check(light.cardTop.a > dark.cardTop.a, "light cards are more opaque");
    Check(std::wstring(ThemeModeName(ThemeMode::Dark)) == L"Dark", "dark theme name");
    Check(
        std::fabs(light.windowBase.r - 250.0f / 255.0f) < 0.0001f &&
            std::fabs(light.windowBase.g - 245.0f / 255.0f) < 0.0001f &&
            std::fabs(light.windowBase.b - 238.0f / 255.0f) < 0.0001f,
        "light base uses brand cream");
    Check(
        std::fabs(dark.windowBase.r - 8.0f / 255.0f) < 0.0001f &&
            std::fabs(dark.windowBase.g - 38.0f / 255.0f) < 0.0001f,
        "dark base uses deep teal");
    Check(light.onAccent.r < 0.10f && light.onAccent.g < 0.30f,
          "accent text uses deep teal");
    Check(light.segmentSelected.r > 0.90f && light.segmentSelected.b < 0.40f,
          "selected segments use brand coral");
    Check(std::fabs(light.heroTop.r - 8.0f / 255.0f) < 0.0001f &&
              std::fabs(light.heroTop.g - 70.0f / 255.0f) < 0.0001f &&
              std::fabs(light.heroTop.b - 83.0f / 255.0f) < 0.0001f,
          "hero uses deep teal");
    const Palette solid = MakePalette(ThemeMode::Light, GlassLevel::Solid);
    const Palette tinted = MakePalette(ThemeMode::Light, GlassLevel::Tinted);
    const Palette glass = MakePalette(ThemeMode::Light, GlassLevel::Glass);
    Check(solid.cardTop.a > tinted.cardTop.a && tinted.cardTop.a > glass.cardTop.a,
          "surface glass lowers card opacity");
    Check(solid.windowBase.a > tinted.windowBase.a &&
              tinted.windowBase.a > glass.windowBase.a,
          "surface glass lowers window opacity");
}

void CheckLayoutAt(float width, float height, float dpiScale, const char* label) {
    Layout layout = ComputeLayout(width, height, dpiScale, false);
    std::string error;
    Check(ValidateLayout(layout, &error), label, error);
    Check(layout.footer.Bottom() <= height + 0.01f, "footer visible");
    Check(layout.footer.y >= 0.0f, "footer inside client");
    Check(layout.hero.Bottom() <= layout.metricCards[0].y + 0.01f, "hero precedes metrics");

    for (size_t i = 0; i < 4; ++i) {
        Check(layout.metricCards[i].y == layout.metricCards[0].y, "fixed stats row");
        Check(layout.metricCards[i].Bottom() <= layout.controlCards[0].y, "profile below stats");
        Check(!layout.metricDetails[i].IsEmpty(), "secondary counters stay visible");
        Check(layout.controlCards[i].Bottom() <= layout.footer.y, "profile above footer");
    }
    Check(layout.logo.h > 0.0f &&
              std::fabs(layout.logo.w / layout.logo.h - assets::kBrandIconAspect) < 0.01f,
          "brand icon keeps its production aspect");
    Check(!layout.heroArt.IsEmpty(), "hero illustration scales into the layout");
    Check(layout.heroDevice.Right() <= layout.heroArt.x + 0.01f,
          "hero text clears the illustration");
    Check(layout.HitTest(layout.connectButton.CenterX(), layout.connectButton.CenterY()) ==
              Action::Connect,
          "connect hit target");
    Check(layout.HitTest(layout.buttons[2].CenterX(), layout.buttons[2].CenterY()) ==
              Action::MotionTest, "motion test hit target");
    Check(layout.HitTest(layout.buttons[0].CenterX(), layout.buttons[0].CenterY()) ==
              Action::OpenLogs,
          "open logs hit target");
    Check(layout.HitTest(layout.buttons[1].CenterX(), layout.buttons[1].CenterY()) ==
              Action::Settings,
          "settings hit target");
    Check(layout.HitTest(layout.miniButton.CenterX(), layout.miniButton.CenterY()) ==
              Action::MiniMode,
          "mini mode hit target");
}

void RunLayoutTests() {
    const float widths[] = {600.0f, 900.0f, 1400.0f};
    const float dpiScales[] = {1.0f, 1.5f, 2.0f};
    for (float width : widths) {
        for (float dpiScale : dpiScales) {
            const float height = width < 900.0f ? 520.0f : 720.0f;
            const std::string label =
                "layout " + std::to_string(static_cast<int>(width)) + "x" +
                std::to_string(static_cast<int>(height)) + " dpi " +
                std::to_string(static_cast<int>(dpiScale * 10.0f));
            CheckLayoutAt(width, height, dpiScale, label.c_str());
        }
    }
    CheckLayoutAt(900.0f, 520.0f, 1.0f, "tight 900x520 layout");
    CheckLayoutAt(720.0f, 520.0f, 1.0f, "minimum 720x520 layout");

    const Layout base = ComputeLayout(1400.0f, 720.0f, 1.0f, false);
    const Layout scaled = ComputeLayout(1400.0f, 720.0f, 2.0f, false);
    Check(std::fabs(base.hero.x - scaled.hero.x) < 0.01f, "layout is DPI independent");
    Check(std::fabs(base.footer.y - scaled.footer.y) < 0.01f, "footer is DPI independent");

    Layout settings = ComputeLayout(600.0f, 520.0f, 1.0f, true);
    std::string error;
    Check(ValidateLayout(settings, &error), "settings layout valid", error);
    Check(settings.settingsOpen, "settings overlay open");
    for (float scale : { 1.0f, 1.5f, 2.0f }) {
        const auto connection = ComputeLayout(600, 520, scale, true, false, false, false, true);
        Check(ValidateLayout(connection, &error), "connection layout", error);
        const auto hit = [&](const RectF& r) { return connection.HitTest(r.CenterX(), r.CenterY()); };
        Check(hit(connection.settingsTabs[2]) == Action::ConnectionTab, "connection tab");
        Check(hit(connection.autoOptions[0]) == Action::AutoOff &&
              hit(connection.autoOptions[1]) == Action::AutoOn, "auto controls");
        Check(hit(connection.startupOptions[0]) == Action::StartupOff &&
              hit(connection.startupOptions[1]) == Action::StartupOn, "startup controls");
        const auto appearance =
            ComputeLayout(600, 520, scale, true, false, false, false, false, true);
        Check(ValidateLayout(appearance, &error), "appearance layout", error);
        const auto appearanceHit = [&](const RectF& r) {
            return appearance.HitTest(r.CenterX(), r.CenterY());
        };
        Check(appearanceHit(appearance.settingsTabs[3]) == Action::AppearanceTab,
              "appearance tab");
        Check(appearanceHit(appearance.glassOptions[0]) == Action::SurfaceSolid &&
              appearanceHit(appearance.glassOptions[1]) == Action::SurfaceTinted &&
              appearanceHit(appearance.glassOptions[2]) == Action::SurfaceGlass,
              "surface opacity controls");
        const auto input = ComputeLayout(600.0f, 520.0f, scale, true, false, true);
        Check(ValidateLayout(input, &error), "input overlay layout", error);
        const auto& tab = input.settingsTabs[1];
        Check(settings.HitTest(tab.CenterX(), tab.CenterY()) == Action::InputTab, "input tab");
        for (size_t row = 0; row < std::size(kInputControls); ++row) {
            for (int i = 0; i < kInputControls[row].count; ++i) {
                const auto& cell = input.inputOptions[row][static_cast<size_t>(i)];
                Check(input.HitTest(cell.CenterX(), cell.CenterY()) == InputAction(row, i),
                    "input choice hit target");
                InputProfile profile{};
                ChooseInput(profile, row, i);
                Check(SelectedInput(profile, row) == i, "input choice selection");
            }
        }
    }
    for (size_t i = 0; i < kEncoderActions.size(); ++i) {
        const auto& control = settings.encoderOptions[i];
        const auto& mainControl = base.mainEncoderOptions[i];
        Check(settings.HitTest(control.CenterX(), control.CenterY()) == kEncoderActions[i],
            "settings encoder option hit target");
        Check(base.HitTest(mainControl.CenterX(), mainControl.CenterY()) == kEncoderActions[i],
            "main encoder option hit target");
    }
    Check(settings.HitTest(
              settings.resolutionOptions[1].CenterX(),
              settings.resolutionOptions[1].CenterY()) == Action::Resolution1920,
          "resolution option hit target");
    Check(settings.HitTest(
              settings.resolutionOptions[3].CenterX(),
              settings.resolutionOptions[3].CenterY()) == Action::ResolutionAnswer,
          "answer resolution hit target");
    Check(settings.HitTest(
              settings.fpsOptions[2].CenterX(), settings.fpsOptions[2].CenterY()) ==
              Action::Fps60,
          "frame rate option hit target");
    Check(settings.HitTest(settings.fpsOptions[1].CenterX(), settings.fpsOptions[1].CenterY())
        == Action::Fps50, "50 FPS target");
    Check(settings.HitTest(settings.bitrateOptions[6].CenterX(), settings.bitrateOptions[6].CenterY())
        == Action::Bitrate40, "40 Mbps target");
    Check(settings.HitTest(
              settings.bitrateOptions[2].CenterX(),
              settings.bitrateOptions[2].CenterY()) == Action::Bitrate16,
          "bitrate option hit target");
    Check(settings.HitTest(
              settings.fitOptions[2].CenterX(), settings.fitOptions[2].CenterY()) ==
              Action::FitCrop,
          "fit option hit target");

    Check(base.HitTest(
              base.mainResolutionOptions[1].CenterX(),
              base.mainResolutionOptions[1].CenterY()) == Action::Resolution1920,
          "first-page resolution hit target");
    Check(base.HitTest(
              base.mainFpsOptions[2].CenterX(), base.mainFpsOptions[2].CenterY()) ==
              Action::Fps60,
          "first-page frame rate hit target");
    Check(base.HitTest(
              base.mainBitrateOptions[2].CenterX(),
              base.mainBitrateOptions[2].CenterY()) == Action::Bitrate16,
          "first-page bitrate hit target");
    Check(settings.HitTest(settings.settingsDone.CenterX(), settings.settingsDone.CenterY()) ==
              Action::SettingsDone,
          "settings done hit target");
    Check(settings.HitTest(1.0f, 1.0f) == Action::SettingsClose,
          "settings scrim closes overlay");

    error.clear();
    Layout logs = ComputeLayout(900.0f, 600.0f, 1.0f, false, true);
    Check(ValidateLayout(logs, &error), "logs layout valid", error);

    for (float scale : {1.0f, 1.5f, 2.0f}) {
        const Layout mini = ComputeLayout(340.0f, 56.0f, scale, false, false, false, true);
        Check(ValidateLayout(mini, &error), "mini layout valid", error);
        Check(mini.mini, "mini layout flag set");
        Check(mini.HitTest(mini.miniConnect.CenterX(), mini.miniConnect.CenterY()) ==
                  Action::Connect,
              "mini start hit target");
        Check(mini.HitTest(mini.miniAuto.CenterX(), mini.miniAuto.CenterY()) ==
                  Action::AutoConnect,
              "mini auto hit target");
        Check(mini.HitTest(mini.miniSettings.CenterX(), mini.miniSettings.CenterY()) ==
                  Action::MiniSettings,
              "mini settings hit target");
        Check(mini.HitTest(mini.miniClose.CenterX(), mini.miniClose.CenterY()) ==
                  Action::CloseWindow,
              "mini close hit target");
        Check(mini.HitTest(mini.miniBar.x + 2.0f, mini.miniBar.CenterY()) == Action::None,
              "mini background is draggable");
    }
    Check(logs.logsOpen, "logs overlay open");
    Check(logs.HitTest(logs.logsCopy.CenterX(), logs.logsCopy.CenterY()) ==
              Action::LogsCopy,
          "logs copy hit target");
    Check(logs.HitTest(logs.logsFolder.CenterX(), logs.logsFolder.CenterY()) ==
              Action::LogsFolder,
          "logs folder hit target");
    Check(logs.HitTest(logs.logsClose.CenterX(), logs.logsClose.CenterY()) ==
              Action::LogsClose,
          "logs close hit target");
    Check(logs.HitTest(1.0f, 1.0f) == Action::LogsClose,
          "logs scrim closes overlay");
}

void RunConnectionTests() {
    ConnectionPolicy policy;
    using Presence = ConnectionPolicy::Presence;
    const auto ready = Presence::Ready;
    Check(!policy.ShouldStart(100, ready, false, false), "auto opt-in");
    Check(!policy.ShouldStart(1200, Presence::Present, true, false), "unsupported binding");
    Check(!policy.ShouldStart(2400, ready, true, false), "debounce insertion");
    Check(!policy.ShouldStart(3600, ready, true, true), "active runner owns retries");
    Check(!policy.ShouldStart(4800, ready, true, false) &&
          policy.ShouldStart(5900, ready, true, false), "stable arrival");
    Check(!policy.ShouldStart(8000, ready, true, false), "no repeated launches");
    policy.Suppress();
    policy.ShouldStart(9000, Presence::Absent, true, false);
    policy.ShouldStart(9300, Presence::Unknown, true, false);
    Check(!policy.ShouldStart(11000, ready, true, false) &&
          !policy.ShouldStart(13000, ready, true, false), "manual stop survives USB noise");
    policy.ShouldStart(14000, Presence::Absent, true, false);
    policy.ShouldStart(16000, Presence::Absent, true, false);
    Check(!policy.ShouldStart(17000, ready, true, false) &&
          policy.ShouldStart(18500, ready, true, false), "replug after manual stop");
    policy.Arm();
    Check(!policy.ShouldStart(20000, ready, true, false) &&
          policy.ShouldStart(21500, ready, true, false), "explicit rearm");
    Check(StartupCommand(L"C:\\Apps With Spaces\\OpenSidecarUi.exe") ==
        L"\"C:\\Apps With Spaces\\OpenSidecarUi.exe\" --startup", "quoted login command");
    Check(StartupCommand(L"").empty(), "reject missing login path");
}

void RunSettingsTests() {
    wchar_t tempPath[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempPath) == 0) {
        Check(false, "settings temp path");
        return;
    }
    wchar_t rootBuffer[MAX_PATH]{};
    swprintf_s(rootBuffer, L"%sOpenSidecarUiSettings-%lu", tempPath,
        static_cast<unsigned long>(GetCurrentProcessId()));
    const std::wstring root{rootBuffer};
    if (!CreateDirectoryW(root.c_str(), nullptr)) {
        Check(false, "create isolated settings directory");
        return;
    }
    const std::wstring directory = JoinPath(JoinPath(root, L"artifacts"), L"usb-debug");
    const auto artifactFile = [&directory](const wchar_t* file) {
        return JoinPath(directory, file);
    };

    ProbeSettings defaults;
#if defined(_M_ARM64)
    Check(defaults.resolution == ProbeSettings::Resolution::P1440x1080 &&
        defaults.fps == 30 && defaults.bitrateMbps == 12 &&
        defaults.fit == ProbeSettings::Fit::Fit, "ARM64 video preset defaults");
#else
    Check(defaults.resolution == ProbeSettings::Resolution::Native &&
        defaults.fps == 30 && defaults.bitrateMbps == 12 &&
        defaults.fit == ProbeSettings::Fit::Fit, "x64 video preset defaults");
#endif
    std::wstring error;
    Check(defaults.Save(root, &error), "default video preset saved", WideToUtf8(error));
    std::string savedCapture;
    std::string savedEncoder;
    Check(ReadTextFileUtf8(artifactFile(L"avc-capture-kind.txt"), &savedCapture),
        "read saved capture file");
    Check(ReadTextFileUtf8(artifactFile(L"avc-encoder-kind.txt"), &savedEncoder),
        "read saved encoder file");
    std::string savedGeometry;
    std::string savedFps;
    std::string savedBitrate;
    std::string savedFit;
    Check(ReadTextFileUtf8(artifactFile(L"avc-geometry-kind.txt"), &savedGeometry) &&
          ReadTextFileUtf8(artifactFile(L"avc-fps-kind.txt"), &savedFps) &&
          ReadTextFileUtf8(artifactFile(L"avc-bitrate-kind.txt"), &savedBitrate) &&
          ReadTextFileUtf8(artifactFile(L"avc-fit-kind.txt"), &savedFit),
        "read saved default video preset files");
#if defined(_M_ARM64)
    Check(savedCapture == "cpu\n" && savedEncoder == "auto\n",
        "ARM64 default tries hardware encoding from desktop capture");
    Check(savedGeometry == "1440x1080\n" && savedFps == "30\n" &&
          savedBitrate == "12000000\n" && savedFit == "fit\n",
        "ARM64 default saves 1440x1080 at 30 FPS and 12 Mbps with fit");
#else
    Check(savedCapture == "cpu\n" && savedEncoder == "nvenc\n",
        "x64 default keeps NVENC encoder and CPU capture");
    Check(savedGeometry == "native\n" && savedFps == "30\n" &&
          savedBitrate == "12000000\n" && savedFit == "fit\n",
        "x64 default preset file values");
#endif

    ProbeSettings saved;
#if defined(_M_ARM64)
    saved.encoder = ProbeSettings::Encoder::Hardware;
    constexpr const char* expectedEncoder = "hardware\n";
#else
    saved.encoder = ProbeSettings::Encoder::Builtin;
    constexpr const char* expectedEncoder = "builtin\n";
#endif
    saved.source = ProbeSettings::Source::TestPattern;
    saved.fit = ProbeSettings::Fit::Crop;
    saved.resolution = ProbeSettings::Resolution::P1920x1440;
    saved.fps = 60;
    saved.bitrateMbps = 16;
    saved.sidecarBar = true;
    saved.autoConnect = true;
    Check(saved.Save(root, &error), "settings save", WideToUtf8(error));
    Check(ReadTextFileUtf8(artifactFile(L"avc-capture-kind.txt"), &savedCapture) &&
          savedCapture == "cpu\n",
        "encoder preset saves CPU capture");
    Check(ReadTextFileUtf8(artifactFile(L"avc-encoder-kind.txt"), &savedEncoder) &&
          savedEncoder == expectedEncoder,
        "explicit encoder saved");

    const ProbeSettings loaded = ProbeSettings::Load(root);
    Check(loaded.encoder == saved.encoder, "settings encoder round-trip");
    Check(loaded.source == ProbeSettings::Source::TestPattern, "settings source round-trip");
    Check(loaded.fit == ProbeSettings::Fit::Crop, "settings fit round-trip");
    Check(loaded.resolution == ProbeSettings::Resolution::P1920x1440,
        "settings resolution round-trip");
    Check(loaded.fps == 60, "settings frame rate round-trip");
    Check(loaded.bitrateMbps == 16, "settings bitrate round-trip");
    Check(loaded.sidecarBar, "settings sidecar bar round-trip");
    Check(loaded.autoConnect, "auto-connect round-trip");
    Check(!loaded.input.Enabled(), "input is opt-in");
    for (int i = 0; i < 4; ++i) {
        ChooseInput(saved.input, 0, i);
        Check(saved.SaveInput(root, &error), "input preset write");
        Check(SelectedInput(ProbeSettings::Load(root).input, 0) == i, "input preset reload");
    }
    ChooseInput(saved.input, 1, 0);
    ChooseInput(saved.input, 6, 2);
    Check(saved.SaveInput(root, &error), "save custom inputs");
    const auto custom = ProbeSettings::Load(root);
    Check(custom.input.Encode() == saved.input.Encode() && SelectedInput(custom.input, 0) == -1 &&
        custom.fit == loaded.fit && custom.encoder == loaded.encoder, "custom input and unchanged video");

    OpenSidecarPaths paths;
    paths.artifactDirectory = directory;
    paths.repoRoot = root;
    const auto setup = [&] { return paths.SessionSetupError(OpenSidecar::DefaultDisplayInitProfile); };
    const auto profiles = JoinPath(root, L"profiles");
    const auto profile = JoinPath(root, OpenSidecar::DefaultDisplayInitProfile);
    const auto privateDir = JoinPath(root, L".phase-a-private");
    const auto imports = JoinPath(privateDir, L"windows-import");
    const auto pairing = JoinPath(privateDir, L"pairing-export");
    const auto metadata = JoinPath(imports, L"target.json");
    const auto identity = JoinPath(pairing, L"identity-rapport-self-clone.dpapi");
    Check(setup() == L"Pairing and display profile needed", "empty kit blocks Connect");
    Check(CreateDirectoryW(profiles.c_str(), nullptr) && WriteTextFileUtf8(profile, "{}") &&
          setup() == L"iPad pairing needed", "profile alone cannot start USB");
    Check(CreateDirectoryW(privateDir.c_str(), nullptr) && CreateDirectoryW(imports.c_str(), nullptr) &&
          WriteTextFileUtf8(metadata, "{}") && setup() == L"iPad pairing needed",
          "pairing metadata alone cannot start USB");
    const auto enrollments = JoinPath(root, L"artifacts\\native-credentials");
    const auto enrolled = JoinPath(enrollments, L"paired-ipad.result.dpapi");
    const auto usbTarget = artifactFile(L"credential-target.json");
    Check(CreateDirectoryW(enrollments.c_str(), nullptr) && WriteTextFileUtf8(enrolled, "fixture") &&
          setup() == L"iPad pairing needed", "never mix an enrollment with Mac target metadata");
    Check(WriteTextFileUtf8(usbTarget, "{}") && setup().empty(), "direct pairing with its USB target");
    DeleteFileW(enrolled.c_str());
    DeleteFileW(usbTarget.c_str());
    RemoveDirectoryW(enrollments.c_str());
    Check(CreateDirectoryW(pairing.c_str(), nullptr) && WriteTextFileUtf8(identity, "fixture") &&
          setup().empty() && paths.SessionSetupError(profile).empty(),
          "accept default and absolute profile locations");
    const auto alternate = JoinPath(profiles, L"other.json");
    Check(MoveFileW(profile.c_str(), alternate.c_str()) && setup() == L"Display profile needed" &&
          paths.SessionSetupError(L"profiles\\other.json").empty(),
          "relative override resolves against the kit root");
    DeleteFileW(alternate.c_str());
    DeleteFileW(identity.c_str());
    DeleteFileW(metadata.c_str());
    RemoveDirectoryW(pairing.c_str());
    RemoveDirectoryW(imports.c_str());
    RemoveDirectoryW(privateDir.c_str());
    RemoveDirectoryW(profiles.c_str());
    const auto lock = JoinPath(directory, L"session.lock");
    HANDLE owner = CreateFileW(lock.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(owner != INVALID_HANDLE_VALUE && paths.RunnerActive(), "runner lock claimed");
    if (owner != INVALID_HANDLE_VALUE) CloseHandle(owner);
    Check(!paths.RunnerActive(), "orphaned lock file ignored");
#if defined(_M_ARM64)
    saved.encoder = ProbeSettings::Encoder::Ffmpeg;
#else
    saved.encoder = ProbeSettings::Encoder::Gpu;
#endif
    saved.fps = 50;
    saved.bitrateMbps = 40;
    Check(saved.Save(root, nullptr), "alternate profile saved");
    auto gpu = ProbeSettings::Load(root);
#if defined(_M_ARM64)
    Check(gpu.encoder == ProbeSettings::Encoder::Ffmpeg && gpu.fps == 50 &&
        gpu.bitrateMbps == 40, "CPU profile round trip on ARM64");
    Check(ReadTextFileUtf8(artifactFile(L"avc-capture-kind.txt"), &savedCapture) &&
          savedCapture == "cpu\n" &&
          ReadTextFileUtf8(artifactFile(L"avc-encoder-kind.txt"), &savedEncoder) &&
          savedEncoder == "ffmpeg\n", "ARM64 saved profile files select software CPU capture");
#else
    Check(gpu.encoder == ProbeSettings::Encoder::Gpu && gpu.fps == 50 &&
        gpu.bitrateMbps == 40, "GPU profile round trip");
    Check(ReadTextFileUtf8(artifactFile(L"avc-capture-kind.txt"), &savedCapture) &&
          savedCapture == "gpu\n" &&
          ReadTextFileUtf8(artifactFile(L"avc-encoder-kind.txt"), &savedEncoder) &&
          savedEncoder == "nvenc\n", "x64 saved GPU profile files select NVENC GPU capture");
#endif

    Check(WriteTextFileUtf8(artifactFile(L"avc-encoder-kind.txt"), "nvenc\n") &&
          WriteTextFileUtf8(artifactFile(L"avc-capture-kind.txt"), "gpu\n") &&
          WriteTextFileUtf8(artifactFile(L"avc-source-kind.txt"), "desktop\n") &&
          WriteTextFileUtf8(artifactFile(L"avc-geometry-kind.txt"), "answer\n"),
        "write legacy NVENC GPU profile files");
    const ProbeSettings legacyGpu = ProbeSettings::Load(root);
#if defined(_M_ARM64)
    Check(legacyGpu.encoder == ProbeSettings::Encoder::Auto &&
        legacyGpu.source == ProbeSettings::Source::Desktop &&
        legacyGpu.resolution == ProbeSettings::Resolution::Answer &&
        legacyGpu.fps == 50 && legacyGpu.bitrateMbps == 40,
        "legacy NVENC GPU profile loads as Auto on ARM64");
#else
    Check(legacyGpu.encoder == ProbeSettings::Encoder::Gpu &&
        legacyGpu.source == ProbeSettings::Source::Desktop &&
        legacyGpu.resolution == ProbeSettings::Resolution::Answer &&
        legacyGpu.fps == 50 && legacyGpu.bitrateMbps == 40,
        "legacy NVENC GPU profile keeps x64 behavior");
#endif
    LiveStats stats;
    stats.Host(R"({"capture_backend":"ddagrab_nvenc"})", 1);
    stats.Host(R"({"capture_backend":"gdi"})", 2);
    Check(stats.Backend() == L"gdi", "show a change in capture backend before encoder selection");
    stats.Host(R"({"ffmpeg_avc":true,"encoder":"h264_mf","out_w":1440,"out_h":1080})", 1);
    stats.Host(R"({"capture_backend":"gdi"})", 2);
    Check(stats.Backend() == L"Hardware / H.264", "capture information preserves encoder choice");
    stats.Host(R"({"ffmpeg_avc":true,"encoder":"libx264","out_w":1440,"out_h":1080})", 3);
    Check(stats.Backend() == L"CPU / x264", "software fallback displayed");
    stats.Host(R"({"avc_tick":true,"elapsed_ms":500,"aus":20,"octets":123,"skipped":4,"gap_max_ms":90})", 500);
    stats.Host(R"({"avc_tick":true,"elapsed_ms":2000,"aus":110,"octets":7500123,"skipped":1,"gap_max_ms":33})", 2000);
    Check(stats.fps == 60 && stats.mbps == 40 && stats.skips == 1 && stats.gap == 33, "interval deltas");
    stats.Receiver("Health: VideoReceiver videoRxAvgFrameRate=54.50, frameErasureCount=2,", 2000);
    Check(stats.rx == 54.5 && stats.erased == 2 && stats.stall < 0, "receiver fields");
    stats.Expire(6000);
    Check(stats.fps < 0 && stats.rx == 54.5, "host expiration");
    stats.Expire(15000);
    Check(stats.rx < 0, "receiver expiration");
    const wchar_t* files[] = {
        L"session.lock", L"autoconnect-kind.txt",
        L"input-kind.txt", L"avc-capture-kind.txt",
        L"avc-encoder-kind.txt", L"avc-source-kind.txt", L"avc-fit-kind.txt",
        L"sidecar-bar-kind.txt", L"avc-seconds.txt", L"avc-geometry-kind.txt",
        L"avc-fps-kind.txt", L"avc-bitrate-kind.txt"};
    for (const wchar_t* file : files) {
        DeleteFileW(JoinPath(directory, file).c_str());
    }
    RemoveDirectoryW(directory.c_str());
    RemoveDirectoryW(JoinPath(root, L"artifacts").c_str());
    RemoveDirectoryW(root.c_str());
}

} // namespace

int RunUiSelfTest() {
    EnsureConsole();
    std::printf("OpenSidecar UI self-test\n");
    RunParserTests();
    RunModelTests();
    RunSanitizerTests();
    RunThemeTests();
    RunLayoutTests();
    RunConnectionTests();
    RunSettingsTests();

    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("RESULT: PASS\n");
        return 0;
    }
    std::printf("RESULT: FAIL\n");
    return 1;
}

} // namespace sidecar::ui
