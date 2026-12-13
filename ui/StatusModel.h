#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace sidecar::ui {

enum class RunPhase {
    Idle,
    Starting,
    Running,
    Stopping,
    Finished,
    Error,
};

enum class OverallState {
    Idle,
    Starting,
    Connecting,
    Connected,
    Display,
    Streaming,
    Stopping,
    Finished,
    Error,
};

struct StatusSnapshot {
    OverallState overall = OverallState::Idle;
    RunPhase phase = RunPhase::Idle;
    bool runActive = false;
    bool canStart = true;
    bool canStop = false;
    std::wstring stateLabel;
    std::wstring stateDetail;
    std::wstring deviceName;
    std::wstring deviceTag;
    std::wstring fpsText;
    std::wstring resolutionText;
    std::wstring linkValue;
    std::wstring linkDetail;
    std::wstring displayValue;
    std::wstring displayDetail;
    std::wstring mediaValue;
    std::wstring mediaDetail;
    std::wstring rtcpValue;
    std::wstring rtcpDetail;
    bool linkVerified = false;
    bool linkConnected = false;
    bool displayAccepted = false;
    bool displayProbe = false;
    bool mediaStreaming = false;
    bool mediaReady = false;
    bool rtcpActive = false;
    std::array<std::wstring, 3> recentLines;
};

class StatusModel {
public:
    StatusModel();

    void BeginRun(std::chrono::steady_clock::time_point now);
    void SetRunActive(bool active);
    void MarkStopping();
    void MarkStopped(bool succeeded, int exitCode);
    void SetTaskError(std::wstring message, bool keepRunning = false);
    void ApplyTaskStatus(bool finished, bool hasExitCode, int exitCode);
    void ApplyLogLine(const std::string& line);
    void CommitPoll(std::chrono::steady_clock::time_point now);
    void SetPreviewLines(const std::vector<std::string>& lines);

    StatusSnapshot Snapshot() const;

    bool runActive() const;
    bool finished() const;
    bool videoSent() const;
    bool rdlinkTcpConnected() const;
    bool pairVerifyVerified() const;
    bool displayAccepted() const;
    std::uint64_t matchingRelayPackets() const;

private:
    void PushRecentLine(const std::wstring& line);
    void ResetMetrics();
    OverallState DeriveOverallState() const;
    std::wstring ErrorText() const;

    RunPhase phase_ = RunPhase::Idle;
    bool runActive_ = false;
    bool finished_ = false;
    int exitCode_ = 0;
    bool hasExitCode_ = false;
    std::wstring errorMessage_;

    bool rdlinkTcpConnected_ = false;
    std::wstring pairVerifyState_;
    bool sidecarAdmitted_ = false;
    bool videoVerified_ = false;

    bool relayProbeSeen_ = false;
    bool relayOpenSent_ = false;
    bool displayRequestSent_ = false;
    bool displayAccepted_ = false;
    bool peerClosed_ = false;
    std::uint64_t matchingRelayPackets_ = 0;

    bool inboundStreamsSeen_ = false;
    bool hidTcpAccepted_ = false;
    bool udpAccepted_ = false;
    std::uint64_t hidMessages_ = 0;
    std::uint64_t streamStarts_ = 0;

    bool ffmpegAvcSeen_ = false;
    bool ffmpegSynthetic_ = false;
    std::uint32_t sourceWidth_ = 0;
    std::uint32_t sourceHeight_ = 0;
    std::uint32_t outputWidth_ = 0;
    std::uint32_t outputHeight_ = 0;

    bool avcMediaSeen_ = false;
    bool videoSent_ = false;
    std::uint64_t rtpPacketsWritten_ = 0;
    std::uint64_t rtcpSenderReports_ = 0;
    std::uint32_t srtcpIndex_ = 0;
    std::uint32_t encoderWidth_ = 0;
    std::uint32_t encoderHeight_ = 0;

    bool captureMotionSeen_ = false;
    std::uint64_t latestMotionFrame_ = 0;
    std::uint64_t pendingMotionFrame_ = 0;
    bool pendingMotion_ = false;

    struct MotionSample {
        std::chrono::steady_clock::time_point time;
        std::uint64_t frame = 0;
    };
    std::deque<MotionSample> motionSamples_;
    std::chrono::steady_clock::time_point lastMotionTime_{};
    double fps_ = 0.0;

    std::array<std::wstring, 3> recentLines_;
};

std::wstring SanitizeLogLine(const std::string& line);
const wchar_t* OverallStateLabel(OverallState state);

} // namespace sidecar::ui
