#include "StatusModel.h"

#include "JsonLineParser.h"

#include <algorithm>
#include <cmath>
#include <regex>
#include <utility>

namespace sidecar::ui {
namespace {

constexpr std::size_t kMaxDisplayedLogLength = 180;
constexpr std::size_t kMaxSanitizedInputLength = 8192;

std::wstring CountText(std::uint64_t value) {
    return std::to_wstring(value);
}

std::wstring U32Text(std::uint32_t value) {
    return std::to_wstring(value);
}

std::wstring ResolutionText(std::uint32_t width, std::uint32_t height) {
    if (width == 0 || height == 0) {
        return L"\u2014";
    }
    return U32Text(width) + L" \u00D7 " + U32Text(height);
}

std::wstring FpsText(double fps) {
    if (fps < 0.5) {
        return L"\u2014";
    }
    return std::to_wstring(static_cast<long long>(std::lround(fps)));
}

std::wstring ValueOr(std::wstring value, const wchar_t* fallback) {
    return value.empty() ? std::wstring(fallback) : value;
}

} // namespace

StatusModel::StatusModel() {
    recentLines_.fill(std::wstring());
}

void StatusModel::ResetMetrics() {
    rdlinkTcpConnected_ = false;
    pairVerifyState_.clear();
    sidecarAdmitted_ = false;
    videoVerified_ = false;
    relayProbeSeen_ = false;
    relayOpenSent_ = false;
    displayRequestSent_ = false;
    displayAccepted_ = false;
    peerClosed_ = false;
    matchingRelayPackets_ = 0;
    inboundStreamsSeen_ = false;
    hidTcpAccepted_ = false;
    udpAccepted_ = false;
    hidMessages_ = 0;
    streamStarts_ = 0;
    ffmpegAvcSeen_ = false;
    ffmpegSynthetic_ = false;
    sourceWidth_ = 0;
    sourceHeight_ = 0;
    outputWidth_ = 0;
    outputHeight_ = 0;
    avcMediaSeen_ = false;
    videoSent_ = false;
    rtpPacketsWritten_ = 0;
    rtcpSenderReports_ = 0;
    srtcpIndex_ = 0;
    encoderWidth_ = 0;
    encoderHeight_ = 0;
    captureMotionSeen_ = false;
    latestMotionFrame_ = 0;
    pendingMotionFrame_ = 0;
    pendingMotion_ = false;
    motionSamples_.clear();
    lastMotionTime_ = std::chrono::steady_clock::time_point{};
    fps_ = 0.0;
}

void StatusModel::BeginRun(std::chrono::steady_clock::time_point now) {
    (void)now;
    ResetMetrics();
    recentLines_.fill(std::wstring());
    phase_ = RunPhase::Starting;
    runActive_ = false;
    finished_ = false;
    exitCode_ = 0;
    hasExitCode_ = false;
    errorMessage_.clear();
}

void StatusModel::SetRunActive(bool active) {
    runActive_ = active;
    if (active) {
        phase_ = RunPhase::Running;
        finished_ = false;
        errorMessage_.clear();
    } else if (phase_ == RunPhase::Running) {
        phase_ = RunPhase::Idle;
    }
}

void StatusModel::MarkStopping() {
    if (runActive_) {
        phase_ = RunPhase::Stopping;
    }
}

void StatusModel::MarkStopped(bool succeeded, int exitCode) {
    runActive_ = false;
    finished_ = false;
    phase_ = succeeded ? RunPhase::Idle : RunPhase::Error;
    if (!succeeded) {
        errorMessage_ =
            L"Could not stop the probe task (exit " + std::to_wstring(exitCode) + L").";
    } else {
        errorMessage_.clear();
    }
}

void StatusModel::SetTaskError(std::wstring message, bool keepRunning) {
    if (!keepRunning) {
        runActive_ = false;
    }
    phase_ = RunPhase::Error;
    errorMessage_ = std::move(message);
}

void StatusModel::ApplyTaskStatus(bool finished, bool hasExitCode, int exitCode) {
    if (!finished) {
        return;
    }
    runActive_ = false;
    finished_ = true;
    hasExitCode_ = hasExitCode;
    exitCode_ = exitCode;
    if (hasExitCode && exitCode != 0) {
        phase_ = RunPhase::Error;
        errorMessage_ =
            L"The probe task exited with code " + std::to_wstring(exitCode) + L".";
    } else {
        phase_ = RunPhase::Finished;
        errorMessage_.clear();
    }
}

void StatusModel::ApplyLogLine(const std::string& line) {
    const std::wstring sanitized = SanitizeLogLine(line);
    if (!sanitized.empty()) {
        PushRecentLine(sanitized);
    }

    JsonObject object;
    if (!JsonObject::Parse(line, &object, nullptr)) {
        return;
    }

    std::string stringValue;
    bool boolValue = false;
    std::uint64_t numberValue = 0;

    if (object.GetString("rdlink_tcp", &stringValue)) {
        rdlinkTcpConnected_ = stringValue == "connected";
    } else if (object.GetBool("rdlink_tcp", &boolValue)) {
        rdlinkTcpConnected_ = boolValue;
    }
    if (object.GetString("rdlink_pairverify", &stringValue)) {
        pairVerifyState_ = Utf8ToWide(stringValue);
    }
    if (object.GetBool("sidecar_admitted", &boolValue)) {
        sidecarAdmitted_ = boolValue;
    }
    if (object.GetBool("video_verified", &boolValue)) {
        videoVerified_ = boolValue;
    }

    if (object.GetBool("usb_relay_display_probe", &boolValue) && boolValue) {
        relayProbeSeen_ = true;
        if (object.GetBool("relay_open_sent", &boolValue)) {
            relayOpenSent_ = boolValue;
        }
        if (object.GetBool("display_request_sent", &boolValue)) {
            displayRequestSent_ = boolValue;
        }
        if (object.GetBool("display_accept_correlated", &boolValue)) {
            displayAccepted_ = boolValue;
        }
        if (object.GetBool("peer_closed", &boolValue)) {
            peerClosed_ = boolValue;
        }
        if (object.GetUInt64("matching_relay_packets", &numberValue)) {
            matchingRelayPackets_ = numberValue;
        }
    }

    if (object.GetBool("rdlink_inbound_streams", &boolValue) && boolValue) {
        inboundStreamsSeen_ = true;
        if (object.GetBool("hid_tcp_accepted", &boolValue)) {
            hidTcpAccepted_ = boolValue;
        }
        if (object.GetBool("udp_accepted", &boolValue)) {
            udpAccepted_ = boolValue;
        }
        if (object.GetUInt64("hid_msgs", &numberValue)) {
            hidMessages_ = numberValue;
        }
    }

    if (object.GetBool("ffmpeg_avc", &boolValue) && boolValue) {
        ffmpegAvcSeen_ = true;
        if (object.GetUInt64("src_w", &numberValue)) {
            sourceWidth_ = static_cast<std::uint32_t>(numberValue);
        }
        if (object.GetUInt64("src_h", &numberValue)) {
            sourceHeight_ = static_cast<std::uint32_t>(numberValue);
        }
        if (object.GetUInt64("out_w", &numberValue)) {
            outputWidth_ = static_cast<std::uint32_t>(numberValue);
        }
        if (object.GetUInt64("out_h", &numberValue)) {
            outputHeight_ = static_cast<std::uint32_t>(numberValue);
        }
        if (object.GetBool("synthetic", &boolValue)) {
            ffmpegSynthetic_ = boolValue;
        }
    }

    if (object.GetBool("usb_avc_media_stream", &boolValue) && boolValue) {
        avcMediaSeen_ = true;
        if (object.GetBool("video_sent", &boolValue)) {
            videoSent_ = boolValue;
        }
        if (object.GetUInt64("rtp_packets_written", &numberValue)) {
            rtpPacketsWritten_ = numberValue;
        }
        if (object.GetUInt64("rtcp_sender_reports", &numberValue)) {
            rtcpSenderReports_ = numberValue;
        }
        if (object.GetUInt64("srtcp_index", &numberValue)) {
            srtcpIndex_ = static_cast<std::uint32_t>(numberValue);
        }
        if (object.GetUInt64("enc_w", &numberValue)) {
            encoderWidth_ = static_cast<std::uint32_t>(numberValue);
        }
        if (object.GetUInt64("enc_h", &numberValue)) {
            encoderHeight_ = static_cast<std::uint32_t>(numberValue);
        }
    }

    if (object.GetBool("rdlink_stream_start", &boolValue) && boolValue) {
        ++streamStarts_;
    }

    if (object.GetBool("avc_capture_motion", &boolValue) && boolValue) {
        captureMotionSeen_ = true;
        if (object.GetUInt64("frame", &numberValue)) {
            latestMotionFrame_ = numberValue;
            pendingMotionFrame_ = numberValue;
            pendingMotion_ = true;
        }
    }
}

void StatusModel::CommitPoll(std::chrono::steady_clock::time_point now) {
    if (pendingMotion_) {
        if (!motionSamples_.empty() && pendingMotionFrame_ < motionSamples_.back().frame) {
            motionSamples_.clear();
        }
        motionSamples_.push_back(MotionSample{now, pendingMotionFrame_});
        lastMotionTime_ = now;
        pendingMotion_ = false;
        while (motionSamples_.size() > 2 &&
               now - motionSamples_.front().time > std::chrono::seconds(3)) {
            motionSamples_.pop_front();
        }
        if (motionSamples_.size() >= 2) {
            const double seconds =
                std::chrono::duration<double>(motionSamples_.back().time -
                                              motionSamples_.front().time)
                    .count();
            const std::uint64_t frameDelta =
                motionSamples_.back().frame - motionSamples_.front().frame;
            if (seconds >= 0.25 && frameDelta > 0) {
                double fps = static_cast<double>(frameDelta) / seconds;
                fps = std::min(240.0, std::max(0.0, fps));
                fps_ = fps;
            }
        }
    }
    if (lastMotionTime_ != std::chrono::steady_clock::time_point{} &&
        now - lastMotionTime_ > std::chrono::seconds(4)) {
        fps_ = 0.0;
        motionSamples_.clear();
    }
}

void StatusModel::SetPreviewLines(const std::vector<std::string>& lines) {
    recentLines_.fill(std::wstring());
    for (const std::string& line : lines) {
        const std::wstring sanitized = SanitizeLogLine(line);
        if (!sanitized.empty()) {
            PushRecentLine(sanitized);
        }
    }
}

void StatusModel::PushRecentLine(const std::wstring& line) {
    recentLines_[0] = recentLines_[1];
    recentLines_[1] = recentLines_[2];
    recentLines_[2] = line;
}

OverallState StatusModel::DeriveOverallState() const {
    if (phase_ == RunPhase::Error) {
        return OverallState::Error;
    }
    if (phase_ == RunPhase::Stopping) {
        return OverallState::Stopping;
    }
    if (finished_ || phase_ == RunPhase::Finished) {
        return OverallState::Finished;
    }
    if (videoSent_ || videoVerified_) {
        return OverallState::Streaming;
    }
    if (displayAccepted_ || sidecarAdmitted_) {
        return OverallState::Display;
    }
    if (pairVerifyState_ == L"verified") {
        return OverallState::Connected;
    }
    if (rdlinkTcpConnected_) {
        return OverallState::Connecting;
    }
    if (phase_ == RunPhase::Starting || runActive_) {
        return OverallState::Starting;
    }
    return OverallState::Idle;
}

std::wstring StatusModel::ErrorText() const {
    if (!errorMessage_.empty()) {
        return errorMessage_;
    }
    return L"The probe reported an error.";
}

StatusSnapshot StatusModel::Snapshot() const {
    StatusSnapshot snapshot;
    snapshot.overall = DeriveOverallState();
    snapshot.phase = phase_;
    snapshot.runActive = runActive_;
    snapshot.canStart = !runActive_ && phase_ != RunPhase::Starting &&
                        phase_ != RunPhase::Stopping && phase_ != RunPhase::Running;
    snapshot.canStop = runActive_ && phase_ != RunPhase::Stopping;
    snapshot.deviceName = L"iPad";
    snapshot.deviceTag = rdlinkTcpConnected_ ? L"USB \u00B7 SIDECAR" : L"USB SIDECAR";

    switch (snapshot.overall) {
    case OverallState::Idle:
        snapshot.stateLabel = L"Idle";
        snapshot.stateDetail = L"Ready to start the USB probe";
        break;
    case OverallState::Starting:
        snapshot.stateLabel = L"Starting";
        snapshot.stateDetail = L"Launching the scheduled probe task";
        break;
    case OverallState::Connecting:
        snapshot.stateLabel = L"Connecting";
        snapshot.stateDetail = L"RDLink TCP session established";
        break;
    case OverallState::Connected:
        snapshot.stateLabel = L"Connected";
        snapshot.stateDetail = L"RDLink Pair-Verify authenticated";
        break;
    case OverallState::Display:
        snapshot.stateLabel = L"Display";
        snapshot.stateDetail = L"Sidecar display request accepted";
        break;
    case OverallState::Streaming:
        snapshot.stateLabel = L"Streaming";
        snapshot.stateDetail = L"H.264 media is flowing to the iPad";
        break;
    case OverallState::Stopping:
        snapshot.stateLabel = L"Stopping";
        snapshot.stateDetail = L"Ending the scheduled probe task";
        break;
    case OverallState::Finished:
        snapshot.stateLabel = L"Finished";
        snapshot.stateDetail = hasExitCode_ && exitCode_ != 0
                                   ? std::wstring(L"Last probe exited with code ") +
                                         std::to_wstring(exitCode_)
                                   : std::wstring(L"Last probe run completed");
        break;
    case OverallState::Error:
        snapshot.stateLabel = L"Error";
        snapshot.stateDetail = ErrorText();
        break;
    }

    const bool pairVerified = pairVerifyState_ == L"verified";
    snapshot.linkVerified = pairVerified;
    snapshot.linkConnected = rdlinkTcpConnected_;
    snapshot.displayAccepted = displayAccepted_;
    snapshot.displayProbe = relayProbeSeen_;
    snapshot.mediaStreaming = videoSent_ || videoVerified_;
    snapshot.mediaReady = ffmpegAvcSeen_ || avcMediaSeen_;
    snapshot.rtcpActive = rtcpSenderReports_ > 0;
    if (pairVerified) {
        snapshot.linkValue = L"Verified";
        snapshot.linkDetail = L"RDLink \u00B7 Pair-Verify";
    } else if (rdlinkTcpConnected_) {
        snapshot.linkValue = L"Connected";
        snapshot.linkDetail = L"Pair-Verify pending";
    } else {
        snapshot.linkValue = L"Offline";
        snapshot.linkDetail = L"Waiting for USB RDLink";
    }

    if (displayAccepted_) {
        snapshot.displayValue = L"Accepted";
        snapshot.displayDetail =
            CountText(matchingRelayPackets_) + L" relay packets";
        if (inboundStreamsSeen_ && (hidTcpAccepted_ || udpAccepted_)) {
            snapshot.displayDetail += L" \u00B7 HID/UDP";
        }
    } else if (relayProbeSeen_) {
        snapshot.displayValue = L"Waiting";
        snapshot.displayDetail = relayOpenSent_
                                     ? std::wstring(L"Relay open \u00B7 ") +
                                           CountText(matchingRelayPackets_) + L" packets"
                                     : std::wstring(L"Relay request pending");
    } else if (sidecarAdmitted_) {
        snapshot.displayValue = L"Admitted";
        snapshot.displayDetail = L"Sidecar admission accepted";
    } else {
        snapshot.displayValue = L"Idle";
        snapshot.displayDetail = L"No display request yet";
    }
    if (peerClosed_ && !displayAccepted_) {
        snapshot.displayDetail += L" \u00B7 peer closed";
    }

    const std::wstring resolution =
        outputWidth_ > 0 && outputHeight_ > 0
            ? ResolutionText(outputWidth_, outputHeight_)
            : ResolutionText(encoderWidth_, encoderHeight_);
    if (videoSent_ || videoVerified_) {
        snapshot.mediaValue = L"Streaming";
        snapshot.mediaDetail =
            CountText(rtpPacketsWritten_) + L" RTP \u00B7 " + resolution;
    } else if (ffmpegAvcSeen_) {
        snapshot.mediaValue = L"Encoder ready";
        snapshot.mediaDetail =
            std::wstring(ffmpegSynthetic_ ? L"Test pattern" : L"Desktop") +
            L" \u00B7 " + resolution;
    } else if (avcMediaSeen_) {
        snapshot.mediaValue = L"Preparing";
        snapshot.mediaDetail = streamStarts_ > 0
                                   ? CountText(streamStarts_) + L" stream starts"
                                   : std::wstring(L"AVC session starting");
    } else {
        snapshot.mediaValue = L"Idle";
        snapshot.mediaDetail = L"No media session";
    }

    if (rtcpSenderReports_ > 0) {
        snapshot.rtcpValue = CountText(rtcpSenderReports_) + L" reports";
        snapshot.rtcpDetail = L"SRTCP index " + U32Text(srtcpIndex_);
    } else {
        snapshot.rtcpValue = L"Idle";
        snapshot.rtcpDetail = L"No sender reports";
    }

    snapshot.fpsText = FpsText(fps_);
    snapshot.resolutionText = resolution;
    snapshot.recentLines = recentLines_;
    return snapshot;
}

bool StatusModel::runActive() const {
    return runActive_;
}

bool StatusModel::finished() const {
    return finished_;
}

bool StatusModel::videoSent() const {
    return videoSent_;
}

bool StatusModel::rdlinkTcpConnected() const {
    return rdlinkTcpConnected_;
}

bool StatusModel::pairVerifyVerified() const {
    return pairVerifyState_ == L"verified";
}

bool StatusModel::displayAccepted() const {
    return displayAccepted_;
}

std::uint64_t StatusModel::matchingRelayPackets() const {
    return matchingRelayPackets_;
}

const wchar_t* OverallStateLabel(OverallState state) {
    switch (state) {
    case OverallState::Idle: return L"Idle";
    case OverallState::Starting: return L"Starting";
    case OverallState::Connecting: return L"Connecting";
    case OverallState::Connected: return L"Connected";
    case OverallState::Display: return L"Display ready";
    case OverallState::Streaming: return L"Streaming";
    case OverallState::Stopping: return L"Stopping";
    case OverallState::Finished: return L"Finished";
    case OverallState::Error: return L"Error";
    }
    return L"Unknown";
}

std::wstring SanitizeLogLine(const std::string& line) {
    if (line.empty()) {
        return std::wstring();
    }
    if (line.size() > kMaxSanitizedInputLength) {
        return L"<oversized log line>";
    }
    std::wstring text = Utf8ToWideLossy(line);
    if (text.empty()) {
        return std::wstring();
    }

    static const std::wregex keyPattern(
        LR"RX("([^"]*(?:udid|serial|address|uuid|identity|token|hostname|request_ids|mac)[^"]*)"\s*:\s*"[^"]*")RX",
        std::regex_constants::icase | std::regex_constants::optimize);
    static const std::wregex userPathPattern(
        LR"([A-Za-z]:\\{1,2}Users\\{1,2}[^\\"]+)", std::regex_constants::optimize);
    static const std::wregex uuidPattern(
        LR"(\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b)",
        std::regex_constants::optimize);
    static const std::wregex macPattern(
        LR"(\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b)",
        std::regex_constants::optimize);
    static const std::wregex ipv4Pattern(
        LR"(\b(?:\d{1,3}\.){3}\d{1,3}\b)", std::regex_constants::optimize);
    static const std::wregex ipv6Pattern(
        LR"(\b(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}\b)",
        std::regex_constants::optimize);
    static const std::wregex longHexPattern(
        LR"(\b[0-9A-Fa-f]{24,}\b)", std::regex_constants::optimize);
    static const std::wregex longDigitsPattern(
        LR"(\b\d{16,}\b)", std::regex_constants::optimize);

    text = std::regex_replace(text, keyPattern, L"\"$1\":\"<redacted>\"");
    text = std::regex_replace(text, userPathPattern, L"<path>");
    text = std::regex_replace(text, uuidPattern, L"<id>");
    text = std::regex_replace(text, macPattern, L"<mac>");
    text = std::regex_replace(text, ipv4Pattern, L"<ip>");
    text = std::regex_replace(text, ipv6Pattern, L"<ip>");
    text = std::regex_replace(text, longHexPattern, L"<id>");
    text = std::regex_replace(text, longDigitsPattern, L"<id>");

    for (wchar_t& character : text) {
        if (character < 0x20) {
            character = L' ';
        }
    }
    const auto first = text.find_first_not_of(L" \t");
    if (first == std::wstring::npos) {
        return std::wstring();
    }
    const auto last = text.find_last_not_of(L" \t");
    text = text.substr(first, last - first + 1);
    if (text.size() > kMaxDisplayedLogLength) {
        text.resize(kMaxDisplayedLogLength - 1);
        text.push_back(L'\u2026');
    }
    return text;
}

} // namespace sidecar::ui

