#pragma once
#include "JsonLineParser.h"
#include "ConnectionPolicy.h"
#include <windows.h>
#include <setupapi.h>
#include <cmath>
#include <cstdlib>
#include <deque>
#include <cwchar>
#pragma comment(lib, "setupapi.lib")

namespace sidecar::ui {

enum class UsbDevice { Unknown, Absent, Apple, Ipad };

inline UsbDevice ScanUsb(ConnectionPolicy::Presence& presence) {
    using Presence = ConnectionPolicy::Presence;
    presence = Presence::Unknown;
    HDEVINFO devices = SetupDiGetClassDevsW(nullptr, L"USB", nullptr,
        DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (devices == INVALID_HANDLE_VALUE) return UsbDevice::Unknown;
    UsbDevice result = UsbDevice::Absent;
    unsigned parents = 0;
    bool bound = false;
    bool complete = true;
    SP_DEVINFO_DATA info{};
    info.cbSize = sizeof(info);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(devices, i, &info); ++i) {
        wchar_t id[512]{};
        if (!SetupDiGetDeviceInstanceIdW(devices, &info, id, 512, nullptr)) {
            complete = false;
            continue;
        }
        if (_wcsnicmp(id, L"USB\\VID_05AC&", 13)) continue;
        if (result != UsbDevice::Ipad) result = UsbDevice::Apple;
        constexpr wchar_t parent[] = L"USB\\VID_05AC&PID_12AB\\";
        if (!_wcsnicmp(id, parent, ARRAYSIZE(parent) - 1)) {
            ++parents;
            result = UsbDevice::Ipad;
            wchar_t service[128]{};
            DWORD type = 0;
            bound = SetupDiGetDeviceRegistryPropertyW(devices, &info, SPDRP_SERVICE, &type,
                reinterpret_cast<PBYTE>(service), sizeof(service), nullptr) && type == REG_SZ &&
                _wcsicmp(service, L"OpenSidecarUsbDriver") == 0;
        }
        if (result == UsbDevice::Ipad) continue;
        for (DWORD prop : {SPDRP_FRIENDLYNAME, SPDRP_DEVICEDESC}) {
            wchar_t name[256]{};
            DWORD type = 0;
            if (SetupDiGetDeviceRegistryPropertyW(devices, &info, prop, &type,
                reinterpret_cast<PBYTE>(name), sizeof(name), nullptr) && type == REG_SZ &&
                FindStringOrdinal(FIND_FROMSTART, name, -1, L"iPad", -1, TRUE) >= 0)
                result = UsbDevice::Ipad;
        }
    }
    if (complete && GetLastError() == ERROR_NO_MORE_ITEMS)
        presence = parents == 0 ? Presence::Absent :
            parents == 1 && bound ? Presence::Ready : Presence::Present;
    SetupDiDestroyDeviceInfoList(devices);
    return result;
}

inline std::wstring Metric(double value, const wchar_t* unit = L"", int precision = 1) {
    if (value < 0 || !std::isfinite(value)) return L"\u2014";
    wchar_t text[64]{};
    swprintf_s(text, L"%.*f%s", precision, value, unit);
    return text;
}

struct LiveStats {
    struct Tick {
        uint64_t ms{}, sent{}, bytes{};
        double gap{}, skipped{};
    };
    std::deque<Tick> ticks;
    double fps = -1, mbps = -1, gap = -1, skips = -1;
    double rx = -1, stall = -1, erased = -1, decoded = -1, jitter = -1;
    unsigned errors = 0;
    std::wstring capture, encoder, resolution;
    const std::wstring& Backend() const { return encoder.empty() ? capture : encoder; }
    ULONGLONG hostAt = 0, rxAt = 0;

    void Expire(ULONGLONG now) {
        if (!ticks.empty() && now - hostAt > 3200) {
            ticks.clear();
            fps = mbps = gap = skips = -1;
        }
        if (now - rxAt > 12000) rx = stall = erased = decoded = jitter = -1;
    }

    void Host(const std::string& line, ULONGLONG now) {
        if (line.find("avc_tick") == std::string::npos &&
            line.find("capture_backend") == std::string::npos &&
            line.find("ffmpeg_avc") == std::string::npos) return;
        JsonObject obj;
        if (!JsonObject::Parse(line, &obj, nullptr)) return;
        std::string name;
        int w = 0, h = 0;
        if (obj.GetInt("out_w", &w) && obj.GetInt("out_h", &h)) {
            *this = LiveStats{};
            resolution = std::to_wstring(w) + L" \u00d7 " + std::to_wstring(h);
        }
        if (obj.GetString("encoder", &name)) {
            if (name == "h264_mf") encoder = L"Hardware / H.264";
            if (name == "libx264") encoder = L"CPU / x264";
        }
        if (obj.GetString("capture_backend", &name))
            capture = name == "ddagrab_nvenc" ? L"GPU / NVENC" : Utf8ToWideLossy(name);
        Tick t;
        if (!obj.GetUInt64("elapsed_ms", &t.ms) || !obj.GetUInt64("aus", &t.sent) ||
            !obj.GetUInt64("octets", &t.bytes) || !obj.GetDouble("gap_max_ms", &t.gap) ||
            !obj.GetDouble("skipped", &t.skipped)) return;
        if (!ticks.empty() && (t.ms <= ticks.back().ms || t.sent < ticks.back().sent ||
            t.bytes < ticks.back().bytes)) *this = LiveStats{};
        hostAt = now;
        ticks.push_back(t);
        if (ticks.size() > 6) ticks.pop_front();
        if (ticks.size() < 2) return;
        const auto& base = ticks.front();
        const double seconds = static_cast<double>(t.ms - base.ms) / 1000;
        fps = static_cast<double>(t.sent - base.sent) / seconds;
        mbps = static_cast<double>(t.bytes - base.bytes) * 8e-6 / seconds;
        gap = skips = 0;
        for (size_t i = 1; i < ticks.size(); ++i) {
            skips += ticks[i].skipped;
            if (ticks[i].gap > gap) gap = ticks[i].gap;
        }
    }

    void Receiver(const std::string& line, ULONGLONG now) {
        if (line.find("VideoDecoder_VTDecompressionCallback") != std::string::npos &&
            line.find("Failure status=") != std::string::npos) ++errors;
        if (line.find("Health: VideoReceiver") == std::string::npos) return;
        const auto field = [&](const std::string& key) {
            const auto pos = line.find(key);
            if (pos == std::string::npos) return -1.0;
            const char* start = line.c_str() + pos + key.size();
            char* end = nullptr;
            const double n = std::strtod(start, &end);
            return end == start || !std::isfinite(n) ? -1.0 : n;
        };
        const double rate = field("videoRxAvgFrameRate=");
        if (rate < 0) return;
        rxAt = now;
        rx = rate;
        stall = field("videoStallTime=");
        erased = field("frameErasureCount=");
        decoded = field("decodedFrameCount=");
        jitter = field("videoJitterQueueSize=");
    }
};
} // namespace sidecar::ui
