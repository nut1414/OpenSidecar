#pragma once

#include "../OpenSidecarEncoder/AvcAnnexBNormalizer.h"
#include "../OpenSidecarEncoder/FfmpegAvcEncoder.h"
#include "../OpenSidecarEncoder/H264RtpPacketizer.h"

#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <cstdio>
#include <cwchar>
#include <string_view>

namespace OpenSidecar
{
    using VideoCodec = FfmpegAvcEncoder::Codec;

    inline const char* VideoCodecName(VideoCodec codec)
    {
        switch (codec)
        {
        case VideoCodec::MediaFoundation: return "h264_mf";
        case VideoCodec::Nvenc: return "nvenc";
        default: return "libx264";
        }
    }

    struct VideoEncoderSettings
    {
        UINT Width, Height, Fps, Bitrate, Gop;
        UINT SampleSeconds = 0; // Session startup only needs three pictures.
    };

    struct VideoEncoderSample
    {
        UINT Frames = 0, Keyframes = 0, MaxSlices = 0;
        long long FirstFrameMs = -1;
        double DeliveredFps = 0;
        bool QualcommEncoded = false;
    };

    // This is FFmpeg's selected transform, not the names of enumerated
    // candidates. Keep raw child output out of the machine-readable result.
    inline bool SelectedQualcommMft(std::string_view log)
    {
        constexpr std::string_view marker = "MFT name: '";
        const auto start = log.find(marker);
        if (start == std::string_view::npos) return false;
        const auto name = log.substr(start + marker.size());
        return name.starts_with("QCOM ") || name.starts_with("Qualcomm ") ||
            name.starts_with("QUALCOMM ");
    }

    inline const char* EncoderStartupError(std::string_view log, bool running)
    {
        if (log.find("could not find any MFT") != std::string_view::npos) return "no_mft";
        if (log.find("could not create MFT") != std::string_view::npos) return "activation_failed";
        if (log.find("format negotiation failed") != std::string_view::npos ||
            log.find("could not set input type") != std::string_view::npos ||
            log.find("could not set output type") != std::string_view::npos) return "unsupported_format";
        if (log.find("Unknown encoder") != std::string_view::npos) return "missing_encoder";
        return running ? "timeout" : "encoder_exited";
    }

    // A registered MFT can still fail on a specific frame size or profile.
    // Exercise the same FFmpeg options, reader and Sidecar packetizer as a
    // session, without reading any desktop pixels or opening a USB device.
    inline const char* CheckVideoEncoder(const wchar_t* path, VideoCodec codec,
        const VideoEncoderSettings& settings, VideoEncoderSample& sample)
    {
        using Clock = std::chrono::steady_clock;
        sample = VideoEncoderSample{};
        const auto start = Clock::now();
        FfmpegAvcEncoder encoder;
        if (FAILED(encoder.Begin(settings.Width, settings.Height, settings.Width,
                settings.Height, settings.Fps, settings.Bitrate, settings.Gop,
                path, codec, true, false)))
            return "launch_failed";

        H264RtpPacketizerConfig config{};
        config.EmitAppleRtpExtension = true;
        config.RawAccessUnitFragmentation = true;
        config.EmitAppleMediaHeader = true;
        config.AppleVideoWidth = static_cast<uint16_t>(settings.Width);
        config.AppleVideoHeight = static_cast<uint16_t>(settings.Height);
        config.RtpClockRateHz = 24000;
        H264RtpPacketizer packetizer(config);
        std::vector<H264RtpPacket> packets;
        const UINT target = settings.SampleSeconds ? settings.Fps * settings.SampleSeconds : 3;
        const auto deadline = start + std::chrono::seconds(5 + 2 * settings.SampleSeconds);
        auto lastFrame = start;
        auto firstFrame = start;
        while (encoder.Running() && Clock::now() < deadline &&
            Clock::now() - lastFrame < std::chrono::seconds(5))
        {
            std::vector<FfmpegAvcEncoder::AccessUnit> units;
            encoder.Drain(units, std::chrono::milliseconds(100));
            const auto& log = encoder.ReadStartupLog();
            for (const auto& unit : units)
            {
                const auto& data = unit.Data;
                unsigned slices = 0;
                bool idr = false;
                for (size_t i = 0; i < data.size(); ++i)
                {
                    const auto prefix = AvcBitstream::StartCodeLengthAt(data.data(), data.size(), i);
                    if (!prefix) continue;
                    i += prefix;
                    if (i == data.size()) return "truncated_nal";
                    const auto type = data[i] & 31;
                    if (type >= 1 && type <= 5) ++slices;
                    if (type == 5) idr = true;
                }
                if (!slices || slices > 8) return "incompatible_slices";
                if ((!sample.Frames || settings.Gop == 1) && !idr) return "missing_idr";
                if (FAILED(packetizer.PacketizeAccessUnit(data.data(), data.size(),
                        (sample.Frames + 1) * config.RtpClockRateHz / settings.Fps, packets)) ||
                    packets.empty() || packetizer.ConfigGroupsEmitted() == 0)
                    return "invalid_sidecar_frame";
                if (!sample.Frames)
                {
                    firstFrame = unit.ReadyAt;
                    sample.FirstFrameMs = std::chrono::duration_cast<std::chrono::milliseconds>(firstFrame - start).count();
                }
                lastFrame = unit.ReadyAt;
                if (idr) ++sample.Keyframes;
                if (slices > sample.MaxSlices) sample.MaxSlices = slices;
                if (++sample.Frames == target)
                {
                    // With -re the input is paced. Measure arrival cadence after
                    // the first complete frame, not maximum encoding throughput.
                    const auto elapsed = std::chrono::duration<double>(lastFrame - firstFrame).count();
                    if (settings.SampleSeconds && elapsed > 0)
                        sample.DeliveredFps = (sample.Frames - 1) / elapsed;
                    sample.QualcommEncoded = codec == VideoCodec::MediaFoundation && SelectedQualcommMft(log);
                    return nullptr;
                }
            }
        }
        return EncoderStartupError(encoder.ReadStartupLog(), encoder.Running());
    }

    // Match FFmpeg's hardware enumeration (no input subtype filter).
    // Registration tells us what the driver exposes, not whether it works.
    struct HardwareH264Inventory
    {
        int Registered = -1;
        bool Qualcomm = false;
    };

    inline HardwareH264Inventory FindHardwareH264()
    {
        HardwareH264Inventory result;
        if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return result;
        if (SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_LITE)))
        {
            MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, MFVideoFormat_H264};
            IMFActivate** devices = nullptr;
            UINT32 count = 0;
            if (SUCCEEDED(MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER,
                    MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                    nullptr, &output, &devices, &count)))
            {
                result.Registered = static_cast<int>(count);
                for (UINT32 i = 0; i < count; ++i)
                {
                    wchar_t name[256]{};
                    if (SUCCEEDED(devices[i]->GetString(MFT_FRIENDLY_NAME_Attribute,
                            name, static_cast<UINT32>(std::size(name)), nullptr)))
                    {
                        _wcslwr_s(name);
                        if (std::wcsstr(name, L"qcom") || std::wcsstr(name, L"qualcomm"))
                            result.Qualcomm = true;
                    }
                    devices[i]->Release();
                }
                CoTaskMemFree(devices);
            }
            MFShutdown();
        }
        CoUninitialize();
        return result;
    }

    inline bool SelectVideoEncoder(const wchar_t* path, const wchar_t* mode,
        const VideoEncoderSettings& settings, VideoCodec& codec)
    {
        const bool automatic = _wcsicmp(mode, L"auto") == 0;
        const bool software = _wcsicmp(mode, L"software") == 0;
        if (!automatic && !software && _wcsicmp(mode, L"hardware") != 0) return false;
        const auto inventory = FindHardwareH264();
        codec = software ? VideoCodec::X264 : VideoCodec::MediaFoundation;
        VideoEncoderSample sample;
        const char* error = CheckVideoEncoder(path, codec, settings, sample);
        const char* fallback = nullptr;
        if (automatic && error)
        {
            fallback = error;
            codec = VideoCodec::X264;
            error = CheckVideoEncoder(path, codec, settings, sample);
        }
        char measured[32] = "null";
        if (sample.DeliveredFps > 0)
            std::snprintf(measured, sizeof(measured), "%.2f", sample.DeliveredFps);
        std::printf("{\"video_encoder_check\":%s,\"encoder\":\"%s\","
            "\"width\":%u,\"height\":%u,\"fps\":%u,\"hardware_error\":\"%s\","
            "\"hardware_mfts\":%d,\"qualcomm_registered\":%s,\"qualcomm_encoded\":%s,"
            "\"frames\":%u,\"keyframes\":%u,\"max_slices\":%u,\"first_frame_ms\":%lld,"
            "\"sample_fps\":%s,\"error\":\"%s\"}\n", error ? "false" : "true", VideoCodecName(codec),
            settings.Width, settings.Height, settings.Fps, fallback ? fallback : "",
            inventory.Registered, inventory.Qualcomm ? "true" : "false",
            sample.QualcommEncoded ? "true" : "false", sample.Frames, sample.Keyframes,
            sample.MaxSlices, sample.FirstFrameMs, measured, error ? error : "");
        return !error;
    }

    inline int RunVideoEncoderCheck(int argc, wchar_t** argv)
    {
        if (argc != 9 && argc != 10) return 2;
        const auto number = [](const wchar_t* text) -> UINT {
            wchar_t* end = nullptr;
            const auto value = std::wcstoul(text, &end, 10);
            return end != text && !*end ? static_cast<UINT>(value) : 0;
        };
        VideoEncoderSettings s{number(argv[4]), number(argv[5]), number(argv[6]),
            number(argv[7]), number(argv[8])};
        if (argc == 10)
        {
            s.SampleSeconds = number(argv[9]);
            if (!s.SampleSeconds || s.SampleSeconds > 30) return 2;
        }
        if (s.Width < 640 || s.Width > 4096 || s.Width % 2 ||
            s.Height < 480 || s.Height > 4096 || s.Height % 2 ||
            s.Fps < 5 || s.Fps > 60 || s.Bitrate < 2'000'000 || s.Bitrate > 40'000'000 ||
            !s.Gop || s.Gop > 120) return 2;
        VideoCodec selected{};
        return SelectVideoEncoder(argv[2], argv[3], s, selected) ? 0 : 1;
    }
}
