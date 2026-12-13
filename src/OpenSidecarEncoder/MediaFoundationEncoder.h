#pragma once

// D3D11 BGRA texture to encoded MP4 using the Windows Media Foundation Sink Writer.
// This is an offline encoder/capture path; it does not packetize or transmit Sidecar video.

#include <windows.h>
#include <d3d11.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <wrl/client.h>
#include <string>

namespace OpenSidecar
{
    enum class VideoCodec
    {
        Avc,
        Hevc,
    };

    struct VideoEncoderConfig
    {
        UINT Width = 1920;
        UINT Height = 1080;
        UINT FrameRateNum = 60;
        UINT FrameRateDen = 1;
        UINT Bitrate = 20000000;
        UINT KeyFrameSpacing = 60;
        VideoCodec Codec = VideoCodec::Hevc;
    };

    class MediaFoundationVideoEncoder
    {
    public:
        MediaFoundationVideoEncoder() = default;
        ~MediaFoundationVideoEncoder();

        MediaFoundationVideoEncoder(const MediaFoundationVideoEncoder&) = delete;
        MediaFoundationVideoEncoder& operator=(const MediaFoundationVideoEncoder&) = delete;

        HRESULT Begin(const std::wstring& OutputPath, ID3D11Device* Device, const VideoEncoderConfig& Config);
        HRESULT WriteFrame(ID3D11Texture2D* BgraTexture, LONGLONG TimeHns, LONGLONG DurationHns);
        HRESULT End();

        UINT64 FramesWritten() const { return m_Frames; }
        void PrintDiagnostics() const;
        HRESULT GetStatistics(MF_SINK_WRITER_STATISTICS* Statistics) const;
        VideoCodec Codec() const { return m_Config.Codec; }

    private:
        bool m_MediaFoundationStarted = false;
        Microsoft::WRL::ComPtr<IMFDXGIDeviceManager> m_DeviceManager;
        Microsoft::WRL::ComPtr<IMFSinkWriter> m_Writer;
        DWORD m_StreamIndex = 0;
        VideoEncoderConfig m_Config{};
        UINT64 m_Frames = 0;
    };
}
