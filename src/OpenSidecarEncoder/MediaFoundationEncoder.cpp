#include "MediaFoundationEncoder.h"

#include <mfapi.h>
#include <mferror.h>
#include <mftransform.h>
#include <cstdio>

#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "ole32.lib")

using Microsoft::WRL::ComPtr;

namespace OpenSidecar
{
    namespace
    {
        GUID OutputSubtype(VideoCodec codec)
        {
            return codec == VideoCodec::Avc ? MFVideoFormat_H264 : MFVideoFormat_HEVC;
        }

        const wchar_t* CodecName(VideoCodec codec)
        {
            return codec == VideoCodec::Avc ? L"AVC/H.264" : L"HEVC/H.265";
        }
    }

    MediaFoundationVideoEncoder::~MediaFoundationVideoEncoder()
    {
        End();
    }

    HRESULT MediaFoundationVideoEncoder::Begin(const std::wstring& OutputPath, ID3D11Device* Device,
                                                const VideoEncoderConfig& Config)
    {
        if (!Device || OutputPath.empty() || Config.Width == 0 || Config.Height == 0 ||
            Config.FrameRateNum == 0 || Config.FrameRateDen == 0 || Config.Bitrate == 0 ||
            (Config.Codec != VideoCodec::Avc && Config.Codec != VideoCodec::Hevc))
        {
            return E_INVALIDARG;
        }
        if (m_Writer || m_MediaFoundationStarted)
        {
            return MF_E_INVALIDREQUEST;
        }
        m_Config = Config;
        m_Frames = 0;

        HRESULT hr = MFStartup(MF_VERSION);
        if (FAILED(hr)) { return hr; }
        m_MediaFoundationStarted = true;

        // Media Foundation shares the D3D device across threads, so protect its multithreaded use.
        ComPtr<ID3D10Multithread> multithread;
        if (SUCCEEDED(Device->QueryInterface(IID_PPV_ARGS(&multithread))))
        {
            multithread->SetMultithreadProtected(TRUE);
        }

        UINT resetToken = 0;
        hr = MFCreateDXGIDeviceManager(&resetToken, &m_DeviceManager);
        if (FAILED(hr)) { return hr; }
        hr = m_DeviceManager->ResetDevice(Device, resetToken);
        if (FAILED(hr)) { return hr; }

        ComPtr<IMFAttributes> writerAttributes;
        hr = MFCreateAttributes(&writerAttributes, 4);
        if (FAILED(hr)) { return hr; }
        hr = writerAttributes->SetUnknown(MF_SINK_WRITER_D3D_MANAGER, m_DeviceManager.Get());
        if (FAILED(hr)) { return hr; }
        hr = writerAttributes->SetUINT32(MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, TRUE);
        if (FAILED(hr)) { return hr; }
        hr = writerAttributes->SetUINT32(MF_SINK_WRITER_DISABLE_THROTTLING, TRUE);
        if (FAILED(hr)) { return hr; }
        hr = writerAttributes->SetGUID(MF_TRANSCODE_CONTAINERTYPE, MFTranscodeContainerType_MPEG4);
        if (FAILED(hr)) { return hr; }

        hr = MFCreateSinkWriterFromURL(OutputPath.c_str(), nullptr, writerAttributes.Get(), &m_Writer);
        if (FAILED(hr)) { return hr; }

        ComPtr<IMFMediaType> outType;
        hr = MFCreateMediaType(&outType);
        if (FAILED(hr)) { return hr; }
        hr = outType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (FAILED(hr)) { return hr; }
        hr = outType->SetGUID(MF_MT_SUBTYPE, OutputSubtype(m_Config.Codec));
        if (FAILED(hr)) { return hr; }
        hr = outType->SetUINT32(MF_MT_AVG_BITRATE, m_Config.Bitrate);
        if (FAILED(hr)) { return hr; }
        hr = outType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        if (FAILED(hr)) { return hr; }
        hr = outType->SetUINT32(MF_MT_MAX_KEYFRAME_SPACING, m_Config.KeyFrameSpacing);
        if (FAILED(hr)) { return hr; }
        hr = MFSetAttributeSize(outType.Get(), MF_MT_FRAME_SIZE, m_Config.Width, m_Config.Height);
        if (FAILED(hr)) { return hr; }
        hr = MFSetAttributeRatio(outType.Get(), MF_MT_FRAME_RATE, m_Config.FrameRateNum, m_Config.FrameRateDen);
        if (FAILED(hr)) { return hr; }
        hr = MFSetAttributeRatio(outType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
        if (FAILED(hr)) { return hr; }
        hr = m_Writer->AddStream(outType.Get(), &m_StreamIndex);
        if (FAILED(hr)) { return hr; }

        ComPtr<IMFMediaType> inType;
        hr = MFCreateMediaType(&inType);
        if (FAILED(hr)) { return hr; }
        hr = inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (FAILED(hr)) { return hr; }
        hr = inType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_ARGB32);
        if (FAILED(hr)) { return hr; }
        hr = inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        if (FAILED(hr)) { return hr; }
        hr = MFSetAttributeSize(inType.Get(), MF_MT_FRAME_SIZE, m_Config.Width, m_Config.Height);
        if (FAILED(hr)) { return hr; }
        hr = MFSetAttributeRatio(inType.Get(), MF_MT_FRAME_RATE, m_Config.FrameRateNum, m_Config.FrameRateDen);
        if (FAILED(hr)) { return hr; }
        hr = MFSetAttributeRatio(inType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
        if (FAILED(hr)) { return hr; }
        hr = m_Writer->SetInputMediaType(m_StreamIndex, inType.Get(), nullptr);
        if (FAILED(hr)) { return hr; }

        return m_Writer->BeginWriting();
    }

    HRESULT MediaFoundationVideoEncoder::WriteFrame(ID3D11Texture2D* BgraTexture,
                                                      LONGLONG TimeHns, LONGLONG DurationHns)
    {
        if (!m_Writer) { return MF_E_NOT_INITIALIZED; }
        if (!BgraTexture || DurationHns <= 0 || TimeHns < 0) { return E_INVALIDARG; }

        D3D11_TEXTURE2D_DESC desc{};
        BgraTexture->GetDesc(&desc);
        if (desc.Width != m_Config.Width || desc.Height != m_Config.Height ||
            desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM)
        {
            return MF_E_INVALIDMEDIATYPE;
        }

        ComPtr<IMFMediaBuffer> buffer;
        HRESULT hr = MFCreateDXGISurfaceBuffer(__uuidof(ID3D11Texture2D), BgraTexture, 0, FALSE, &buffer);
        if (FAILED(hr)) { return hr; }

        ComPtr<IMF2DBuffer> buffer2D;
        if (SUCCEEDED(buffer.As(&buffer2D)))
        {
            DWORD length = 0;
            if (SUCCEEDED(buffer2D->GetContiguousLength(&length)))
            {
                hr = buffer->SetCurrentLength(length);
                if (FAILED(hr)) { return hr; }
            }
        }

        ComPtr<IMFSample> sample;
        hr = MFCreateSample(&sample);
        if (FAILED(hr)) { return hr; }
        hr = sample->AddBuffer(buffer.Get());
        if (FAILED(hr)) { return hr; }
        hr = sample->SetSampleTime(TimeHns);
        if (FAILED(hr)) { return hr; }
        hr = sample->SetSampleDuration(DurationHns);
        if (FAILED(hr)) { return hr; }

        hr = m_Writer->WriteSample(m_StreamIndex, sample.Get());
        if (SUCCEEDED(hr)) { m_Frames++; }
        return hr;
    }

    HRESULT MediaFoundationVideoEncoder::GetStatistics(MF_SINK_WRITER_STATISTICS* Statistics) const
    {
        if (!Statistics) { return E_POINTER; }
        *Statistics = {};
        Statistics->cb = sizeof(*Statistics);
        return m_Writer ? m_Writer->GetStatistics(m_StreamIndex, Statistics) : MF_E_NOT_INITIALIZED;
    }

    void MediaFoundationVideoEncoder::PrintDiagnostics() const
    {
        ComPtr<IMFSinkWriterEx> extended;
        if (!m_Writer || FAILED(m_Writer.As(&extended)))
        {
            printf("transform_inspection=unavailable\n");
            return;
        }
        printf("codec=%ls\n", CodecName(m_Config.Codec));
        for (DWORD index = 0; index < 16; ++index)
        {
            GUID category{};
            ComPtr<IMFTransform> transform;
            if (FAILED(extended->GetTransformForStream(m_StreamIndex, index, &category, &transform))) { break; }
            ComPtr<IMFAttributes> attributes;
            printf("transform[%lu].encoder=%s\n", index, category == MFT_CATEGORY_VIDEO_ENCODER ? "true" : "false");
            if (FAILED(transform->GetAttributes(&attributes))) { continue; }
            wchar_t* name = nullptr;
            UINT32 length = 0;
            if (SUCCEEDED(attributes->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute, &name, &length)))
            {
                printf("transform[%lu].name=%ls\n", index, name);
                CoTaskMemFree(name);
            }
            UINT32 size = 0;
            HRESULT hardware = attributes->GetStringLength(MFT_ENUM_HARDWARE_URL_Attribute, &size);
            printf("transform[%lu].hardware_url=%s\n", index, SUCCEEDED(hardware) && size ? "present" : "unknown");
            UINT32 aware = 0;
            if (SUCCEEDED(attributes->GetUINT32(MF_SA_D3D11_AWARE, &aware)))
            { printf("transform[%lu].d3d11_aware=%u\n", index, aware); }
        }
    }

    HRESULT MediaFoundationVideoEncoder::End()
    {
        HRESULT hr = S_OK;
        if (m_Writer)
        {
            hr = m_Writer->Finalize();
            m_Writer.Reset();
        }
        m_DeviceManager.Reset();
        if (m_MediaFoundationStarted)
        {
            MFShutdown();
            m_MediaFoundationStarted = false;
        }
        return hr;
    }
}
