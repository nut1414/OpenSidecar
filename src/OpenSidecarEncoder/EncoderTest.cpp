//
// User-mode harness that exercises the Media Foundation encoder end to end without the driver:
// it renders an animated BGRA pattern into a ring of GPU textures and encodes to AVC or HEVC MP4.
// This proves the Windows encode path on real GPU surfaces without elevation or driver install.
//
//   OpenSidecarEncoderTest [out.mp4] [width] [height] [frames] [fps] [bitrateBps] [avc|hevc]
//

#include "MediaFoundationEncoder.h"

#include <dxgi.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <vector>

using Microsoft::WRL::ComPtr;
using namespace OpenSidecar;

static UINT ArgU(int argc, wchar_t** argv, int index, UINT fallback)
{
    if (argc > index)
    {
        int v = _wtoi(argv[index]);
        if (v > 0) { return static_cast<UINT>(v); }
    }
    return fallback;
}

int wmain(int argc, wchar_t** argv)
{
    const std::wstring OutPath = (argc > 1) ? argv[1] : L"opensidecar-encode-test.mp4";
    VideoEncoderConfig Config;
    Config.Width = ArgU(argc, argv, 2, 1920);
    Config.Height = ArgU(argc, argv, 3, 1080);
    const UINT FrameCount = ArgU(argc, argv, 4, 150);
    Config.FrameRateNum = ArgU(argc, argv, 5, 60);
    Config.FrameRateDen = 1;
    Config.Bitrate = ArgU(argc, argv, 6, 20000000);
    Config.KeyFrameSpacing = Config.FrameRateNum; // one key frame per second
    if (argc > 7)
    {
        if (_wcsicmp(argv[7], L"avc") == 0) { Config.Codec = VideoCodec::Avc; }
        else if (_wcsicmp(argv[7], L"hevc") == 0) { Config.Codec = VideoCodec::Hevc; }
        else { wprintf(L"Codec must be avc or hevc.\n"); return 2; }
    }

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) { wprintf(L"CoInitializeEx failed 0x%08lX\n", (unsigned long)hr); return 1; }

    UINT DeviceFlags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    ComPtr<ID3D11Device> Device;
    ComPtr<ID3D11DeviceContext> Context;
    D3D_FEATURE_LEVEL FeatureLevel = {};
    hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, DeviceFlags, nullptr, 0,
        D3D11_SDK_VERSION, &Device, &FeatureLevel, &Context);
    if (FAILED(hr))
    {
        wprintf(L"D3D11CreateDevice(HARDWARE) failed 0x%08lX\n", (unsigned long)hr);
        return 1;
    }

    // Ring of BGRA render targets so the async encoder never reads a surface we are overwriting.
    const UINT Ring = 8;
    std::vector<ComPtr<ID3D11Texture2D>> Textures(Ring);
    std::vector<ComPtr<ID3D11RenderTargetView>> Rtvs(Ring);
    D3D11_TEXTURE2D_DESC Desc = {};
    Desc.Width = Config.Width;
    Desc.Height = Config.Height;
    Desc.MipLevels = 1;
    Desc.ArraySize = 1;
    Desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    Desc.SampleDesc.Count = 1;
    Desc.Usage = D3D11_USAGE_DEFAULT;
    Desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    for (UINT i = 0; i < Ring; ++i)
    {
        hr = Device->CreateTexture2D(&Desc, nullptr, &Textures[i]);
        if (FAILED(hr)) { wprintf(L"CreateTexture2D failed 0x%08lX\n", (unsigned long)hr); return 1; }
        hr = Device->CreateRenderTargetView(Textures[i].Get(), nullptr, &Rtvs[i]);
        if (FAILED(hr)) { wprintf(L"CreateRenderTargetView failed 0x%08lX\n", (unsigned long)hr); return 1; }
    }

    MediaFoundationVideoEncoder Encoder;
    hr = Encoder.Begin(OutPath, Device.Get(), Config);
    if (FAILED(hr))
    {
        wprintf(L"MediaFoundationVideoEncoder.Begin failed 0x%08lX (size=%ux%u fps=%u bitrate=%u)\n",
            (unsigned long)hr, Config.Width, Config.Height, Config.FrameRateNum, Config.Bitrate);
        return 1;
    }
    Encoder.PrintDiagnostics();

    const LONGLONG Duration = 10000000LL * Config.FrameRateDen / Config.FrameRateNum;
    for (UINT i = 0; i < FrameCount; ++i)
    {
        const UINT slot = i % Ring;
        // Animated colour so the stream carries real inter-frame change (not a static image).
        const float t = static_cast<float>(i) / FrameCount;
        const FLOAT Color[4] = { 0.5f + 0.5f * sinf(t * 6.2831853f),
                                 0.5f + 0.5f * sinf(t * 6.2831853f + 2.094f),
                                 0.5f + 0.5f * sinf(t * 6.2831853f + 4.188f),
                                 1.0f };
        Context->ClearRenderTargetView(Rtvs[slot].Get(), Color);
        Context->Flush();

        hr = Encoder.WriteFrame(Textures[slot].Get(), static_cast<LONGLONG>(i) * Duration, Duration);
        if (FAILED(hr))
        {
            wprintf(L"WriteFrame %u failed 0x%08lX\n", i, (unsigned long)hr);
            break;
        }
    }

    HRESULT FinalizeHr = Encoder.End();
    CoUninitialize();

    if (FAILED(hr) || FAILED(FinalizeHr))
    {
        wprintf(L"Encode incomplete (writeHr=0x%08lX finalizeHr=0x%08lX)\n",
            (unsigned long)hr, (unsigned long)FinalizeHr);
        return 1;
    }

    // Report the output size as evidence it actually encoded.
    HANDLE File = CreateFileW(OutPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    LARGE_INTEGER FileSize = {};
    if (File != INVALID_HANDLE_VALUE) { GetFileSizeEx(File, &FileSize); CloseHandle(File); }
    wprintf(L"OK: %llu frames -> %ls (%lld bytes), %ux%u @ %u fps, %u bps %ls\n",
        (unsigned long long)Encoder.FramesWritten(), OutPath.c_str(), (long long)FileSize.QuadPart,
        Config.Width, Config.Height, Config.FrameRateNum, Config.Bitrate,
        Config.Codec == VideoCodec::Avc ? L"AVC/H.264" : L"HEVC/H.265");
    return (FileSize.QuadPart > 0) ? 0 : 1;
}
