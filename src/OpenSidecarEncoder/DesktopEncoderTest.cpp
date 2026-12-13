// Bounded real-desktop diagnostic. Captures only the OpenSidecar display.
#include "MediaFoundationEncoder.h"
#include <dxgi1_2.h>
#include <chrono>
#include <thread>
#include <cstdio>
#include <stdexcept>
#include <vector>
#include <algorithm>
#include <cwchar>

using Microsoft::WRL::ComPtr;
using Clock = std::chrono::steady_clock;
static void Check(HRESULT hr, const char* operation)
{
    if (FAILED(hr))
    {
        printf("failure=%s hr=0x%08lX\n", operation, static_cast<unsigned long>(hr));
        throw std::runtime_error(operation);
    }
}
static double Milliseconds(Clock::duration duration)
{ return std::chrono::duration<double, std::milli>(duration).count(); }

int wmain(int argc, wchar_t** argv)
{
    if (argc < 4 || argc > 5)
    {
        printf("Usage: OpenSidecarDesktopEncoderTest output.mp4 seconds fps [avc|hevc]\nOnly captures the attached non-primary OpenSidecar display. Output must not exist.\n");
        return 2;
    }
    wchar_t* end = nullptr;
    long seconds = wcstol(argv[2], &end, 10);
    if (*end || seconds < 1 || seconds > 30) { return 2; }
    long fps = wcstol(argv[3], &end, 10);
    if (*end || fps < 1 || fps > 60) { return 2; }
    if (GetFileAttributesW(argv[1]) != INVALID_FILE_ATTRIBUTES) { printf("Output already exists.\n"); return 2; }
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) { return 1; }
    int result = 0;
    try
    {
        std::wstring target;
        for (DWORD index = 0;; ++index)
        {
            DISPLAY_DEVICEW display{};
            display.cb = sizeof(display);
            if (!EnumDisplayDevicesW(nullptr, index, &display, 0)) { break; }
            if (wcsstr(display.DeviceString, L"OpenSidecar") &&
                (display.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) &&
                !(display.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE))
            {
                if (!target.empty()) { throw std::runtime_error("Multiple OpenSidecar outputs; ambiguous capture refused"); }
                target = display.DeviceName;
            }
        }
        if (target.empty()) { throw std::runtime_error("No attached secondary OpenSidecar display"); }
        ComPtr<IDXGIFactory1> factory;
        Check(CreateDXGIFactory1(IID_PPV_ARGS(&factory)), "CreateDXGIFactory1");
        ComPtr<IDXGIAdapter1> selectedAdapter;
        ComPtr<IDXGIOutput> selectedOutput;
        DXGI_OUTPUT_DESC outputDesc{};
        for (UINT a = 0; !selectedOutput; ++a)
        {
            ComPtr<IDXGIAdapter1> adapter;
            HRESULT hr = factory->EnumAdapters1(a, &adapter);
            if (hr == DXGI_ERROR_NOT_FOUND) { break; }
            Check(hr, "EnumAdapters1");
            for (UINT o = 0;; ++o)
            {
                ComPtr<IDXGIOutput> output;
                hr = adapter->EnumOutputs(o, &output);
                if (hr == DXGI_ERROR_NOT_FOUND) { break; }
                Check(hr, "EnumOutputs");
                DXGI_OUTPUT_DESC desc{};
                Check(output->GetDesc(&desc), "GetDesc");
                if (target == desc.DeviceName)
                { selectedAdapter = adapter; selectedOutput = output; outputDesc = desc; break; }
            }
        }
        if (!selectedOutput) { throw std::runtime_error("OpenSidecar output absent from DXGI"); }
        if (outputDesc.Rotation != DXGI_MODE_ROTATION_IDENTITY)
        { throw std::runtime_error("Rotated capture not supported by this diagnostic"); }
        DXGI_ADAPTER_DESC1 adapterDesc{};
        Check(selectedAdapter->GetDesc1(&adapterDesc), "GetDesc1");
        printf("display=%ls adapter=%ls\n", target.c_str(), adapterDesc.Description);
        ComPtr<ID3D11Device> device;
        ComPtr<ID3D11DeviceContext> context;
        Check(D3D11CreateDevice(selectedAdapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
            nullptr, 0, D3D11_SDK_VERSION, &device, nullptr, &context), "D3D11CreateDevice");
        ComPtr<IDXGIOutput1> output1;
        Check(selectedOutput.As(&output1), "IDXGIOutput1");
        ComPtr<IDXGIOutputDuplication> duplication;
        Check(output1->DuplicateOutput(device.Get(), &duplication), "DuplicateOutput");
        DXGI_OUTDUPL_DESC duplicationDesc{};
        duplication->GetDesc(&duplicationDesc);
        OpenSidecar::VideoEncoderConfig config;
        config.Width = duplicationDesc.ModeDesc.Width;
        config.Height = duplicationDesc.ModeDesc.Height;
        config.FrameRateNum = static_cast<UINT>(fps);
        if (argc == 5)
        {
            if (_wcsicmp(argv[4], L"avc") == 0) { config.Codec = OpenSidecar::VideoCodec::Avc; }
            else if (_wcsicmp(argv[4], L"hevc") == 0) { config.Codec = OpenSidecar::VideoCodec::Hevc; }
            else { throw std::runtime_error("Codec must be avc or hevc"); }
        }
        printf("size=%ux%u target_fps=%ld seconds=%ld\n", config.Width, config.Height, fps, seconds);
        OpenSidecar::MediaFoundationVideoEncoder encoder;
        Check(encoder.Begin(argv[1], device.Get(), config), "Encoder.Begin");
        encoder.PrintDiagnostics();
        ComPtr<ID3D11Texture2D> lastTexture;
        unsigned updates = 0, repeats = 0, coalesced = 0;
        DWORD peakQueued = 0;
        std::vector<double> submitTimes;
        auto start = Clock::now();
        const LONGLONG duration = 10000000 / fps;
        const long frameCount = seconds * fps;
        for (long frame = 0; frame < frameCount; ++frame)
        {
            std::this_thread::sleep_until(start + std::chrono::nanoseconds(1000000000LL * frame / fps));
            DXGI_OUTDUPL_FRAME_INFO info{};
            ComPtr<IDXGIResource> resource;
            HRESULT hr = duplication->AcquireNextFrame(lastTexture ? 0 : 1000, &info, &resource);
            if (hr == DXGI_ERROR_WAIT_TIMEOUT)
            {
                if (!lastTexture) { throw std::runtime_error("No initial desktop frame"); }
                ++repeats;
            }
            else
            {
                Check(hr, "AcquireNextFrame");
                // Always release duplication ownership even if a texture/copy check fails.
                struct ReleaseFrame { IDXGIOutputDuplication* value; ~ReleaseFrame() { value->ReleaseFrame(); } } release{duplication.Get()};
                ComPtr<ID3D11Texture2D> source;
                Check(resource.As(&source), "Captured texture");
                D3D11_TEXTURE2D_DESC desc{};
                source->GetDesc(&desc);
                if (desc.Width != config.Width || desc.Height != config.Height || desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM)
                { throw std::runtime_error("Capture size/format changed"); }
                desc.Usage = D3D11_USAGE_DEFAULT;
                desc.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
                desc.CPUAccessFlags = 0;
                desc.MiscFlags = 0;
                // Fresh immutable GPU texture per update: no unsafe reuse while MF owns a sample.
                ComPtr<ID3D11Texture2D> copy;
                Check(device->CreateTexture2D(&desc, nullptr, &copy), "CreateTexture2D");
                context->CopyResource(copy.Get(), source.Get());
                lastTexture = copy;
                ++updates;
                if (info.AccumulatedFrames > 1) { coalesced += info.AccumulatedFrames - 1; }
            }
            auto submitted = Clock::now();
            Check(encoder.WriteFrame(lastTexture.Get(), frame * duration, duration), "WriteFrame");
            submitTimes.push_back(Milliseconds(Clock::now() - submitted));
            MF_SINK_WRITER_STATISTICS stats{};
            if (SUCCEEDED(encoder.GetStatistics(&stats)))
            {
                peakQueued = (std::max)(peakQueued, stats.dwByteCountQueued);
                if (stats.dwByteCountQueued > 256 * 1024 * 1024)
                { throw std::runtime_error("Writer queue exceeded 256 MiB diagnostic limit"); }
            }
        }
        double captureMs = Milliseconds(Clock::now() - start);
        MF_SINK_WRITER_STATISTICS stats{};
        if (SUCCEEDED(encoder.GetStatistics(&stats)))
        { printf("before_finalize_received=%llu encoded=%llu processed=%llu peak_queued_bytes=%lu\n",
            stats.qwNumSamplesReceived, stats.qwNumSamplesEncoded, stats.qwNumSamplesProcessed, peakQueued); }
        auto finalizeStart = Clock::now();
        Check(encoder.End(), "Finalize");
        std::sort(submitTimes.begin(), submitTimes.end());
        printf("frames=%llu updates=%u idle_repeats=%u desktop_updates_coalesced=%u\n", encoder.FramesWritten(), updates, repeats, coalesced);
        printf("capture_submit_ms=%.2f finalize_ms=%.2f total_fps=%.2f submit_p50_ms=%.3f submit_p95_ms=%.3f\n",
            captureMs, Milliseconds(Clock::now() - finalizeStart),
            encoder.FramesWritten() * 1000.0 / Milliseconds(Clock::now() - start),
            submitTimes[submitTimes.size() / 2], submitTimes[(submitTimes.size() - 1) * 95 / 100]);
    }
    catch (const std::exception& error) { printf("error=%s\n", error.what()); result = 1; }
    CoUninitialize();
    return result;
}
