#include "FfmpegAvcEncoder.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace OpenSidecar
{
    namespace
    {
        // Builds " -flag value ..." command lines without a shell.
        std::wstring Quote(const std::wstring& value)
        {
            std::wstring out = L"\"";
            out += value;
            out += L"\"";
            return out;
        }

        // ddagrab indexes outputs on the default D3D11 adapter. Match the
        // selected monitor by physical bounds, never assume an output index.
        int FindGpuOutput(int x, int y, UINT width, UINT height)
        {
            Microsoft::WRL::ComPtr<IDXGIFactory1> factory;
            Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter;
            if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(factory.GetAddressOf()))) ||
                FAILED(factory->EnumAdapters1(0, &adapter))) return -1;
            for (UINT i = 0; ; ++i)
            {
                Microsoft::WRL::ComPtr<IDXGIOutput> output;
                if (FAILED(adapter->EnumOutputs(i, &output))) return -1;
                DXGI_OUTPUT_DESC desc{};
                if (FAILED(output->GetDesc(&desc)) || !desc.AttachedToDesktop) continue;
                const RECT& r = desc.DesktopCoordinates;
                if (r.left == x && r.top == y && r.right - x == static_cast<int>(width) &&
                    r.bottom - y == static_cast<int>(height) &&
                    desc.Rotation == DXGI_MODE_ROTATION_IDENTITY)
                    return static_cast<int>(i);
            }
        }
    }

    FfmpegAvcEncoder::~FfmpegAvcEncoder()
    {
        End();
    }

    void FfmpegAvcEncoder::CloseHandles()
    {
        if (m_Stdin) { CloseHandle(m_Stdin); m_Stdin = nullptr; }
        if (m_Stdout) { CloseHandle(m_Stdout); m_Stdout = nullptr; }
        if (m_Stderr) { CloseHandle(m_Stderr); m_Stderr = nullptr; }
        if (m_Process) { CloseHandle(m_Process); m_Process = nullptr; }
    }

    HRESULT FfmpegAvcEncoder::Begin(
        UINT SrcWidth, UINT SrcHeight,
        UINT OutWidth, UINT OutHeight,
        UINT Fps, UINT Bitrate, UINT KeyFrameSpacing,
        const wchar_t* FfmpegPath,
        Codec Encoder, bool SyntheticSource, bool TryGpu)
    {
        if (!SrcWidth || !SrcHeight || !OutWidth || !OutHeight || !Fps || !FfmpegPath)
        {
            return E_INVALIDARG;
        }
        m_SrcWidth = SrcWidth;
        m_SrcHeight = SrcHeight;
        m_Synthetic = SyntheticSource;
        m_StartupLog.clear();
        const bool selected = ResolveSelectedMonitorRect(m_CaptureX, m_CaptureY,
            m_CaptureWidth, m_CaptureHeight);
        wchar_t gpu[4]{};
        const bool gpuRequested = Encoder == Codec::Nvenc && TryGpu && !SyntheticSource &&
            GetEnvironmentVariableW(L"OPENSIDECAR_GPU_CAPTURE", gpu, 4) == 1 && gpu[0] == L'1';
        if (gpuRequested && !selected) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        const int gpuIndex = gpuRequested && KeyFrameSpacing == 1 && m_CaptureWidth == OutWidth &&
            m_CaptureHeight == OutHeight ? FindGpuOutput(m_CaptureX, m_CaptureY, OutWidth, OutHeight) : -1;
        m_GpuCapture = gpuIndex >= 0;
        if (gpuRequested)
            std::printf("{\"gpu_output_index\":%d,\"native_geometry\":%s}\n", gpuIndex,
                m_CaptureWidth == OutWidth && m_CaptureHeight == OutHeight ? "true" : "false");
        m_PipeSource = false;
        wchar_t stable[4]{};
        m_StableDesktop = !m_GpuCapture && !SyntheticSource && KeyFrameSpacing == 1 &&
            GetEnvironmentVariableW(L"OPENSIDECAR_STABLE_DESKTOP", stable, 4) == 1 &&
            stable[0] == L'1';
        m_LastDesktop.clear();
        m_UnchangedInputs.clear();
        m_LastIntraPicture.clear();
        m_DibWidth = OutWidth;
        m_DibHeight = OutHeight;
        if (!SyntheticSource)
        {
            wchar_t pipeKind[8]{};
            const bool pipeSource =
                GetEnvironmentVariableW(L"OPENSIDECAR_AVC_PIPE_SOURCE", pipeKind,
                    static_cast<DWORD>(std::size(pipeKind))) > 0 &&
                wcscmp(pipeKind, L"1") == 0;
            // Only when the monitor and stream aspects match (within 1%); the
            // fit/crop composition is handled in GDI otherwise.
            if (pipeSource && m_CaptureWidth && m_CaptureHeight &&
                fabs(static_cast<double>(m_CaptureWidth) / m_CaptureHeight -
                    static_cast<double>(OutWidth) / OutHeight) <= 0.01)
            {
                m_PipeSource = true;
                m_DibWidth = m_CaptureWidth;
                m_DibHeight = m_CaptureHeight;
            }
        }

        SECURITY_ATTRIBUTES security{};
        security.nLength = sizeof(security);
        security.bInheritHandle = TRUE;
        HANDLE childStdinRead = nullptr, childStdoutWrite = nullptr, childStderrWrite = nullptr;
        // A 2048x1536 BGRA frame is 12 MiB. Keep the input buffer smaller
        // than one frame while reducing pipe handoffs during each write.
        if (!CreatePipe(&childStdinRead, &m_Stdin, &security, 1024 * 1024) ||
            !CreatePipe(&m_Stdout, &childStdoutWrite, &security, 256 * 1024) ||
            !CreatePipe(&m_Stderr, &childStderrWrite, &security, 64 * 1024))
        {
            CloseHandles();
            return HRESULT_FROM_WIN32(GetLastError());
        }
        SetHandleInformation(m_Stdin, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(m_Stdout, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(m_Stderr, HANDLE_FLAG_INHERIT, 0);

        wchar_t sizeText[64]{};
        // Pipe the capture at m_DibWidth x m_DibHeight. By default that equals
        // the stream size (no swscale); OPENSIDECAR_AVC_PIPE_SOURCE=1 pipes the
        // monitor's native size and lets ffmpeg scale to the stream, halving
        // the raw pipe payload.
        swprintf_s(sizeText, L"%ux%u", m_DibWidth, m_DibHeight);
        wchar_t outSizeText[64]{};
        swprintf_s(outSizeText, L"%ux%u", OutWidth, OutHeight);
        wchar_t gopText[32]{};
        swprintf_s(gopText, L"%u", KeyFrameSpacing);
        wchar_t rateText[32]{};
        swprintf_s(rateText, L"%u", Fps);
        wchar_t bitrateText[32]{};
        swprintf_s(bitrateText, L"%u", Bitrate);

        // Keep the first raw frame read during probing so output stays aligned
        // with the capture timestamps queued by the sender.
        // At info level, FFmpeg reports the MFT it successfully activated.
        // Collect this only during a synthetic check. Disable progress chatter.
        std::wstring args = SyntheticSource && Encoder == Codec::MediaFoundation
            ? L"-hide_banner -loglevel info -nostats -nostdin "
            : L"-hide_banner -loglevel error -nostdin ";
        if (m_GpuCapture)
        {
            // D3D11 textures go directly to NVENC; only compressed bytes
            // cross the pipe. Keep a clock on static desktops as well.
            args += L"-filter_complex ddagrab=output_idx=" + std::to_wstring(gpuIndex) +
                L":draw_mouse=1:dup_frames=1:framerate=" + rateText +
                L" -fps_mode cfr -r " + rateText + L" ";
        }
        else if (SyntheticSource)
        {
            // Diagnostic animated source: proves whether the receiver keeps
            // presenting frames, independent of desktop capture.
            wchar_t lavfiText[160]{};
            swprintf_s(lavfiText, L"testsrc2=s=%ux%u:r=%u,format=bgra", OutWidth, OutHeight, Fps);
            args += L"-re ";
#if defined(_M_ARM64)
            // FFmpeg 8.1 treats a zero initial burst as its half-second
            // default. Pace from the first millisecond for short samples.
            args += L"-readrate_initial_burst 0.001 -readrate_catchup 1 ";
#endif
            args += L"-f lavfi -i " + Quote(lavfiText) + L" ";
        }
        else
        {
            args += L"-f rawvideo -pix_fmt bgra -s " + std::wstring(sizeText) +
                L" -r " + rateText + L" -i - ";
            if (m_DibWidth != OutWidth || m_DibHeight != OutHeight)
            {
                wchar_t scaler[16]{};
                const bool bicubic = GetEnvironmentVariableW(L"OPENSIDECAR_AVC_SCALER",
                    scaler, 16) == 7 && _wcsicmp(scaler, L"bicubic") == 0;
                args += L"-vf scale=" + std::wstring(outSizeText) +
                    (bicubic ? L":flags=bicubic " : L":flags=bilinear ");
            }
        }

        args += L"-b:v " + std::wstring(bitrateText) + L" -g " + gopText + L" ";
        if (Encoder == Codec::MediaFoundation)
        {
            // Request an asynchronous hardware MFT. h264_mf without
            // hw_encoding selects the synchronous software encoder. Drivers
            // may already supply an AUD. Remove existing delimiters (9) and
            // filler (12) before inserting exactly one AUD per picture, or
            // ReaderLoop sees an empty picture between adjacent delimiters.
            args += L"-c:v h264_mf -hw_encoding 1 -pix_fmt nv12 -profile:v 100 "
                L"-rate_control cbr -bf 0 -flags +low_delay "
                L"-bsf:v filter_units=remove_types=9|12,h264_metadata=aud=insert ";
        }
        else if (Encoder == Codec::Nvenc)
        {
            args += L"-profile:v high -aud 1 ";
            if (!m_GpuCapture) args += L"-pix_fmt yuv420p ";
            // FFmpeg queues NVENC output surfaces independently of frame reordering.
            wchar_t preset[8]{};
            const DWORD presetLen = GetEnvironmentVariableW(L"OPENSIDECAR_AVC_PRESET", preset, 8);
            if (presetLen == 2 && _wcsicmp(preset, L"p5") == 0)
                args += L"-c:v h264_nvenc -preset p5 ";
            else if (presetLen == 2 && _wcsicmp(preset, L"p4") == 0)
                args += L"-c:v h264_nvenc -preset p4 ";
            else
                args += L"-c:v h264_nvenc -preset p1 ";
            args += L"-tune ll -rc cbr -zerolatency 1 -delay 0 ";
            // Keep each predicted picture dependent on just the previous one.
            // NVENC's automatic reference count grows to three on this profile.
            args += L"-forced-idr 1 -bf 0 -refs 1 -dpb_size 1 -slices 1 -spatial-aq 0 ";
            // The iPad rejected nearly every all-intra CAVLC frame in live testing.
            args += L"-coder:v cabac ";
            // CBR inserts type 12 filler after small slices. It isn't sent to
            // Sidecar, but its start code changes the slice boundary seen by
            // the packetizer. Keep the final slice adjacent to the next AUD.
            if (KeyFrameSpacing == 1)
                args += L"-bsf:v filter_units=remove_types=12 ";
        }
        else
        {
            // Disable sliced threading to stay within the iPad slice limit.
            args += L"-c:v libx264 -profile:v high -pix_fmt yuv420p -aud 1 "
                L"-preset ultrafast -tune zerolatency ";
#if defined(_M_ARM64)
            // With sliced threading off, automatic frame threading can buffer
            // many pictures. Limit the fallback to one frame of thread delay.
            args += L"-threads:v 2 ";
#endif
            args += L"-x264-params slices=1:sliced-threads=0:cabac=1 ";
        }
        args += L"-flush_packets 1 -f h264 -";

        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = childStdinRead;
        startup.hStdOutput = childStdoutWrite;
        startup.hStdError = childStderrWrite;
        PROCESS_INFORMATION process{};
        std::wstring commandLine = Quote(FfmpegPath) + L" " + args;
        std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
        mutableCommand.push_back(L'\0');
        const BOOL started = CreateProcessW(
            nullptr, mutableCommand.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
        const DWORD startError = started ? ERROR_SUCCESS : GetLastError();
        CloseHandle(childStdinRead);
        CloseHandle(childStdoutWrite);
        CloseHandle(childStderrWrite);
        if (!started)
        {
            CloseHandles();
            return HRESULT_FROM_WIN32(startError);
        }
        m_Process = process.hProcess;
        CloseHandle(process.hThread);
        if (m_GpuCapture || SyntheticSource)
        {
            // Autonomous capture does not stop on stdin EOF. Tie the child
            // to this probe so Ctrl+C cannot leave a recorder running.
            m_CaptureJob = CreateJobObjectW(nullptr, nullptr);
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!m_CaptureJob || !SetInformationJobObject(m_CaptureJob,
                    JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
                !AssignProcessToJobObject(m_CaptureJob, m_Process))
            {
                TerminateProcess(m_Process, 1);
                End();
                if (SyntheticSource) return E_FAIL;
                std::printf("{\"gpu_fallback\":\"job_setup\"}\n");
                return Begin(SrcWidth, SrcHeight, OutWidth, OutHeight, Fps, Bitrate,
                    KeyFrameSpacing, FfmpegPath, Encoder, false, false);
            }
        }
        m_Running = true;
        m_Reader = std::thread(&FfmpegAvcEncoder::ReaderLoop, this);

        if (m_GpuCapture)
        {
            std::unique_lock<std::mutex> lock(m_Mutex);
            m_OutputReady.wait_for(lock, std::chrono::seconds(3),
                [this] { return !m_Ready.empty() || !m_Running; });
            if (m_Running && !m_Ready.empty()) return S_OK;
            lock.unlock();
            char error[1024]{};
            DWORD available = 0, bytes = 0;
            if (PeekNamedPipe(m_Stderr, nullptr, 0, nullptr, &available, nullptr) && available)
                ReadFile(m_Stderr, error, (std::min)(available, 1023UL), &bytes, nullptr);
            std::printf("{\"gpu_fallback\":\"%s\"}\n",
                std::strstr(error, "access denied") ? "access_denied" : "no_encoded_frame");
            End();
            m_Pending.clear();
            m_Ready.clear();
            m_AccessUnitSequence = 0;
            return Begin(SrcWidth, SrcHeight, OutWidth, OutHeight, Fps, Bitrate,
                KeyFrameSpacing, FfmpegPath, Encoder, false, false);
        }

        if (SyntheticSource)
        {
            return S_OK;
        }
        m_OutWidth = OutWidth;
        m_OutHeight = OutHeight;
        {
            wchar_t fitMode[32]{};
            if (GetEnvironmentVariableW(L"OPENSIDECAR_AVC_FIT", fitMode,
                    static_cast<DWORD>(std::size(fitMode))) > 0)
            {
                if (_wcsicmp(fitMode, L"stretch") == 0) { m_FitMode = 0; }
                else if (_wcsicmp(fitMode, L"crop") == 0) { m_FitMode = 2; }
                else { m_FitMode = 1; }
            }
            wchar_t dumpMode[16]{};
            m_DumpFrames = GetEnvironmentVariableW(L"OPENSIDECAR_AVC_DUMP_FRAME",
                dumpMode, static_cast<DWORD>(std::size(dumpMode))) > 0 && dumpMode[0] != L'\0';
        }
        // Stretch the composed desktop straight into the DIB section. FFmpeg
        // receives one frame per write; when the DIB is the monitor's native
        // size the scale to the stream happens in ffmpeg.
        m_ScreenDc = GetDC(nullptr);
        if (!m_ScreenDc)
        {
            End();
            return HRESULT_FROM_WIN32(GetLastError());
        }
        m_MemoryDc = CreateCompatibleDC(m_ScreenDc);
        m_BitmapInfo.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        m_BitmapInfo.bmiHeader.biWidth = static_cast<LONG>(m_DibWidth);
        m_BitmapInfo.bmiHeader.biHeight = -static_cast<LONG>(m_DibHeight);
        m_BitmapInfo.bmiHeader.biPlanes = 1;
        m_BitmapInfo.bmiHeader.biBitCount = 32;
        m_BitmapInfo.bmiHeader.biCompression = BI_RGB;
        m_Dib = CreateDIBSection(m_MemoryDc, &m_BitmapInfo, DIB_RGB_COLORS,
            &m_DibBits, nullptr, 0);
        if (!m_MemoryDc || !m_Dib || !m_DibBits)
        {
            End();
            return HRESULT_FROM_WIN32(GetLastError());
        }
        SelectObject(m_MemoryDc, m_Dib);
        m_SrcWidth = m_DibWidth;
        m_SrcHeight = m_DibHeight;
        m_Bgra.resize(static_cast<size_t>(m_DibWidth) * m_DibHeight * 4);
        m_HudFont = CreateFontW(-28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Consolas");
        m_FpsWindowStart = std::chrono::steady_clock::now();
        return S_OK;
    }

    const std::string& FfmpegAvcEncoder::ReadStartupLog()
    {
        // Retain only the beginning, where FFmpeg names the selected MFT.
        constexpr size_t limit = 16 * 1024;
        DWORD available = 0;
        if (m_Stderr && PeekNamedPipe(m_Stderr, nullptr, 0, nullptr, &available, nullptr))
        {
            char bytes[4096];
            while (available)
            {
                DWORD read = 0;
                if (!ReadFile(m_Stderr, bytes, (std::min)(available, static_cast<DWORD>(sizeof(bytes))),
                        &read, nullptr) || !read) break;
                m_StartupLog.append(bytes, (std::min)(limit - m_StartupLog.size(), static_cast<size_t>(read)));
                available -= read;
            }
        }
        return m_StartupLog;
    }

    void FfmpegAvcEncoder::End()
    {
        m_Running = false;
        if (m_CaptureJob) { CloseHandle(m_CaptureJob); m_CaptureJob = nullptr; }
        if (m_Stdin)
        {
            CloseHandle(m_Stdin);
            m_Stdin = nullptr;
        }
        // A misbehaving transform can stop consuming stdin or hang on
        // drain. Close the child before joining a blocked pipe reader.
        if (m_Process && WaitForSingleObject(m_Process, 1000) == WAIT_TIMEOUT)
            TerminateProcess(m_Process, 1);
        if (m_Reader.joinable())
        {
            m_Reader.join();
        }
        CloseHandles();
        if (m_MemoryDc && m_Bitmap) { DeleteObject(m_Bitmap); }
        if (m_HudFont) { DeleteObject(m_HudFont); m_HudFont = nullptr; }
        if (m_MemoryDc) { DeleteDC(m_MemoryDc); }
        if (m_Dib) { DeleteObject(m_Dib); m_Dib = nullptr; m_DibBits = nullptr; }
        if (m_ScreenDc) { ReleaseDC(nullptr, m_ScreenDc); }
        m_MemoryDc = nullptr;
        m_Bitmap = nullptr;
        m_ScreenDc = nullptr;
    }

    HRESULT FfmpegAvcEncoder::InitDesktopDuplication()
    {
        // Device + first output. Duplication of the primary output gives the
        // composed frame (what the user sees) at display rate.
        D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1 };
        D3D_FEATURE_LEVEL obtained{};
        if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
                levels, static_cast<UINT>(std::size(levels)), D3D11_SDK_VERSION,
                &m_D3dDevice, &obtained, &m_D3dContext)))
        {
            return E_FAIL;
        }
        Microsoft::WRL::ComPtr<IDXGIDevice> dxgiDevice;
        Microsoft::WRL::ComPtr<IDXGIAdapter> adapter;
        Microsoft::WRL::ComPtr<IDXGIOutput> output;
        Microsoft::WRL::ComPtr<IDXGIOutput1> output1;
        if (FAILED(m_D3dDevice.As(&dxgiDevice)) ||
            FAILED(dxgiDevice->GetParent(__uuidof(IDXGIAdapter),
                reinterpret_cast<void**>(adapter.GetAddressOf()))) ||
            FAILED(adapter->EnumOutputs(0, &output)) ||
            FAILED(output.As(&output1)) ||
            FAILED(output1->DuplicateOutput(m_D3dDevice.Get(), &m_Duplication)) ||
            !m_Duplication)
        {
            return E_FAIL;
        }
        DXGI_OUTDUPL_DESC description{};
        m_Duplication->GetDesc(&description);
        m_DuplicateWidth = description.ModeDesc.Width;
        m_DuplicateHeight = description.ModeDesc.Height;
        if (!m_DuplicateWidth || !m_DuplicateHeight)
        {
            return E_FAIL;
        }
        m_UseDuplication = true;
        return S_OK;
    }

    namespace
    {
        struct MonitorSearch
        {
            const wchar_t* Want = L"";
            bool PreferVirtual = false;
            bool Found = false;
            int X = 0, Y = 0;
            UINT Width = 0, Height = 0;
            bool PrimaryFound = false;
            int PrimaryX = 0, PrimaryY = 0;
            UINT PrimaryWidth = 0, PrimaryHeight = 0;
        };

        BOOL CALLBACK FindCaptureMonitor(HMONITOR monitor, HDC, LPRECT, LPARAM context)
        {
            auto* search = reinterpret_cast<MonitorSearch*>(context);
            if (!search) return TRUE;
            MONITORINFOEXW info{};
            info.cbSize = sizeof(info);
            if (!GetMonitorInfoW(monitor, &info)) return TRUE;
            wchar_t deviceString[128]{};
            wchar_t deviceId[128]{};
            DISPLAY_DEVICEW device{};
            device.cb = sizeof(device);
            if (EnumDisplayDevicesW(info.szDevice, 0, &device, 0))
            {
                wcscpy_s(deviceString, device.DeviceString);
                wcscpy_s(deviceId, device.DeviceID);
            }
            if ((info.dwFlags & MONITORINFOF_PRIMARY) != 0)
            {
                search->PrimaryFound = true;
                search->PrimaryX = info.rcMonitor.left;
                search->PrimaryY = info.rcMonitor.top;
                search->PrimaryWidth = static_cast<UINT>(
                    info.rcMonitor.right - info.rcMonitor.left);
                search->PrimaryHeight = static_cast<UINT>(
                    info.rcMonitor.bottom - info.rcMonitor.top);
            }
            // Windows reports the monitor as "Generic PnP Monitor"; the
            // OpenSidecar EDID identity is the MONITOR\OSC0001 device ID.
            const bool virtualMonitor =
                wcsstr(deviceString, L"OpenSidecar") != nullptr ||
                wcsstr(deviceString, L"Sidecar") != nullptr ||
                wcsstr(deviceId, L"OSC0001") != nullptr;
            const bool match = search->PreferVirtual
                ? virtualMonitor
                : (search->Want && *search->Want &&
                    (wcsstr(info.szDevice, search->Want) != nullptr ||
                        wcsstr(deviceString, search->Want) != nullptr ||
                        wcsstr(deviceId, search->Want) != nullptr));
            if (!match) return TRUE;
            search->Found = true;
            search->X = info.rcMonitor.left;
            search->Y = info.rcMonitor.top;
            search->Width = static_cast<UINT>(info.rcMonitor.right - info.rcMonitor.left);
            search->Height = static_cast<UINT>(info.rcMonitor.bottom - info.rcMonitor.top);
            return FALSE;
        }
    }

    bool ResolveSelectedMonitorRect(int& x, int& y, UINT& width, UINT& height)
    {
        x = 0;
        y = 0;
        width = static_cast<UINT>(GetSystemMetrics(SM_CXSCREEN));
        height = static_cast<UINT>(GetSystemMetrics(SM_CYSCREEN));
        wchar_t kind[64]{};
        const DWORD kindLength = GetEnvironmentVariableW(L"OPENSIDECAR_AVC_MONITOR",
            kind, static_cast<DWORD>(std::size(kind)));
        if (kindLength > 0 && _wcsicmp(kind, L"primary") == 0) return false;
        MonitorSearch search{};
        search.Want = kindLength > 0 ? kind : L"";
        search.PreferVirtual = kindLength == 0 || _wcsicmp(kind, L"auto") == 0;
        EnumDisplayMonitors(nullptr, nullptr, FindCaptureMonitor,
            reinterpret_cast<LPARAM>(&search));
        if (search.Found)
        {
            x = search.X;
            y = search.Y;
            width = search.Width;
            height = search.Height;
            return true;
        }
        if (search.PrimaryFound)
        {
            x = search.PrimaryX;
            y = search.PrimaryY;
            width = search.PrimaryWidth;
            height = search.PrimaryHeight;
        }
        return false;
    }

    void FfmpegAvcEncoder::ResolveCaptureRect()
    {
        (void)ResolveSelectedMonitorRect(m_CaptureX, m_CaptureY,
            m_CaptureWidth, m_CaptureHeight);
    }

    HRESULT FfmpegAvcEncoder::CaptureAndSubmit()
    {
        if (m_Synthetic)
        {
            // ffmpeg generates the frames itself; nothing to capture or write.
            return m_Running ? S_OK : E_UNEXPECTED;
        }
        if (!m_Running || !m_Stdin)
        {
            return E_UNEXPECTED;
        }
        if (m_DibBits && m_MemoryDc && m_ScreenDc)
        {
            const int screenWidth = static_cast<int>(m_CaptureWidth);
            const int screenHeight = static_cast<int>(m_CaptureHeight);
            // Aspect policy: OPENSIDECAR_AVC_FIT = fit (default, whole desktop
            // with bars), stretch (fill, distorted) or crop (fill, edges cut).
            int destX = 0, destY = 0;
            int destW = static_cast<int>(m_DibWidth);
            int destH = static_cast<int>(m_DibHeight);
            if (m_FitMode != 0 && screenWidth > 0 && screenHeight > 0)
            {
                const double scaleX =
                    static_cast<double>(m_DibWidth) / screenWidth;
                const double scaleY =
                    static_cast<double>(m_DibHeight) / screenHeight;
                const double scale = (m_FitMode == 1)
                    ? (std::min)(scaleX, scaleY) : (std::max)(scaleX, scaleY);
                destW = static_cast<int>(screenWidth * scale + 0.5);
                destH = static_cast<int>(screenHeight * scale + 0.5);
                destX = (static_cast<int>(m_DibWidth) - destW) / 2;
                destY = (static_cast<int>(m_DibHeight) - destH) / 2;
            }
            if (m_FitMode != 0)
            {
                // Black out the unused area (bars or the part cropped away).
                std::memset(m_DibBits, 0,
                    static_cast<size_t>(m_DibWidth) * m_DibHeight * 4);
            }
            const int sourceX = (destX < 0) ? (-destX * screenWidth / destW) : 0;
            const int sourceY = (destY < 0) ? (-destY * screenHeight / destH) : 0;
            const int sourceW = (destX < 0)
                ? (screenWidth - 2 * sourceX) : screenWidth;
            const int sourceH = (destY < 0)
                ? (screenHeight - 2 * sourceY) : screenHeight;
            const auto copyStart = std::chrono::steady_clock::now();
            const bool nativeCopy = screenWidth == static_cast<int>(m_DibWidth) &&
                screenHeight == static_cast<int>(m_DibHeight);
            const BOOL copied = nativeCopy
                ? BitBlt(m_MemoryDc, 0, 0, screenWidth, screenHeight,
                    m_ScreenDc, m_CaptureX, m_CaptureY, SRCCOPY)
                : StretchBlt(m_MemoryDc, (destX < 0) ? 0 : destX, (destY < 0) ? 0 : destY,
                    (destX < 0) ? static_cast<int>(m_DibWidth) : destW,
                    (destY < 0) ? static_cast<int>(m_DibHeight) : destH,
                    m_ScreenDc, m_CaptureX + sourceX, m_CaptureY + sourceY,
                    sourceW, sourceH, SRCCOPY);
            if (!copied)
            {
                return HRESULT_FROM_WIN32(GetLastError());
            }
            // GDI capture does not include the mouse pointer, so a mirrored
            // display with an otherwise stationary desktop looks frozen while
            // the user moves the mouse. Compose the cursor at its transformed
            // position before handing the frame to the encoder.
            CURSORINFO cursorInfo{};
            cursorInfo.cbSize = sizeof(cursorInfo);
            if (GetCursorInfo(&cursorInfo) && (cursorInfo.flags & CURSOR_SHOWING) != 0 &&
                cursorInfo.hCursor != nullptr)
            {
                POINT physical = cursorInfo.ptScreenPos;
                POINT current{};
                if (GetPhysicalCursorPos(&current)) physical = current;
                const int cursorScreenX = physical.x - m_CaptureX;
                const int cursorScreenY = physical.y - m_CaptureY;
                if (cursorScreenX < 0 || cursorScreenY < 0 ||
                    cursorScreenX >= screenWidth || cursorScreenY >= screenHeight)
                {
                    // Outside the captured monitor.
                }
                else
                {
                    ICONINFO iconInfo{};
                    if (GetIconInfo(cursorInfo.hCursor, &iconInfo))
                    {
                        int cursorX = 0;
                        int cursorY = 0;
                        if (destX >= 0 && destY >= 0)
                        {
                            // Whole monitor shown (stretch/fit): scale the point.
                            cursorX = destX + (cursorScreenX * destW) / screenWidth;
                            cursorY = destY + (cursorScreenY * destH) / screenHeight;
                        }
                        else
                        {
                            // Crop: destination shows [sourceX, sourceX+sourceW).
                            cursorX = (cursorScreenX - sourceX) *
                                static_cast<int>(m_DibWidth) / sourceW;
                            cursorY = (cursorScreenY - sourceY) *
                                static_cast<int>(m_DibHeight) / sourceH;
                        }
                        DrawIconEx(m_MemoryDc,
                            cursorX - static_cast<int>(iconInfo.xHotspot),
                            cursorY - static_cast<int>(iconInfo.yHotspot),
                            cursorInfo.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
                        if (iconInfo.hbmMask) { DeleteObject(iconInfo.hbmMask); }
                        if (iconInfo.hbmColor) { DeleteObject(iconInfo.hbmColor); }
                    }
                }
            }
            // On-screen FPS HUD: drawn into the composed frame so it appears
            // on the iPad, independent of any host overlay.
            ++m_FpsFrames;
            const auto fpsNow = std::chrono::steady_clock::now();
            const double fpsWindow = std::chrono::duration<double>(
                fpsNow - m_FpsWindowStart).count();
            if (fpsWindow >= 0.5)
            {
                m_LastFps = m_FpsFrames / fpsWindow;
                m_FpsFrames = 0;
                m_FpsWindowStart = fpsNow;
            }
            char hud[64]{};
            sprintf_s(hud, "Capture %.1f FPS", m_LastFps);
            if (m_HudFont) SelectObject(m_MemoryDc, m_HudFont);
            SetBkMode(m_MemoryDc, TRANSPARENT);
            SetTextColor(m_MemoryDc, RGB(0, 255, 64));
            if (!m_StableDesktop)
                TextOutA(m_MemoryDc, 20, 20, hud, static_cast<int>(strlen(hud)));

            // Finish GDI writes before the CPU reads the shared DIB.
            GdiFlush();
            m_CopyTimeMs += std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - copyStart).count();
            // Exclude the FPS overlay. Only aggregate changes enter the log.
            const auto* pixels = static_cast<const uint8_t*>(m_DibBits);
            unsigned sum = 0, changedSamples = 0;
            for (unsigned row = 0; row < 48; ++row)
            {
                const size_t y = (row + 4) * static_cast<size_t>(m_DibHeight) / 52;
                for (unsigned col = 0; col < 64; ++col)
                {
                    const size_t x = (2 * col + 1) * static_cast<size_t>(m_DibWidth) / 128;
                    const auto* p = pixels + 4 * (y * m_DibWidth + x);
                    const auto luma = static_cast<uint8_t>((29*p[0] + 150*p[1] + 77*p[2]) >> 8);
                    auto& previous = m_PreviousLuma[row*64 + col];
                    if (std::abs(int(luma) - int(previous)) >= 5) ++changedSamples;
                    previous = luma;
                    sum += luma;
                }
            }
            if (m_CaptureIndex != 0)
            {
                m_ChangedPeak = (std::max)(m_ChangedPeak, changedSamples);
                const unsigned delta = sum > m_PreviousSum ? sum - m_PreviousSum : m_PreviousSum - sum;
                m_BrightnessPeak = (std::max)(m_BrightnessPeak, delta);
            }
            m_PreviousSum = sum;
            if (++m_SampleFrames == 30)
            {
                std::printf("{\"capture_luma\":true,\"peak_mean_delta\":%.3f,\"peak_changed_pct\":%.2f,"
                    "\"copy_ms\":%.2f,\"native_copy\":%s}\n",
                    m_BrightnessPeak / 3072.0, m_ChangedPeak * 100.0 / 3072.0,
                    m_CopyTimeMs / m_SampleFrames, nativeCopy ? "true" : "false");
                m_CopyTimeMs = 0;
                m_SampleFrames = m_ChangedPeak = m_BrightnessPeak = 0;
            }

            if (m_DumpFrames &&
                (m_CaptureIndex == 0 || m_CaptureIndex == 300 || m_CaptureIndex == 600))
            {
                wchar_t path[260]{};
                swprintf_s(path, L"artifacts\\usb-debug\\capture-%llu.bmp",
                    m_CaptureIndex);
                FILE* bmp = nullptr;
                if (_wfopen_s(&bmp, path, L"wb") == 0 && bmp)
                {
                    const DWORD imageSize = static_cast<DWORD>(
                        static_cast<size_t>(m_DibWidth) * m_DibHeight * 4);
                    BITMAPFILEHEADER file{};
                    file.bfType = 0x4D42;
                    file.bfOffBits =
                        sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
                    file.bfSize = file.bfOffBits + imageSize;
                    BITMAPINFOHEADER info{};
                    info.biSize = sizeof(info);
                    info.biWidth = static_cast<LONG>(m_DibWidth);
                    info.biHeight = -static_cast<LONG>(m_DibHeight);
                    info.biPlanes = 1;
                    info.biBitCount = 32;
                    info.biCompression = BI_RGB;
                    info.biSizeImage = imageSize;
                    std::fwrite(&file, 1, sizeof(file), bmp);
                    std::fwrite(&info, 1, sizeof(info), bmp);
                    std::fwrite(m_DibBits, 1, imageSize, bmp);
                    std::fclose(bmp);
                }
            }
            DWORD written = 0;
            const DWORD total = static_cast<DWORD>(
                static_cast<size_t>(m_DibWidth) * m_DibHeight * 4);
            if (m_StableDesktop)
            {
                // Compare every pixel including the cursor, never the sparse
                // diagnostic grid. Queue the result before FFmpeg sees the frame.
                const bool same = m_LastDesktop.size() == total &&
                    std::memcmp(m_LastDesktop.data(), pixels, total) == 0;
                if (!same) m_LastDesktop.assign(pixels, pixels + total);
                std::lock_guard<std::mutex> lock(m_Mutex);
                m_UnchangedInputs.push_back(same);
            }
            const auto writeStart = std::chrono::steady_clock::now();
            if (!WriteFile(m_Stdin, m_DibBits, total, &written, nullptr) ||
                written != total)
            {
                m_Running = false;
                return HRESULT_FROM_WIN32(GetLastError());
            }
            m_PipeWriteUs.fetch_add(static_cast<unsigned long long>(
                std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - writeStart).count()));
            // Diagnostic: prove from the probe log whether the captured
            // desktop actually changes. One line per second, sampled bytes
            // only (no content).
            if (m_DumpFrames && (m_CaptureIndex % 15) == 0)
            {
                const uint8_t* bits = static_cast<const uint8_t*>(m_DibBits);
                const size_t pixelBytes = static_cast<size_t>(m_DibWidth) * m_DibHeight * 4;
                std::vector<uint8_t> sample;
                sample.reserve(pixelBytes / 97 + 1);
                for (size_t offset = 0; offset < pixelBytes; offset += 97)
                {
                    sample.push_back(bits[offset]);
                }
                size_t changed = 0;
                if (m_LastMotionSample.size() == sample.size())
                {
                    for (size_t index = 0; index < sample.size(); ++index)
                    {
                        changed += sample[index] != m_LastMotionSample[index];
                    }
                }
                m_LastMotionSample = std::move(sample);
                std::printf(
                    "{\"avc_capture_motion\":true,\"frame\":%llu,\"changed_samples\":%zu}\n",
                    static_cast<unsigned long long>(m_CaptureIndex), changed);
            }
            ++m_CaptureIndex;
            return S_OK;
        }
        if (m_UseDuplication)
        {
            DXGI_OUTDUPL_FRAME_INFO info{};
            Microsoft::WRL::ComPtr<IDXGIResource> resource;
            const HRESULT acquired = m_Duplication->AcquireNextFrame(
                16, &info, resource.GetAddressOf());
            HRESULT hr = S_OK;
            bool hasNewFrame = false;
            if (acquired == DXGI_ERROR_WAIT_TIMEOUT)
            {
                // Desktop unchanged: repeat the last composed frame so the stream
                // stays continuous at a fixed rate. Feeding only on change left
                // gaps where no frames arrived and the receiver stopped presenting.
                if (m_Bgra.empty())
                {
                    return S_FALSE;
                }
            }
            else if (FAILED(acquired) || !resource)
            {
                return S_FALSE;
            }
            else
            {
                hasNewFrame = true;
            }
            if (hasNewFrame)
            {
                Microsoft::WRL::ComPtr<ID3D11Texture2D> texture;
                hr = resource.As(&texture);
                if (SUCCEEDED(hr))
                {
                    if (!m_Staging)
                    {
                        D3D11_TEXTURE2D_DESC sourceDesc{};
                        texture->GetDesc(&sourceDesc);
                        sourceDesc.Usage = D3D11_USAGE_STAGING;
                        sourceDesc.BindFlags = 0;
                        sourceDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                        sourceDesc.MiscFlags = 0;
                        sourceDesc.ArraySize = 1;
                        sourceDesc.MipLevels = 1;
                        hr = m_D3dDevice->CreateTexture2D(&sourceDesc, nullptr, &m_Staging);
                    }
                    if (SUCCEEDED(hr))
                    {
                        m_D3dContext->CopyResource(m_Staging.Get(), texture.Get());
                        D3D11_MAPPED_SUBRESOURCE mapped{};
                        hr = m_D3dContext->Map(m_Staging.Get(), 0, D3D11_MAP_READ, 0, &mapped);
                        if (SUCCEEDED(hr))
                        {
                            const size_t rowBytes =
                                static_cast<size_t>(m_DuplicateWidth) * 4;
                            const size_t rows = (std::min)(
                                static_cast<size_t>(m_DuplicateHeight),
                                static_cast<size_t>(m_SrcHeight));
                            m_Bgra.resize(rowBytes * m_SrcHeight);
                            for (size_t y = 0; y < rows; ++y)
                            {
                                std::memcpy(
                                    m_Bgra.data() + y * rowBytes,
                                    static_cast<const uint8_t*>(mapped.pData) + y * mapped.RowPitch,
                                    (std::min)(rowBytes, static_cast<size_t>(m_SrcWidth) * 4));
                            }
                            m_D3dContext->Unmap(m_Staging.Get(), 0);
                            ++m_DuplicateFrames;
                        }
                    }
                }
                m_Duplication->ReleaseFrame();
                if (FAILED(hr))
                {
                    return hr;
                }
            }
            DWORD written = 0;
            const DWORD total = static_cast<DWORD>(m_Bgra.size());
            if (!WriteFile(m_Stdin, m_Bgra.data(), total, &written, nullptr) || written != total)
            {
                m_Running = false;
                return HRESULT_FROM_WIN32(GetLastError());
            }
            return S_OK;
        }
        if (!m_MemoryDc)
        {
            return E_UNEXPECTED;
        }
        if (!BitBlt(m_MemoryDc, 0, 0, static_cast<int>(m_SrcWidth),
                static_cast<int>(m_SrcHeight), m_ScreenDc, 0, 0, SRCCOPY))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        if (GetDIBits(m_MemoryDc, m_Bitmap, 0, m_SrcHeight, m_Bgra.data(),
                &m_BitmapInfo, DIB_RGB_COLORS) != static_cast<int>(m_SrcHeight))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        DWORD written = 0;
        const DWORD total = static_cast<DWORD>(m_Bgra.size());
        if (!WriteFile(m_Stdin, m_Bgra.data(), total, &written, nullptr) || written != total)
        {
            m_Running = false;
            return HRESULT_FROM_WIN32(GetLastError());
        }
        return S_OK;
    }

    void FfmpegAvcEncoder::ReaderLoop()
    {
        std::vector<uint8_t> chunk(64 * 1024);
        while (m_Running)
        {
            DWORD read = 0;
            if (!ReadFile(m_Stdout, chunk.data(), static_cast<DWORD>(chunk.size()), &read, nullptr) ||
                read == 0)
            {
                break;
            }
            std::lock_guard<std::mutex> lock(m_Mutex);
            m_Pending.insert(m_Pending.end(), chunk.begin(), chunk.begin() + read);
            // Split at AUD start codes (00 00 01 09); each AU is handed to the
            // packetizer as it completes.
            for (;;)
            {
                size_t audStart = SIZE_MAX;
                size_t audIndex = 0;
                for (size_t i = 0; i + 3 < m_Pending.size(); ++i)
                {
                    if (m_Pending[i] == 0 && m_Pending[i + 1] == 0 &&
                        m_Pending[i + 2] == 1 && (m_Pending[i + 3] & 0x1F) == 9)
                    {
                        // Preserve the trailing zero used by the working Sidecar
                        // stream. Stripping it caused sustained decoder failures.
                        if (audStart == SIZE_MAX) { audStart = i; }
                        else { audIndex = i; break; }
                    }
                }
                if (audStart == SIZE_MAX || audIndex == 0)
                {
                    break;
                }
                AccessUnit unit;
                unit.Data.assign(m_Pending.begin() + audStart, m_Pending.begin() + audIndex);
                // All-intra only. Preserve the compressed picture for identical
                // inputs so CBR quantizer changes cannot make static text shimmer.
                // The sender still assigns fresh timestamps and packet numbers.
                if (m_StableDesktop && !m_UnchangedInputs.empty())
                {
                    if (m_UnchangedInputs.front() && !m_LastIntraPicture.empty())
                        unit.Data = m_LastIntraPicture;
                    else
                        m_LastIntraPicture = unit.Data;
                    m_UnchangedInputs.pop_front();
                }
                unit.Sequence = m_AccessUnitSequence++;
                unit.ReadyAt = std::chrono::steady_clock::now();
                m_Ready.push_back(std::move(unit));
                m_OutputReady.notify_one();
                m_Pending.erase(m_Pending.begin(), m_Pending.begin() + audIndex);
            }
        }
        m_Running = false;
        m_OutputReady.notify_all();
    }

    size_t FfmpegAvcEncoder::Drain(std::vector<AccessUnit>& AccessUnits,
        std::chrono::milliseconds wait)
    {
        std::unique_lock<std::mutex> lock(m_Mutex);
        if (wait.count() > 0 && m_Ready.empty())
            m_OutputReady.wait_for(lock, wait, [this] { return !m_Ready.empty() || !m_Running; });
        const size_t count = m_Ready.size();
        while (!m_Ready.empty())
        {
            AccessUnits.push_back(std::move(m_Ready.front()));
            m_Ready.pop_front();
        }
        return count;
    }
}
