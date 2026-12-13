#include "../OpenSidecarDriver/AvcFrameConsumer.h"
#include "../OpenSidecarDriver/PipeAwareAvcFrameConsumer.h"
#include "AvcAccessUnitQueueSink.h"

#include <d3d11.h>
#include <d3d10.h>
#include <wrl/client.h>
#include <chrono>
#include <cstdio>
#include <atomic>
#include <thread>

using Microsoft::WRL::ComPtr;
using OpenSidecar::AvcFrameConsumer;
using OpenSidecar::AvcAccessUnitQueue;
using OpenSidecar::AvcAccessUnitQueueSink;
using OpenSidecar::AvcAccessUnit;
using OpenSidecar::AvcQueuePopResult;
using OpenSidecar::AvcQueueStats;
using OpenSidecar::FrameInfo;

static bool TestFrameQueueWakeState()
{
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!event) return false;
    bool ok = OpenSidecar::UpdateAvcFrameQueueWakeEvent(event, 1) &&
        WaitForSingleObject(event, 0) == WAIT_OBJECT_0 &&
        OpenSidecar::UpdateAvcFrameQueueWakeEvent(event, 2) &&
        WaitForSingleObject(event, 0) == WAIT_OBJECT_0 &&
        OpenSidecar::UpdateAvcFrameQueueWakeEvent(event, 1) &&
        WaitForSingleObject(event, 0) == WAIT_OBJECT_0 &&
        OpenSidecar::UpdateAvcFrameQueueWakeEvent(event, 0) &&
        WaitForSingleObject(event, 0) == WAIT_TIMEOUT;
    CloseHandle(event);
    if (!ok)
    {
        wprintf(L"Frame queue wake-state regression failed.\n");
        return false;
    }
    return true;
}

static DWORD WINAPI WaitUntilReleased(void* context)
{
    WaitForSingleObject(static_cast<HANDLE>(context), INFINITE);
    return 0;
}

static bool TestAvcWorkerExitRecoveryIsBoundedAndNonblocking()
{
    using OpenSidecar::AvcWorkerExitAction;
    OpenSidecar::AvcWorkerRecoveryPolicy policy;
    if (!policy.CanStart(false, false, 1000) ||
        policy.OnWorkerExit(false, true, 1000) != AvcWorkerExitAction::KeepActive ||
        policy.OnWorkerExit(true, false, 1000) != AvcWorkerExitAction::KeepActive ||
        !policy.CanStart(false, false, 1000) ||
        policy.OnWorkerExit(true, true, 1000) != AvcWorkerExitAction::RetryOnce ||
        !policy.RetryUsed() || policy.Terminal() ||
        policy.RestartNotBefore() != 1500 ||
        policy.CanStart(false, false, 1499) ||
        !policy.CanStart(false, false, 1500) ||
        policy.OnWorkerExit(true, true, 1500) != AvcWorkerExitAction::FallBackToDiagnostics ||
        !policy.Terminal() || policy.CanStart(false, false, 10000) ||
        policy.OnWorkerExit(true, true, 10000) != AvcWorkerExitAction::KeepActive)
    {
        wprintf(L"AVC worker recovery policy regression failed.\n");
        return false;
    }

    policy.Reset();
    if (policy.RetryUsed() || policy.Terminal() || policy.RestartNotBefore() != 0 ||
        !policy.CanStart(false, false, 1000))
    {
        wprintf(L"AVC worker recovery reset regression failed.\n");
        return false;
    }

    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!release) return false;
    HANDLE worker = CreateThread(nullptr, 0, WaitUntilReleased, release, 0, nullptr);
    if (!worker)
    {
        CloseHandle(release);
        return false;
    }

    // The probe must return immediately while a worker is alive, then report
    // completion only after the thread handle becomes signaled.
    const bool aliveReported = !OpenSidecar::IsAvcWorkerExited(worker);
    SetEvent(release);
    const DWORD wait = WaitForSingleObject(worker, 1000);
    const bool exitedReported = OpenSidecar::IsAvcWorkerExited(worker);
    CloseHandle(worker);
    CloseHandle(release);
    if (!aliveReported || wait != WAIT_OBJECT_0 || !exitedReported)
    {
        wprintf(L"AVC worker exit probe regression failed.\n");
        return false;
    }
    return true;
}

static bool TestPipeReconnectWaitsForIdr()
{
    OpenSidecar::AvcIdrRecoveryGate gate;
    if (!gate.WaitingForIdr() || gate.ShouldForward(false) ||
        !gate.ShouldForward(true))
        return false;

    // A dropped delta picture and a failed IDR write must both leave the gate
    // closed; only a successfully written IDR releases dependent pictures.
    gate.OnForwardResult(false, S_FALSE);
    if (!gate.WaitingForIdr()) return false;
    gate.OnForwardResult(true, HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE));
    if (!gate.WaitingForIdr()) return false;
    gate.OnForwardResult(true, S_OK);
    if (gate.WaitingForIdr() || !gate.ShouldForward(false)) return false;

    gate.RequireIdr();
    gate.OnForwardResult(true, S_FALSE);
    return gate.WaitingForIdr() && !gate.ShouldForward(false);
}

struct BlockingPipeWriteState
{
    HANDLE Writer = INVALID_HANDLE_VALUE;
    std::atomic<bool> Started{ false };
    std::atomic<DWORD> Error{ ERROR_SUCCESS };
};

static DWORD WINAPI BlockOnPipeWrite(void* context)
{
    auto* state = static_cast<BlockingPipeWriteState*>(context);
    const char bytes[4096]{};
    state->Started.store(true);
    for (;;)
    {
        DWORD written = 0;
        if (!WriteFile(state->Writer, bytes, sizeof(bytes), &written, nullptr))
        {
            state->Error.store(GetLastError());
            return 0;
        }
        if (written == 0)
        {
            state->Error.store(ERROR_WRITE_FAULT);
            return 0;
        }
    }
}

static bool TestStopCancelsBlockedSynchronousWrite()
{
    HANDLE reader = INVALID_HANDLE_VALUE;
    HANDLE writer = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&reader, &writer, nullptr, 4096)) return false;

    BlockingPipeWriteState state{};
    state.Writer = writer;
    HANDLE worker = CreateThread(nullptr, 0, BlockOnPipeWrite, &state, 0, nullptr);
    if (!worker)
    {
        CloseHandle(reader);
        CloseHandle(writer);
        return false;
    }

    const ULONGLONG startDeadline = GetTickCount64() + 1000;
    while (!state.Started.load() && GetTickCount64() < startDeadline) Sleep(1);
    if (!state.Started.load())
    {
        OpenSidecar::WaitForAvcWorkerExitCancellingIo(worker);
        CloseHandle(worker);
        CloseHandle(reader);
        CloseHandle(writer);
        wprintf(L"Blocked-write worker did not start.\n");
        return false;
    }

    // With no reader, the finite pipe buffer fills and the next synchronous
    // WriteFile remains pending until the same cancellation used at stop.
    Sleep(50);
    const ULONGLONG cancelStart = GetTickCount64();
    OpenSidecar::WaitForAvcWorkerExitCancellingIo(worker);
    const ULONGLONG cancelElapsed = GetTickCount64() - cancelStart;
    const DWORD writeError = state.Error.load();
    CloseHandle(worker);
    CloseHandle(reader);
    CloseHandle(writer);
    if (writeError != ERROR_OPERATION_ABORTED || cancelElapsed > 2000)
    {
        wprintf(L"Blocked-write cancellation failed: error=%lu elapsed_ms=%llu.\n",
            writeError, cancelElapsed);
        return false;
    }
    wprintf(L"Blocked synchronous pipe write was cancelled in %llu ms.\n", cancelElapsed);
    return true;
}

static HRESULT CreateTarget(ID3D11Device* device, UINT width, UINT height,
    ComPtr<ID3D11Texture2D>& texture, ComPtr<ID3D11RenderTargetView>& target)
{
    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = width;
    desc.Height = height;
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_RENDER_TARGET;
    HRESULT hr = device->CreateTexture2D(&desc, nullptr, &texture);
    if (FAILED(hr)) { return hr; }
    return device->CreateRenderTargetView(texture.Get(), nullptr, &target);
}

int wmain()
{
    if (!TestFrameQueueWakeState()) { return 1; }
    if (!TestAvcWorkerExitRecoveryIsBoundedAndNonblocking()) { return 1; }
    if (!TestPipeReconnectWaitsForIdr()) { return 1; }
    if (!TestStopCancelsBlockedSynchronousWrite()) { return 1; }
    auto pipeClient = std::make_shared<OpenSidecar::AvcAccessUnitNamedPipeClient>();
    OpenSidecar::PipeAwareAvcFrameConsumer pipeAwareConsumer(pipeClient);
    (void)pipeAwareConsumer; // Compile-check the driver-side lifecycle wrapper.

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) { wprintf(L"COM initialization failed: 0x%08lX\n", hr); return 1; }

    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    D3D_FEATURE_LEVEL level{};
    hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        nullptr, 0, D3D11_SDK_VERSION, &device, &level, &context);
    if (FAILED(hr))
    {
        wprintf(L"D3D11 device creation failed: 0x%08lX\n", hr);
        CoUninitialize();
        return 1;
    }

    ComPtr<ID3D10Multithread> multithread;
    if (SUCCEEDED(device.As(&multithread))) { multithread->SetMultithreadProtected(TRUE); }

    ComPtr<ID3D11Texture2D> texture;
    ComPtr<ID3D11RenderTargetView> target;
    hr = CreateTarget(device.Get(), 640, 360, texture, target);
    if (FAILED(hr))
    {
        wprintf(L"Initial target creation failed: 0x%08lX\n", hr);
        CoUninitialize();
        return 1;
    }

    AvcAccessUnitQueue accessUnits(2, 8 * 1024 * 1024);
    AvcAccessUnitQueueSink queueSink(accessUnits);
    std::atomic<UINT64> keyFrameRequests{ 0 };
    std::atomic<bool> recoveryPending{ false };
    std::atomic<UINT64> recoveredIdrFrames{ 0 };
    std::atomic<bool> malformedAccessUnit{ false };
    AvcFrameConsumer consumer([&](const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns) -> HRESULT
    {
        if (!data || size < 5 || data[0] != 0 || data[1] != 0 || data[2] != 0 ||
            data[3] != 1 || timeHns < 0)
        {
            malformedAccessUnit.store(true);
            return E_INVALIDARG;
        }
        if (isIdr && recoveryPending.exchange(false)) { recoveredIdrFrames.fetch_add(1); }
        return queueSink.Push(data, size, isIdr, timeHns);
    }, [&]
    {
        if (!queueSink.TakeKeyFrameRequest()) { return false; }
        keyFrameRequests.fetch_add(1);
        recoveryPending.store(true);
        return true;
    });
    consumer.OnSwapChainStart(device.Get(), {});
    constexpr UINT frames = 120;
    for (UINT frame = 0; frame < frames; ++frame)
    {
        if (frame == 60)
        {
            texture.Reset();
            target.Reset();
            hr = CreateTarget(device.Get(), 1280, 720, texture, target);
            if (FAILED(hr)) { break; }
        }

        const FLOAT color[] = {
            static_cast<FLOAT>((frame * 31) % 251) / 250.0f,
            static_cast<FLOAT>((frame * 73) % 251) / 250.0f,
            static_cast<FLOAT>((frame * 97) % 251) / 250.0f,
            1.0f,
        };
        context->ClearRenderTargetView(target.Get(), color);
        context->Flush();

        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        FrameInfo info{};
        info.PresentationFrameNumber = frame + 1;
        info.PresentDisplayQpcTime = static_cast<UINT64>(now.QuadPart);
        info.AcquireQpcTime = info.PresentDisplayQpcTime;
        D3D11_TEXTURE2D_DESC desc{};
        texture->GetDesc(&desc);
        info.Width = desc.Width;
        info.Height = desc.Height;
        info.Format = desc.Format;
        consumer.OnFrame(texture.Get(), info);
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }

    consumer.OnSwapChainStop();
    const auto stats = consumer.Stats();
    accessUnits.Close();
    AvcQueueStats queueStats = accessUnits.Stats();
    const size_t queuedAtClose = queueStats.queuedFrames;
    const size_t queuedBytesAtClose = queueStats.queuedBytes;
    const bool waitingAtClose = queueStats.waitingForIdr;
    bool firstQueuedIdr = false;
    bool sawQueuedAccessUnit = false;
    bool queueWithinBounds = true;
    AvcAccessUnit item;
    while (accessUnits.Pop(item, std::chrono::milliseconds(0)) == AvcQueuePopResult::Item)
    {
        if (!sawQueuedAccessUnit)
        {
            firstQueuedIdr = item.isIdr;
            sawQueuedAccessUnit = true;
        }
        queueWithinBounds = queueWithinBounds && item.annexB.size() <= 8 * 1024 * 1024;
    }
    queueStats = accessUnits.Stats();
    wprintf(L"queued=%llu delivered=%llu sinkDropped=%llu sourceDropped=%llu bytes=%llu idr=%llu keyframeRequests=%llu recoveredIdr=%llu queueAccepted=%llu queueDropped=%llu queueBytes=%llu failed=%llu error=0x%08lX\n",
        stats.queuedFrames, stats.encodedFrames, stats.sinkDroppedFrames, stats.droppedFrames,
        stats.encodedBytes, stats.idrFrames, keyFrameRequests.load(), recoveredIdrFrames.load(), queueStats.acceptedFrames,
        queueStats.droppedFrames, queueStats.queuedBytes, stats.failedFrames, stats.lastError);
    CoUninitialize();

    if (FAILED(hr) || stats.queuedFrames == 0 || stats.encodedFrames == 0 ||
        stats.idrFrames == 0 || stats.failedFrames != 0 || FAILED(stats.lastError) ||
        malformedAccessUnit.load() || stats.sinkDroppedFrames == 0 ||
        keyFrameRequests.load() == 0 || recoveredIdrFrames.load() == 0 ||
        queueStats.droppedFrames == 0 ||
        (waitingAtClose ? queuedAtClose != 0 : (!sawQueuedAccessUnit || !firstQueuedIdr)) || !queueWithinBounds ||
        queueStats.acceptedFrames == 0 || !queueStats.closed || queuedAtClose > 2 ||
        queuedBytesAtClose > 8 * 1024 * 1024)
    {
        wprintf(L"IddCx-style AVC consumer regression failed.\n");
        return 1;
    }
    wprintf(L"IddCx-style AVC consumer regression passed across a resolution change.\n");
    return 0;
}
