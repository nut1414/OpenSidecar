#include "AvcFrameConsumer.h"

#include "../OpenSidecarEncoder/LiveAvcEncoder.h"
#include "Log.h"

#include <d3d10.h>
#include <mferror.h>
#include <limits>
#include <utility>

using Microsoft::WRL::ComPtr;

namespace OpenSidecar
{
    namespace
    {
        constexpr UINT kQueueCapacity = 2;
        constexpr UINT kDefaultFrameRate = 30;
        constexpr UINT kDefaultBitrate = 6000000;
        constexpr UINT64 kHnsPerSecond = 10000000;

        LONGLONG QpcToHns(UINT64 Delta, UINT64 Frequency)
        {
            if (Frequency == 0) { return 0; }
            const UINT64 whole = Delta / Frequency;
            const UINT64 remainder = Delta % Frequency;
            return static_cast<LONGLONG>(whole * kHnsPerSecond +
                remainder * kHnsPerSecond / Frequency);
        }
    }

    AvcFrameConsumer::~AvcFrameConsumer()
    {
        OnSwapChainStop();
    }

    AvcFrameConsumer::AvcFrameConsumer(AvcAccessUnitCallback AccessUnitSink,
        std::function<bool()> RequestKeyFrame)
        : m_AccessUnitSink(std::move(AccessUnitSink)),
          m_RequestKeyFrame(std::move(RequestKeyFrame))
    {
    }

    _Use_decl_annotations_
    void AvcFrameConsumer::OnSwapChainStart(ID3D11Device* Device, LUID RenderAdapter)
    {
        OnSwapChainStop();
        if (!Device)
        {
            LOG_ERROR("AvcConsumerStart", "missing IddCx D3D device");
            m_LastError.store(E_INVALIDARG);
            return;
        }
        if (!m_AccessUnitSink)
        {
            LOG_ERROR("AvcConsumerStart", "missing encoded access-unit sink");
            m_LastError.store(E_INVALIDARG);
            return;
        }

        m_Device = Device;
        m_Device->GetImmediateContext(&m_Context);
        if (!m_Context)
        {
            LOG_ERROR("AvcConsumerStart", "could not obtain immediate D3D context");
            m_LastError.store(E_NOINTERFACE);
            m_Device.Reset();
            return;
        }

        ComPtr<ID3D10Multithread> multithread;
        HRESULT multithreadHr = m_Device.As(&multithread);
        if (FAILED(multithreadHr))
        {
            LOG_ERROR("AvcConsumerStart", "D3D multithread interface unavailable 0x%08lX", multithreadHr);
            m_LastError.store(multithreadHr);
            m_Context.Reset();
            m_Device.Reset();
            return;
        }
        multithread->SetMultithreadProtected(TRUE);

        InitializeCriticalSection(&m_ContextLock);
        m_LockInitialized = true;
        m_FrameEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        m_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        QueryPerformanceFrequency(&m_QpcFrequency);
        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        m_StartQpc = static_cast<UINT64>(now.QuadPart);
        m_QueueCount = 0;
        m_Width = m_Height = 0;
        m_Format = DXGI_FORMAT_UNKNOWN;
        m_Failed.store(false);
        m_Stopping.store(false);
        m_LastError.store(S_OK);
        m_QueuedFrames.store(0);
        m_EncodedFrames.store(0);
        m_DroppedFrames.store(0);
        m_EncodedBytes.store(0);
        m_IdrFrames.store(0);
        m_FailedFrames.store(0);

        for (auto& slot : m_Slots)
        {
            slot = {};
        }

        if (!m_FrameEvent || !m_StopEvent)
        {
            LOG_ERROR("AvcConsumerStart", "event creation failed %lu", GetLastError());
            OnSwapChainStop();
            return;
        }

        m_Worker = CreateThread(nullptr, 0, WorkerEntry, this, 0, nullptr);
        if (!m_Worker)
        {
            LOG_ERROR("AvcConsumerStart", "encoder thread creation failed %lu", GetLastError());
            m_LastError.store(HRESULT_FROM_WIN32(GetLastError()));
            m_Failed.store(true);
            OnSwapChainStop();
            return;
        }

        LOG_INFO("AvcConsumerStart", "AVC frame consumer armed on render adapter %08lX:%08lX; queueCapacity=%u",
            RenderAdapter.HighPart, RenderAdapter.LowPart, kQueueCapacity);
    }

    _Use_decl_annotations_
    void AvcFrameConsumer::OnFrame(ID3D11Texture2D* Texture, const FrameInfo& Info)
    {
        if (!Texture || !m_LockInitialized || m_Failed.load() || m_Stopping.load())
        {
            AddDropped();
            return;
        }

        // Never stall IddCx behind a readback/encode operation. A busy consumer
        // causes this frame to be dropped; the next present can be copied later.
        if (!TryEnterCriticalSection(&m_ContextLock))
        {
            AddDropped();
            return;
        }

        D3D11_TEXTURE2D_DESC source{};
        Texture->GetDesc(&source);
        if (source.Format != DXGI_FORMAT_B8G8R8A8_UNORM || source.SampleDesc.Count != 1 ||
            source.ArraySize != 1 || source.MipLevels != 1 || source.Width < 16 || source.Height < 16)
        {
            LeaveCriticalSection(&m_ContextLock);
            AddDropped();
            return;
        }

        if (source.Width != m_Width || source.Height != m_Height || source.Format != m_Format)
        {
            // A mode change invalidates every queued surface. Recreate only after
            // acquiring the lock, which proves the worker is not using a slot.
            AddDropped(m_QueueCount);
            ResetPool();
            if (!EnsurePool(source))
            {
                LeaveCriticalSection(&m_ContextLock);
                AddDropped();
                return;
            }
        }

        if (m_QueueCount == kQueueCapacity)
        {
            LeaveCriticalSection(&m_ContextLock);
            AddDropped();
            return;
        }

        UINT slotIndex = kQueueCapacity;
        for (UINT index = 0; index < kQueueCapacity; ++index)
        {
            if (!m_Slots[index].Queued && !m_Slots[index].Processing)
            {
                slotIndex = index;
                break;
            }
        }
        if (slotIndex == kQueueCapacity)
        {
            LeaveCriticalSection(&m_ContextLock);
            AddDropped();
            return;
        }

        Slot& slot = m_Slots[slotIndex];
        m_Context->CopyResource(slot.Texture.Get(), Texture);
        slot.Info = Info;
        slot.Queued = true;
        m_QueueCount++;
        m_QueuedFrames.fetch_add(1);
        if (!UpdateAvcFrameQueueWakeEvent(m_FrameEvent, m_QueueCount))
            LOG_WARNING("AvcConsumerQueue", "could not signal frame queue event, error=%lu", GetLastError());
        LeaveCriticalSection(&m_ContextLock);
    }

    bool AvcFrameConsumer::EnsurePool(const D3D11_TEXTURE2D_DESC& Source)
    {
        D3D11_TEXTURE2D_DESC target = Source;
        target.Usage = D3D11_USAGE_DEFAULT;
        target.BindFlags = 0;
        target.CPUAccessFlags = 0;
        target.MiscFlags = 0;

        for (auto& slot : m_Slots)
        {
            HRESULT hr = m_Device->CreateTexture2D(&target, nullptr, &slot.Texture);
            if (FAILED(hr))
            {
                ResetPool();
                m_LastError.store(hr);
                LOG_ERROR("AvcConsumerPool", "texture-pool allocation failed 0x%08lX", hr);
                return false;
            }
        }
        m_Width = Source.Width;
        m_Height = Source.Height;
        m_Format = Source.Format;
        LOG_INFO("AvcConsumerPool", "allocated %u owned GPU surfaces size=%ux%u format=%u",
            kQueueCapacity, m_Width, m_Height, static_cast<UINT>(m_Format));
        return true;
    }

    void AvcFrameConsumer::ResetPool()
    {
        for (auto& slot : m_Slots)
        {
            slot = {};
        }
        m_QueueCount = 0;
        m_Width = m_Height = 0;
        m_Format = DXGI_FORMAT_UNKNOWN;
        // ResetPool is called during a mode change while holding the queue
        // lock. A stale signaled manual-reset event would otherwise wake the
        // worker against an empty queue; if pool recreation then fails, that
        // becomes a tight wake/recheck loop until another frame arrives.
        if (!UpdateAvcFrameQueueWakeEvent(m_FrameEvent, m_QueueCount) && m_FrameEvent)
            LOG_WARNING("AvcConsumerQueue", "could not reset frame queue event, error=%lu", GetLastError());
    }

    DWORD WINAPI AvcFrameConsumer::WorkerEntry(void* Context)
    {
        return static_cast<AvcFrameConsumer*>(Context)->Worker();
    }

    DWORD AvcFrameConsumer::Worker()
    {
        HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(comHr))
        {
            m_LastError.store(comHr);
            m_Failed.store(true);
            LOG_ERROR("AvcConsumerWorker", "MTA initialization failed 0x%08lX", comHr);
            return 1;
        }

        LiveAvcEncoder encoder;
        bool encoderReady = false;
        UINT encoderWidth = 0, encoderHeight = 0;
        UINT64 lastQpc = m_StartQpc;
        UINT64 lastStatsQpc = m_StartQpc;

        HANDLE waits[] = { m_FrameEvent, m_StopEvent };
        for (;;)
        {
            DWORD wait = WaitForMultipleObjects(ARRAYSIZE(waits), waits, FALSE, INFINITE);
            // UMDF's Universal headers do not expose STATUS_WAIT_0 even though
            // the Win32 wait result is still the standard zero-based index.
            if (wait != 0 && wait != 1)
            {
                m_LastError.store(HRESULT_FROM_WIN32(GetLastError()));
                m_Failed.store(true);
                LOG_ERROR("AvcConsumerWorker", "frame wait failed result=%lu error=%lu", wait, GetLastError());
                break;
            }

            EnterCriticalSection(&m_ContextLock);
            if (m_QueueCount == 0)
            {
                const bool stop = m_Stopping.load();
                LeaveCriticalSection(&m_ContextLock);
                if (stop) { break; }
                continue;
            }

            UINT slotIndex = kQueueCapacity;
            // Choose the oldest queued presentation number; the ring remains
            // bounded even if the consumer briefly falls behind.
            UINT64 oldestFrame = (std::numeric_limits<UINT64>::max)();
            for (UINT index = 0; index < kQueueCapacity; ++index)
            {
                if (m_Slots[index].Queued && m_Slots[index].Info.PresentationFrameNumber < oldestFrame)
                {
                    slotIndex = index;
                    oldestFrame = m_Slots[index].Info.PresentationFrameNumber;
                }
            }
            if (slotIndex == kQueueCapacity)
            {
                AddDropped(m_QueueCount);
                m_QueueCount = 0;
                for (auto& item : m_Slots) { item.Queued = false; }
                if (!UpdateAvcFrameQueueWakeEvent(m_FrameEvent, m_QueueCount) && m_FrameEvent)
                    LOG_WARNING("AvcConsumerQueue", "could not reset inconsistent frame queue event, error=%lu", GetLastError());
                LeaveCriticalSection(&m_ContextLock);
                continue;
            }

            Slot& slot = m_Slots[slotIndex];
            slot.Queued = false;
            slot.Processing = true;
            m_QueueCount--;
            if (!UpdateAvcFrameQueueWakeEvent(m_FrameEvent, m_QueueCount))
            {
                // Reset under the same lock used by OnFrame to enqueue and
                // signal, so a producer cannot race this reset.
                LOG_WARNING("AvcConsumerQueue", "could not update frame queue event, error=%lu", GetLastError());
            }

            UINT64 qpc = slot.Info.PresentDisplayQpcTime;
            if (qpc < m_StartQpc) { qpc = slot.Info.AcquireQpcTime; }
            if (qpc <= lastQpc) { qpc = lastQpc + 1; }
            const LONGLONG timeHns = QpcToHns(qpc - m_StartQpc,
                static_cast<UINT64>(m_QpcFrequency.QuadPart));

            HRESULT hr = S_OK;
            if (!encoderReady || encoderWidth != slot.Info.Width || encoderHeight != slot.Info.Height)
            {
                if (encoderReady)
                {
                    hr = encoder.End();
                    encoderReady = false;
                }
                if (SUCCEEDED(hr))
                {
                    LiveAvcConfig config{};
                    config.Width = slot.Info.Width;
                    config.Height = slot.Info.Height;
                    config.FrameRateNum = kDefaultFrameRate;
                    config.FrameRateDen = 1;
                    config.Bitrate = kDefaultBitrate;
                    config.KeyFrameSpacing = kDefaultFrameRate;
                    hr = encoder.Begin(config, m_Device.Get(), [this](const uint8_t* Data, size_t Size,
                        bool IsIdr, LONGLONG TimeHns) -> HRESULT
                    {
                        if (!Data || Size == 0) { return E_INVALIDARG; }
                        HRESULT sinkHr = E_FAIL;
                        try
                        {
                            sinkHr = m_AccessUnitSink(Data, Size, IsIdr, TimeHns);
                        }
                        catch (...)
                        {
                            sinkHr = E_FAIL;
                        }
                        if (sinkHr == S_OK)
                        {
                            m_EncodedFrames.fetch_add(1);
                            m_EncodedBytes.fetch_add(Size);
                            if (IsIdr) { m_IdrFrames.fetch_add(1); }
                        }
                        else if (sinkHr == S_FALSE)
                        {
                            m_SinkDroppedFrames.fetch_add(1);
                        }
                        return sinkHr;
                    });
                }
                if (SUCCEEDED(hr))
                {
                    encoderReady = true;
                    encoderWidth = slot.Info.Width;
                    encoderHeight = slot.Info.Height;
                    LOG_INFO("AvcConsumerEncoder", "encoder started size=%ux%u name=%ls hardwareUrl=%u",
                        encoderWidth, encoderHeight, encoder.EncoderName().c_str(), encoder.HardwareUrlPresent());
                }
            }

            if (SUCCEEDED(hr))
            {
                hr = encoder.EncodeBgraTexture(slot.Texture.Get(), timeHns);
                if (SUCCEEDED(hr) && m_RequestKeyFrame)
                {
                    try
                    {
                        if (m_RequestKeyFrame()) { hr = encoder.ForceKeyFrame(); }
                    }
                    catch (...)
                    {
                        hr = E_FAIL;
                    }
                }
            }
            lastQpc = qpc;
            slot.Processing = false;
            if (FAILED(hr))
            {
                m_LastError.store(hr);
                m_FailedFrames.fetch_add(1);
                m_Failed.store(true);
                LOG_ERROR("AvcConsumerEncoder", "frame encode failed 0x%08lX at frame=%llu",
                    hr, slot.Info.PresentationFrameNumber);
                AddDropped(m_QueueCount);
                m_QueueCount = 0;
                for (auto& item : m_Slots) { item.Queued = false; }
            }

            const UINT64 now = slot.Info.AcquireQpcTime;
            if (m_QpcFrequency.QuadPart > 0 && now - lastStatsQpc >= static_cast<UINT64>(m_QpcFrequency.QuadPart))
            {
                LOG_INFO("AvcConsumerStats", "queued=%llu delivered=%llu sinkDropped=%llu sourceDropped=%llu bytes=%llu idr=%llu failed=%llu",
                    m_QueuedFrames.load(), m_EncodedFrames.load(), m_SinkDroppedFrames.load(), m_DroppedFrames.load(),
                    m_EncodedBytes.load(), m_IdrFrames.load(), m_FailedFrames.load());
                lastStatsQpc = now;
            }
            LeaveCriticalSection(&m_ContextLock);

            if (FAILED(hr)) { break; }
        }

        if (encoderReady)
        {
            HRESULT endHr = encoder.End();
            if (FAILED(endHr) && SUCCEEDED(m_LastError.load())) { m_LastError.store(endHr); }
        }
        CoUninitialize();
        return m_Failed.load() ? 1 : 0;
    }

    void AvcFrameConsumer::OnSwapChainStop()
    {
        if (m_Worker)
        {
            m_Stopping.store(true);
            if (m_StopEvent) { SetEvent(m_StopEvent); }
            // The encoder callback can be blocked in a synchronous named-pipe
            // WriteFile while the native session stops consuming frames. The
            // stop event cannot interrupt that I/O, so keep cancelling pending
            // synchronous operations until the worker exits. This also covers
            // the worker draining its bounded queue: a one-shot cancellation
            // could land between writes and miss a later blocked write.
            WaitForAvcWorkerExitCancellingIo(m_Worker);
            CloseHandle(m_Worker);
            m_Worker = nullptr;

            LOG_INFO("AvcConsumerStop", "queued=%llu delivered=%llu sinkDropped=%llu sourceDropped=%llu bytes=%llu idr=%llu failed=%llu error=0x%08lX",
                m_QueuedFrames.load(), m_EncodedFrames.load(), m_SinkDroppedFrames.load(), m_DroppedFrames.load(),
                m_EncodedBytes.load(), m_IdrFrames.load(), m_FailedFrames.load(), m_LastError.load());
        }

        if (m_FrameEvent) { CloseHandle(m_FrameEvent); m_FrameEvent = nullptr; }
        if (m_StopEvent) { CloseHandle(m_StopEvent); m_StopEvent = nullptr; }
        if (m_LockInitialized)
        {
            EnterCriticalSection(&m_ContextLock);
            ResetPool();
            LeaveCriticalSection(&m_ContextLock);
            DeleteCriticalSection(&m_ContextLock);
            m_LockInitialized = false;
        }
        m_Context.Reset();
        m_Device.Reset();
        m_Stopping.store(false);
    }

    AvcFrameConsumerStats AvcFrameConsumer::Stats() const
    {
        return { m_QueuedFrames.load(), m_EncodedFrames.load(), m_SinkDroppedFrames.load(), m_DroppedFrames.load(),
            m_EncodedBytes.load(), m_IdrFrames.load(), m_FailedFrames.load(), m_LastError.load() };
    }

    void AvcFrameConsumer::AddDropped(UINT64 Count)
    {
        m_DroppedFrames.fetch_add(Count);
    }
}
