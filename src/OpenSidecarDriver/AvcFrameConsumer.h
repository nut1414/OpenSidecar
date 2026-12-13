#pragma once

#include "FrameConsumer.h"
#include "../OpenSidecarEncoder/LiveAvcEncoder.h"

#include <array>
#include <atomic>
#include <wrl/client.h>

namespace OpenSidecar
{
    // The frame event represents queue state, not a count of frame arrivals.
    // Keep it signaled while work remains because Windows can coalesce
    // repeated SetEvent calls.
    inline BOOL UpdateAvcFrameQueueWakeEvent(HANDLE event, UINT queuedFrameCount) noexcept
    {
        if (!event) return FALSE;
        return queuedFrameCount ? SetEvent(event) : ResetEvent(event);
    }

    // A zero-time thread-handle probe lets the swap-chain thread observe a
    // failed encoder worker without joining or cancelling I/O on the present
    // path. A signaled thread handle also proves all worker cleanup completed.
    inline bool IsAvcWorkerExited(HANDLE worker) noexcept
    {
        // Universal UMDF headers do not expose WAIT_OBJECT_0/STATUS_WAIT_0;
        // the documented Win32 signaled-object result is still zero.
        return worker && WaitForSingleObject(worker, 0) == 0;
    }

    // Synchronous sink I/O cannot be interrupted by the worker's stop event.
    // Retry cancellation while waiting because a one-shot cancel can happen
    // between writes while the worker drains its bounded queue.
    inline void WaitForAvcWorkerExitCancellingIo(HANDLE worker) noexcept
    {
        if (!worker) return;
        for (;;)
        {
            const DWORD wait = WaitForSingleObject(worker, 10);
            // WAIT_OBJECT_0 is the documented zero result from WaitForSingleObject.
            if (wait == 0 || wait == WAIT_FAILED) return;
            if (wait != WAIT_TIMEOUT) return;
            (void)CancelSynchronousIo(worker);
        }
    }

    struct AvcFrameConsumerStats
    {
        UINT64 queuedFrames = 0;
        UINT64 encodedFrames = 0;
        UINT64 sinkDroppedFrames = 0;
        UINT64 droppedFrames = 0;
        UINT64 encodedBytes = 0;
        UINT64 idrFrames = 0;
        UINT64 failedFrames = 0;
        HRESULT lastError = S_OK;
    };

    // Copies IddCx surfaces into a small owned-texture ring without waiting for the
    // encoder. Encoding runs on a dedicated MTA thread; no pixels are persisted.
    class AvcFrameConsumer final : public IFrameConsumer
    {
    public:
        // The sink runs on the encoder worker thread. It must copy or enqueue
        // the borrowed Annex-B bytes before returning, and should stay bounded.
        // RequestKeyFrame is checked on the encoder worker after each output
        // callback. It must be non-blocking and return true once per request.
        explicit AvcFrameConsumer(AvcAccessUnitCallback AccessUnitSink,
            std::function<bool()> RequestKeyFrame = {});
        ~AvcFrameConsumer() override;

        AvcFrameConsumer(const AvcFrameConsumer&) = delete;
        AvcFrameConsumer& operator=(const AvcFrameConsumer&) = delete;

        void OnSwapChainStart(_In_ ID3D11Device* Device, LUID RenderAdapter) override;
        void OnFrame(_In_ ID3D11Texture2D* Texture, const FrameInfo& Info) override;
        void OnSwapChainStop() override;

        AvcFrameConsumerStats Stats() const;
        bool WorkerExited() const noexcept { return IsAvcWorkerExited(m_Worker); }

    private:
        struct Slot
        {
            Microsoft::WRL::ComPtr<ID3D11Texture2D> Texture;
            FrameInfo Info{};
            bool Queued = false;
            bool Processing = false;
        };

        static DWORD WINAPI WorkerEntry(void* Context);
        DWORD Worker();
        bool EnsurePool(const D3D11_TEXTURE2D_DESC& Source);
        void ResetPool();
        void AddDropped(UINT64 Count = 1);

        Microsoft::WRL::ComPtr<ID3D11Device> m_Device;
        Microsoft::WRL::ComPtr<ID3D11DeviceContext> m_Context;
        std::array<Slot, 2> m_Slots{};
        HANDLE m_FrameEvent = nullptr;
        HANDLE m_StopEvent = nullptr;
        HANDLE m_Worker = nullptr;
        CRITICAL_SECTION m_ContextLock{};
        bool m_LockInitialized = false;
        UINT m_Width = 0;
        UINT m_Height = 0;
        DXGI_FORMAT m_Format = DXGI_FORMAT_UNKNOWN;
        UINT m_QueueCount = 0;
        LARGE_INTEGER m_QpcFrequency{};
        UINT64 m_StartQpc = 0;
        std::atomic<UINT64> m_QueuedFrames{ 0 };
        std::atomic<UINT64> m_EncodedFrames{ 0 };
        std::atomic<UINT64> m_SinkDroppedFrames{ 0 };
        std::atomic<UINT64> m_DroppedFrames{ 0 };
        std::atomic<UINT64> m_EncodedBytes{ 0 };
        std::atomic<UINT64> m_IdrFrames{ 0 };
        std::atomic<UINT64> m_FailedFrames{ 0 };
        std::atomic<HRESULT> m_LastError{ S_OK };
        std::atomic<bool> m_Failed{ false };
        std::atomic<bool> m_Stopping{ false };
        AvcAccessUnitCallback m_AccessUnitSink;
        std::function<bool()> m_RequestKeyFrame;
    };
}
