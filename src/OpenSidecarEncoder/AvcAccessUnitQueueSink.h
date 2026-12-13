#pragma once

#include "AvcAccessUnitQueue.h"

#include <Windows.h>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace OpenSidecar
{
    // Adapts the bounded queue to LiveAvcEncoder's borrowed-buffer callback.
    // The queue copies accepted data before Push returns. A recoverable queue
    // overflow returns S_FALSE and requests an IDR from the encoder worker.
    class AvcAccessUnitQueueSink final
    {
    public:
        explicit AvcAccessUnitQueueSink(AvcAccessUnitQueue& Queue) noexcept
            : m_Queue(Queue) {}

        AvcAccessUnitQueueSink(const AvcAccessUnitQueueSink&) = delete;
        AvcAccessUnitQueueSink& operator=(const AvcAccessUnitQueueSink&) = delete;

        HRESULT Push(const uint8_t* Data, size_t Size, bool IsIdr, LONGLONG TimeHns)
        {
            switch (m_Queue.Push(Data, Size, IsIdr, TimeHns))
            {
            case AvcQueuePushResult::Accepted:
                return S_OK;
            case AvcQueuePushResult::DroppedWaitingForIdr:
            case AvcQueuePushResult::QueueClearedNeedIdr:
                m_RequestKeyFrame.store(true, std::memory_order_release);
                return S_FALSE;
            case AvcQueuePushResult::TooLarge:
                // A keyframe cannot repair a unit larger than the configured
                // queue byte budget; fail visibly so callers can reconfigure.
                return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
            case AvcQueuePushResult::Closed:
                return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
            case AvcQueuePushResult::Invalid:
            default:
                return E_INVALIDARG;
            }
        }

        bool TakeKeyFrameRequest() noexcept
        {
            return m_RequestKeyFrame.exchange(false, std::memory_order_acq_rel);
        }

    private:
        AvcAccessUnitQueue& m_Queue;
        std::atomic<bool> m_RequestKeyFrame{ false };
    };
}
