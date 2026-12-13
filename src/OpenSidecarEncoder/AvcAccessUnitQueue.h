#pragma once

// Bounded producer queue for a live Annex-B H.264 sender. Push never waits for
// capacity. On overflow it drops dependent frames, then waits for an IDR so the
// sender can avoid knowingly broken prediction chains.

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct AvcAccessUnit
    {
        std::vector<uint8_t> annexB;
        int64_t timeHns = 0;
        bool isIdr = false;
    };

    enum class AvcQueuePushResult
    {
        Accepted,
        DroppedWaitingForIdr,
        QueueClearedNeedIdr,
        TooLarge,
        Closed,
        Invalid,
    };

    enum class AvcQueuePopResult
    {
        Item,
        Timeout,
        Closed,
    };

    struct AvcQueueStats
    {
        size_t queuedFrames = 0;
        size_t queuedBytes = 0;
        uint64_t acceptedFrames = 0;
        uint64_t droppedFrames = 0;
        bool waitingForIdr = true;
        bool closed = false;
    };

    class AvcAccessUnitQueue
    {
    public:
        AvcAccessUnitQueue(size_t maxFrames, size_t maxBytes)
            : m_MaxFrames(maxFrames), m_MaxBytes(maxBytes) {}

        AvcAccessUnitQueue(const AvcAccessUnitQueue&) = delete;
        AvcAccessUnitQueue& operator=(const AvcAccessUnitQueue&) = delete;

        AvcQueuePushResult Push(const uint8_t* data, size_t size, bool isIdr, int64_t timeHns)
        {
            if (!data || size < 5 || timeHns < 0 || data[0] != 0 || data[1] != 0 ||
                data[2] != 0 || data[3] != 1)
            {
                return AvcQueuePushResult::Invalid;
            }
            std::unique_lock<std::mutex> lock(m_Mutex);
            if (m_Closed) { return AvcQueuePushResult::Closed; }
            if (m_MaxFrames == 0 || m_MaxBytes == 0 || size > m_MaxBytes)
            {
                DropQueuedLocked();
                ++m_DroppedFrames;
                m_WaitingForIdr = true;
                return AvcQueuePushResult::TooLarge;
            }
            if (m_WaitingForIdr && !isIdr)
            {
                ++m_DroppedFrames;
                return AvcQueuePushResult::DroppedWaitingForIdr;
            }

            if (m_Items.size() >= m_MaxFrames || size > m_MaxBytes - m_Bytes)
            {
                DropQueuedLocked();
                m_WaitingForIdr = true;
                if (!isIdr)
                {
                    ++m_DroppedFrames;
                    return AvcQueuePushResult::QueueClearedNeedIdr;
                }
            }

            try
            {
                AvcAccessUnit item;
                item.annexB.assign(data, data + size);
                item.timeHns = timeHns;
                item.isIdr = isIdr;
                m_Items.push_back(std::move(item));
            }
            catch (...)
            {
                DropQueuedLocked();
                ++m_DroppedFrames;
                m_WaitingForIdr = true;
                return AvcQueuePushResult::QueueClearedNeedIdr;
            }
            m_Bytes += size;
            ++m_AcceptedFrames;
            if (isIdr) { m_WaitingForIdr = false; }
            lock.unlock();
            m_Ready.notify_one();
            return AvcQueuePushResult::Accepted;
        }

        AvcQueuePopResult Pop(AvcAccessUnit& item, std::chrono::milliseconds timeout)
        {
            std::unique_lock<std::mutex> lock(m_Mutex);
            if (!m_Ready.wait_for(lock, timeout, [this] { return m_Closed || !m_Items.empty(); }))
            {
                return AvcQueuePopResult::Timeout;
            }
            if (m_Items.empty()) { return AvcQueuePopResult::Closed; }
            item = std::move(m_Items.front());
            m_Bytes -= item.annexB.size();
            m_Items.pop_front();
            return AvcQueuePopResult::Item;
        }

        void Close(bool discardPending = false)
        {
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                m_Closed = true;
                if (discardPending)
                {
                    m_DroppedFrames += m_Items.size();
                    m_Items.clear();
                    m_Bytes = 0;
                    m_WaitingForIdr = true;
                }
            }
            m_Ready.notify_all();
        }

        AvcQueueStats Stats() const
        {
            std::lock_guard<std::mutex> lock(m_Mutex);
            return { m_Items.size(), m_Bytes, m_AcceptedFrames, m_DroppedFrames,
                     m_WaitingForIdr, m_Closed };
        }

    private:
        void DropQueuedLocked()
        {
            m_DroppedFrames += m_Items.size();
            m_Items.clear();
            m_Bytes = 0;
        }

        const size_t m_MaxFrames;
        const size_t m_MaxBytes;
        mutable std::mutex m_Mutex;
        std::condition_variable m_Ready;
        std::deque<AvcAccessUnit> m_Items;
        size_t m_Bytes = 0;
        uint64_t m_AcceptedFrames = 0;
        uint64_t m_DroppedFrames = 0;
        bool m_WaitingForIdr = true;
        bool m_Closed = false;
    };
}
