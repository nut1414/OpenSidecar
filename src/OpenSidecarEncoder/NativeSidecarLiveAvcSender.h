#pragma once

#include "AvcAccessUnitQueue.h"
#include "LiveAvcEncoder.h"
#include "NativeSidecarAvcNcmSession.h"

#include <atomic>
#include <chrono>
#include <mferror.h>
#include <thread>

namespace OpenSidecar
{
    // Connects Media Foundation AVC output to an already initialized native
    // Sidecar media session. The encoder callback only copies into a bounded
    // queue; the worker performs packetization, encryption and NCM writes.
    // The referenced media session and its USB callback context must outlive
    // this sender.
    class NativeSidecarLiveAvcSender final
    {
    public:
        explicit NativeSidecarLiveAvcSender(
            NativeSidecarAvcNcmSession& mediaSession,
            size_t maxQueuedFrames = 64,
            size_t maxQueuedBytes = 16 * 1024 * 1024)
            : m_MediaSession(mediaSession),
              m_Queue(maxQueuedFrames, maxQueuedBytes)
        {
        }

        NativeSidecarLiveAvcSender(const NativeSidecarLiveAvcSender&) = delete;
        NativeSidecarLiveAvcSender& operator=(const NativeSidecarLiveAvcSender&) = delete;

        ~NativeSidecarLiveAvcSender() { End(); }

        HRESULT Begin(const LiveAvcConfig& config, ID3D11Device* device = nullptr)
        {
            HRESULT hr = Start();
            if (FAILED(hr)) return hr;

            const AvcAccessUnitCallback callback = [this](
                const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns) -> HRESULT
            {
                const HRESULT queued = QueueAccessUnit(data, size, isIdr, timeHns);
                return queued == S_FALSE ? S_OK : queued;
            };

            hr = device
                ? m_Encoder.Begin(config, device, callback)
                : m_Encoder.Begin(config, callback);
            if (FAILED(hr))
            {
                m_Queue.Close(true);
                m_Worker.join();
                m_Running = false;
                m_Ended = true;
                return hr;
            }
            m_EncoderStarted = true;
            return S_OK;
        }

        HRESULT Start()
        {
            if (m_Running || m_Ended) return MF_E_INVALIDREQUEST;
            if (!m_MediaSession.IsReady() || m_MediaSession.Failed()) return E_UNEXPECTED;
            try { m_Worker = std::thread([this] { Consume(); }); }
            catch (...) { return E_OUTOFMEMORY; }
            m_Running = true;
            return S_OK;
        }

        HRESULT QueueAccessUnit(const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns)
        {
            if (!m_Running || m_Ended) return MF_E_NOT_INITIALIZED;
            const HRESULT workerHr = m_WorkerResult.load();
            if (FAILED(workerHr)) return workerHr;
            switch (m_Queue.Push(data, size, isIdr, timeHns))
            {
            case AvcQueuePushResult::Accepted: return S_OK;
            case AvcQueuePushResult::Invalid: return E_INVALIDARG;
            case AvcQueuePushResult::Closed:
                return FAILED(m_WorkerResult.load()) ? m_WorkerResult.load() : E_ABORT;
            case AvcQueuePushResult::DroppedWaitingForIdr:
            case AvcQueuePushResult::QueueClearedNeedIdr:
            case AvcQueuePushResult::TooLarge:
                m_RequestKeyFrame.store(true);
                return S_FALSE;
            }
            return E_UNEXPECTED;
        }

        bool TakeKeyFrameRequest() noexcept
        {
            return m_RequestKeyFrame.exchange(false);
        }

        HRESULT EncodeNv12(const uint8_t* data, size_t size, LONGLONG timeHns)
        {
            const HRESULT ready = CheckReadyForInput();
            if (FAILED(ready)) return ready;
            const HRESULT keyFrameHr = ApplyPendingKeyFrameRequest();
            return FAILED(keyFrameHr) ? keyFrameHr : m_Encoder.EncodeNv12(data, size, timeHns);
        }

        HRESULT EncodeBgraTexture(ID3D11Texture2D* texture, LONGLONG timeHns)
        {
            const HRESULT ready = CheckReadyForInput();
            if (FAILED(ready)) return ready;
            const HRESULT keyFrameHr = ApplyPendingKeyFrameRequest();
            return FAILED(keyFrameHr) ? keyFrameHr : m_Encoder.EncodeBgraTexture(texture, timeHns);
        }

        HRESULT End()
        {
            if (m_Ended) return m_EndResult;

            HRESULT result = S_OK;
            if (m_EncoderStarted)
            {
                result = m_Encoder.End();
                m_EncoderStarted = false;
            }
            m_Ended = true;
            m_Queue.Close();
            if (m_Worker.joinable()) m_Worker.join();
            m_Running = false;
            const HRESULT workerHr = m_WorkerResult.load();
            if (SUCCEEDED(result) && FAILED(workerHr)) result = workerHr;
            if (SUCCEEDED(result) && m_MediaSession.Failed())
            {
                const DWORD error = m_MediaSession.LastWriteError();
                result = error == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(error);
            }
            m_EndResult = result;
            return result;
        }

        UINT64 FramesSubmitted() const { return m_Encoder.FramesSubmitted(); }
        UINT64 AccessUnitsEmitted() const { return m_Encoder.AccessUnitsEmitted(); }
        const char* LastFailureStage() const { return m_Encoder.LastFailureStage(); }
        const AvcQueueStats QueueStats() const { return m_Queue.Stats(); }
        HRESULT WorkerResult() const { return m_WorkerResult.load(); }

    private:
        HRESULT CheckReadyForInput() const
        {
            if (!m_EncoderStarted || m_Ended) return MF_E_NOT_INITIALIZED;
            const HRESULT workerHr = m_WorkerResult.load();
            return FAILED(workerHr) ? workerHr : S_OK;
        }

        HRESULT ApplyPendingKeyFrameRequest()
        {
            if (!TakeKeyFrameRequest()) return S_OK;
            const HRESULT hr = m_Encoder.ForceKeyFrame();
            if (FAILED(hr)) m_RequestKeyFrame.store(true);
            return hr;
        }

        void Consume() noexcept
        {
            try
            {
                AvcAccessUnit item;
                while (true)
                {
                    const AvcQueuePopResult pop = m_Queue.Pop(item, std::chrono::milliseconds(100));
                    if (pop == AvcQueuePopResult::Timeout) continue;
                    if (pop == AvcQueuePopResult::Closed) return;
                    const HRESULT hr = m_MediaSession.SendAccessUnit(
                        item.annexB.data(), item.annexB.size(), item.timeHns);
                    if (FAILED(hr))
                    {
                        m_WorkerResult.store(hr);
                        m_Queue.Close(true);
                        return;
                    }
                }
            }
            catch (const std::bad_alloc&)
            {
                m_WorkerResult.store(E_OUTOFMEMORY);
                m_Queue.Close(true);
            }
            catch (...)
            {
                m_WorkerResult.store(E_FAIL);
                m_Queue.Close(true);
            }
        }

        NativeSidecarAvcNcmSession& m_MediaSession;
        AvcAccessUnitQueue m_Queue;
        LiveAvcEncoder m_Encoder;
        std::thread m_Worker;
        std::atomic<HRESULT> m_WorkerResult{ S_OK };
        std::atomic<bool> m_RequestKeyFrame{ false };
        bool m_Running = false;
        bool m_EncoderStarted = false;
        bool m_Ended = false;
        HRESULT m_EndResult = S_OK;
    };
}
