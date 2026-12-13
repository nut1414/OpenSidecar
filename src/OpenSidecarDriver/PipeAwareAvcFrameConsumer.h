#pragma once

#include "AvcFrameConsumer.h"
#include "FrameConsumer.h"
#include "Log.h"
#include "../OpenSidecarEncoder/AvcAccessUnitNamedPipe.h"

#include <atomic>
#include <memory>
#include <utility>

namespace OpenSidecar
{
    enum class AvcWorkerExitAction
    {
        KeepActive,
        RetryOnce,
        FallBackToDiagnostics,
    };

    class AvcWorkerRecoveryPolicy final
    {
    public:
        void Reset() noexcept
        {
            m_RetryUsed = false;
            m_Terminal = false;
            m_RestartNotBefore = 0;
        }

        AvcWorkerExitAction OnWorkerExit(bool avcActive, bool workerExited,
            ULONGLONG nowMs) noexcept
        {
            if (!avcActive || !workerExited || m_Terminal)
                return AvcWorkerExitAction::KeepActive;
            if (m_RetryUsed)
            {
                m_Terminal = true;
                return AvcWorkerExitAction::FallBackToDiagnostics;
            }
            m_RetryUsed = true;
            m_RestartNotBefore = nowMs + 500;
            return AvcWorkerExitAction::RetryOnce;
        }

        bool CanStart(bool avcActive, bool startFailed, ULONGLONG nowMs) const noexcept
        {
            return !avcActive && !startFailed && !m_Terminal &&
                (!m_RetryUsed || nowMs >= m_RestartNotBefore);
        }

        bool RetryUsed() const noexcept { return m_RetryUsed; }
        bool Terminal() const noexcept { return m_Terminal; }
        ULONGLONG RestartNotBefore() const noexcept { return m_RestartNotBefore; }

    private:
        bool m_RetryUsed = false;
        bool m_Terminal = false;
        ULONGLONG m_RestartNotBefore = 0;
    };

    // After a pipe restart the receiver may have lost its decoder reference
    // frames. Do not forward dependent pictures until a new IDR is delivered.
    class AvcIdrRecoveryGate final
    {
    public:
        void RequireIdr() noexcept { m_WaitingForIdr = true; }
        bool ShouldForward(bool isIdr) const noexcept
        {
            return !m_WaitingForIdr || isIdr;
        }
        void OnForwardResult(bool isIdr, HRESULT result) noexcept
        {
            if (FAILED(result)) m_WaitingForIdr = true;
            else if (result == S_OK && isIdr) m_WaitingForIdr = false;
        }
        bool WaitingForIdr() const noexcept { return m_WaitingForIdr; }

    private:
        bool m_WaitingForIdr = true;
    };

    // Keeps frame diagnostics active until the native session process creates
    // its authenticated pipe. It then switches the assigned swap chain to AVC
    // capture and retries broken IPC connections from the encoder worker.
    class PipeAwareAvcFrameConsumer final : public IFrameConsumer
    {
    public:
        explicit PipeAwareAvcFrameConsumer(
            std::shared_ptr<AvcAccessUnitNamedPipeClient> client)
            : m_Client(std::move(client)),
              m_Avc(
                  [this](const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns)
                  {
                      return DeliverAccessUnit(data, size, isIdr, timeHns);
                  },
                  [this]() { return m_ForceKeyFrame.exchange(false); })
        {
        }

        void OnSwapChainStart(ID3D11Device* device, LUID renderAdapter) override
        {
            OnSwapChainStop();
            m_IdrRecovery.RequireIdr();
            m_Device = device;
            m_RenderAdapter = renderAdapter;
            if (!m_Device) return;
            m_Diagnostic.OnSwapChainStart(device, renderAdapter);
            m_DiagnosticActive = true;
            m_NextConnectAttempt = 0;
            m_Recovery.Reset();
            m_AvcStartFailed = false;
            TryActivateAvc();
        }

        void OnFrame(ID3D11Texture2D* texture, const FrameInfo& info) override
        {
            if (m_AvcActive && m_Avc.WorkerExited())
            {
                const AvcWorkerExitAction action = m_Recovery.OnWorkerExit(
                    m_AvcActive, true, GetTickCount64());
                // WorkerExited() is a zero-time thread-handle check. Once it
                // reports signaled, stopping cannot wait on encoder or sink
                // work; the worker has fully returned and released its locks.
                m_Avc.OnSwapChainStop();
                m_AvcActive = false;
                m_IdrRecovery.RequireIdr();
                m_ForceKeyFrame.store(true);
                if (m_DiagnosticActive) m_Diagnostic.OnSwapChainStop();
                m_Diagnostic.OnSwapChainStart(m_Device.Get(), m_RenderAdapter);
                m_DiagnosticActive = true;

                if (action == AvcWorkerExitAction::RetryOnce)
                {
                    LOG_WARNING("AvcConsumerRecovery", "encoder worker exited; diagnostics resumed and one bounded restart was scheduled");
                }
                else
                {
                    m_AvcStartFailed = true;
                    LOG_ERROR("AvcConsumerRecovery", "encoder worker exited after its bounded restart; keeping diagnostics for this swap chain");
                }
            }
            if (!m_AvcActive) TryActivateAvc();
            if (m_AvcActive) m_Avc.OnFrame(texture, info);
            else if (m_DiagnosticActive) m_Diagnostic.OnFrame(texture, info);
        }

        void OnSwapChainStop() override
        {
            if (m_AvcActive) m_Avc.OnSwapChainStop();
            if (m_DiagnosticActive) m_Diagnostic.OnSwapChainStop();
            m_AvcActive = false;
            m_DiagnosticActive = false;
            m_Device.Reset();
        }

    private:
        bool TryConnect()
        {
            if (!m_Client) return false;
            if (m_Client->Connected()) return true;
            const ULONGLONG now = GetTickCount64();
            if (now < m_NextConnectAttempt) return false;
            m_NextConnectAttempt = now + 250;
            const HRESULT hr = m_Client->Connect(0);
            if (FAILED(hr)) return false;
            LOG_INFO("AvcIpcConnect", "connected to the native media pipe");
            return true;
        }

        void TryActivateAvc()
        {
            if (m_AvcActive || m_AvcStartFailed || !m_Device || !TryConnect() ||
                !m_Recovery.CanStart(m_AvcActive, m_AvcStartFailed, GetTickCount64())) return;
            if (m_DiagnosticActive)
            {
                m_Diagnostic.OnSwapChainStop();
                m_DiagnosticActive = false;
            }
            m_Avc.OnSwapChainStart(m_Device.Get(), m_RenderAdapter);
            const AvcFrameConsumerStats stats = m_Avc.Stats();
            if (FAILED(stats.lastError))
            {
                LOG_ERROR("AvcConsumerStart", "AVC consumer start failed 0x%08lX; keeping diagnostics",
                    stats.lastError);
                m_Avc.OnSwapChainStop();
                m_Diagnostic.OnSwapChainStart(m_Device.Get(), m_RenderAdapter);
                m_DiagnosticActive = true;
                m_AvcStartFailed = true;
                return;
            }
            m_AvcActive = true;
        }

        HRESULT DeliverAccessUnit(const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns)
        {
            if (!m_Client || !data || size == 0) return E_INVALIDARG;
            if (!m_Client->Connected())
            {
                m_IdrRecovery.RequireIdr();
                m_ForceKeyFrame.store(true);
                const HRESULT connectHr = m_Client->Connect(0);
                if (FAILED(connectHr)) return S_FALSE;
                LOG_INFO("AvcIpcConnect", "reconnected to the native media pipe; requesting an IDR");
            }

            if (!m_IdrRecovery.ShouldForward(isIdr))
            {
                m_ForceKeyFrame.store(true);
                return S_FALSE;
            }

            const HRESULT hr = m_Client->Push(data, size, isIdr, timeHns);
            m_IdrRecovery.OnForwardResult(isIdr, hr);
            if (FAILED(hr))
            {
                m_IdrRecovery.RequireIdr();
                m_ForceKeyFrame.store(true);
                LOG_WARNING("AvcIpcWrite", "native media pipe write failed 0x%08lX; dropping access unit", hr);
                return S_FALSE;
            }
            return S_OK;
        }

        std::shared_ptr<AvcAccessUnitNamedPipeClient> m_Client;
        AvcIdrRecoveryGate m_IdrRecovery;
        AvcWorkerRecoveryPolicy m_Recovery;
        std::atomic<bool> m_ForceKeyFrame{ false };
        AvcFrameConsumer m_Avc;
        DiagnosticFrameConsumer m_Diagnostic;
        Microsoft::WRL::ComPtr<ID3D11Device> m_Device;
        LUID m_RenderAdapter{};
        ULONGLONG m_NextConnectAttempt = 0;
        bool m_DiagnosticActive = false;
        bool m_AvcActive = false;
        bool m_AvcStartFailed = false;
    };
}
