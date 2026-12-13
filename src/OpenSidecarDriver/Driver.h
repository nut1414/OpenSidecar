#pragma once

#define NOMINMAX
#include <windows.h>
#include <bugcodes.h>
#include <wudfwdm.h>
#include <wdf.h>
#include <iddcx.h>

#include <dxgi1_5.h>
#include <d3d11_2.h>
#include <avrt.h>
#include <wrl.h>

#include <memory>
#include <vector>

#include "Log.h"
#include "FrameConsumer.h"
#include "MonitorDescription.h"

namespace Microsoft
{
    namespace WRL
    {
        namespace Wrappers
        {
            // Adds a wrapper for thread handles to the existing set of WRL handle wrapper classes
            typedef HandleT<HandleTraits::HANDLENullTraits> Thread;
        }
    }
}

namespace OpenSidecar
{
    /// <summary>
    /// Manages the creation and lifetime of a Direct3D render device.
    /// </summary>
    struct Direct3DDevice
    {
        Direct3DDevice(LUID AdapterLuid);
        ~Direct3DDevice();
        HRESULT Init();

        LUID AdapterLuid;
        Microsoft::WRL::ComPtr<IDXGIFactory5> DxgiFactory;
        Microsoft::WRL::ComPtr<IDXGIAdapter1> Adapter;
        Microsoft::WRL::ComPtr<ID3D11Device> Device;
        Microsoft::WRL::ComPtr<ID3D11DeviceContext> DeviceContext;
    };

    /// <summary>
    /// Manages a thread that consumes buffers from an indirect display swap-chain object and hands each frame to
    /// the frame consumer.
    /// </summary>
    class SwapChainProcessor
    {
    public:
        SwapChainProcessor(IDDCX_SWAPCHAIN hSwapChain, std::shared_ptr<Direct3DDevice> Device,
            std::shared_ptr<IFrameConsumer> Consumer, HANDLE NewFrameEvent);
        ~SwapChainProcessor();

        bool Started() const { return m_hThread.IsValid(); }

    private:
        static DWORD CALLBACK RunThread(LPVOID Argument);

        void Run();
        void RunCore();
        void ProcessFrame(const IDARG_OUT_RELEASEANDACQUIREBUFFER& Buffer);

        IDDCX_SWAPCHAIN m_hSwapChain;
        std::shared_ptr<Direct3DDevice> m_Device;
        std::shared_ptr<IFrameConsumer> m_Consumer;
        HANDLE m_hAvailableBufferEvent;
        Microsoft::WRL::Wrappers::Thread m_hThread;
        Microsoft::WRL::Wrappers::Event m_hTerminateEvent;
    };

    /// <summary>
    /// Per-device state: the IddCx adapter and its single monitor.
    /// </summary>
    class IndirectDeviceContext
    {
    public:
        IndirectDeviceContext(_In_ WDFDEVICE WdfDevice);
        virtual ~IndirectDeviceContext();

        NTSTATUS InitAdapter();
        void FinishInit();

        bool AdapterInitialized() const { return m_Adapter != nullptr; }

    protected:
        WDFDEVICE m_WdfDevice;
        IDDCX_ADAPTER m_Adapter;
        IDDCX_MONITOR m_Monitor;
    };

    class IndirectMonitorContext
    {
    public:
        IndirectMonitorContext(_In_ IDDCX_MONITOR Monitor);
        virtual ~IndirectMonitorContext();

        void AssignSwapChain(IDDCX_SWAPCHAIN SwapChain, LUID RenderAdapter, HANDLE NewFrameEvent);
        void UnassignSwapChain();

    private:
        IDDCX_MONITOR m_Monitor;
        // The render D3D device is owned solely by the swap-chain processor, so it (and the sync objects IddCx
        // opens on it) is destroyed synchronously when the swap chain is torn down, not kept alive until the next
        // assignment. Only the frame consumer is persistent across swap chains.
        std::shared_ptr<IFrameConsumer> m_Consumer;
        std::unique_ptr<SwapChainProcessor> m_ProcessingThread;
    };
}
