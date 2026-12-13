/*++

OpenSidecar Virtual Display - IddCx indirect display driver.

Derived from the Microsoft Windows-driver-samples IndirectDisplay sample (MIT license, see
external/windows-driver-samples/LICENSE), revision 2dc3fd3a0cc84a2933f2194e7ec0871584979071.

Environment:

    User Mode, UMDF

--*/

#include "Driver.h"
#include "PipeAwareAvcFrameConsumer.h"

#include <new>
#include <utility>

using namespace std;
using namespace OpenSidecar;
using namespace Microsoft::WRL;

#pragma region helpers

#if defined(OPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE)
static bool IsInvalidParameterStatus(NTSTATUS Status)
{
    // IddCx can surface STATUS_INVALID_PARAMETER as HRESULT_FROM_NT(...).
    // Preserve that distinction in the UMDF-host AddDevice result as well as
    // when a framework returns the raw NTSTATUS.
    return Status == STATUS_INVALID_PARAMETER ||
        Status == HRESULT_FROM_NT(STATUS_INVALID_PARAMETER);
}
#endif

// Logs the WUDFHost process handle count so repeated swap-chain teardown can be audited for leaks directly from the
// driver log, without an external sampler. The sync objects IddCx opens per swap chain live in this process.
static void LogHandleCount(_In_z_ const char* Event)
{
    DWORD Count = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &Count))
    {
        LOG_INFO(Event, "WUDFHost handle count = %lu", Count);
    }
}

static void FillSignalInfo(DISPLAYCONFIG_VIDEO_SIGNAL_INFO& Mode, const DisplayMode& Source, bool bMonitorMode)
{
    Mode.totalSize.cx = Mode.activeSize.cx = Source.Width;
    Mode.totalSize.cy = Mode.activeSize.cy = Source.Height;

    // See https://docs.microsoft.com/en-us/windows/win32/api/wingdi/ns-wingdi-displayconfig_video_signal_info
    Mode.AdditionalSignalInfo.vSyncFreqDivider = bMonitorMode ? 0 : 1;
    Mode.AdditionalSignalInfo.videoStandard = 255;

    Mode.vSyncFreq.Numerator = Source.RefreshNumerator;
    Mode.vSyncFreq.Denominator = Source.RefreshDenominator;
    Mode.hSyncFreq.Numerator = Source.RefreshNumerator * Source.Height;
    Mode.hSyncFreq.Denominator = Source.RefreshDenominator;

    Mode.scanLineOrdering = DISPLAYCONFIG_SCANLINE_ORDERING_PROGRESSIVE;

    Mode.pixelRate = ((UINT64)Source.RefreshNumerator * Source.Width * Source.Height) / Source.RefreshDenominator;
}

static IDDCX_MONITOR_MODE CreateIddCxMonitorMode(const DisplayMode& Source, IDDCX_MONITOR_MODE_ORIGIN Origin)
{
    IDDCX_MONITOR_MODE Mode = {};

    Mode.Size = sizeof(Mode);
    Mode.Origin = Origin;
    FillSignalInfo(Mode.MonitorVideoSignalInfo, Source, true);

    return Mode;
}

static IDDCX_TARGET_MODE CreateIddCxTargetMode(const DisplayMode& Source)
{
    IDDCX_TARGET_MODE Mode = {};

    Mode.Size = sizeof(Mode);
    FillSignalInfo(Mode.TargetVideoSignalInfo.targetVideoSignalInfo, Source, false);

    return Mode;
}

#if !defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
// Identifies the loaded binary in the log (Release builds have no __DATE__/__TIME__).
static void LogDriverImage()
{
    HMODULE Module = nullptr;
    wchar_t Path[MAX_PATH] = L"<unknown>";
    WIN32_FILE_ATTRIBUTE_DATA Attributes = {};
    SYSTEMTIME Written = {};

    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&LogDriverImage), &Module) &&
        GetModuleFileNameW(Module, Path, ARRAYSIZE(Path)) &&
        GetFileAttributesExW(Path, GetFileExInfoStandard, &Attributes))
    {
        FileTimeToSystemTime(&Attributes.ftLastWriteTime, &Written);
    }

    LOG_INFO("DriverEntry", "OpenSidecar Virtual Display driver starting: %ls (%lu bytes, written %04u-%02u-%02u %02u:%02u:%02u UTC)",
        Path, Attributes.nFileSizeLow, Written.wYear, Written.wMonth, Written.wDay, Written.wHour, Written.wMinute, Written.wSecond);
}
#endif

// Refresh rate in millihertz, for logging without floating point.
static UINT64 MilliHertz(const DISPLAYCONFIG_RATIONAL& Rate)
{
    return Rate.Denominator ? ((UINT64)Rate.Numerator * 1000) / Rate.Denominator : 0;
}

#pragma endregion

extern "C" DRIVER_INITIALIZE DriverEntry;

EVT_WDF_DRIVER_DEVICE_ADD OpenSidecarDeviceAdd;
EVT_WDF_DRIVER_UNLOAD OpenSidecarDriverUnload;
EVT_WDF_DEVICE_D0_ENTRY OpenSidecarDeviceD0Entry;
EVT_WDF_DEVICE_D0_EXIT OpenSidecarDeviceD0Exit;

EVT_IDD_CX_ADAPTER_INIT_FINISHED OpenSidecarAdapterInitFinished;
EVT_IDD_CX_ADAPTER_COMMIT_MODES OpenSidecarAdapterCommitModes;

EVT_IDD_CX_PARSE_MONITOR_DESCRIPTION OpenSidecarParseMonitorDescription;
EVT_IDD_CX_MONITOR_GET_DEFAULT_DESCRIPTION_MODES OpenSidecarMonitorGetDefaultModes;
EVT_IDD_CX_MONITOR_QUERY_TARGET_MODES OpenSidecarMonitorQueryModes;

EVT_IDD_CX_MONITOR_ASSIGN_SWAPCHAIN OpenSidecarMonitorAssignSwapChain;
EVT_IDD_CX_MONITOR_UNASSIGN_SWAPCHAIN OpenSidecarMonitorUnassignSwapChain;

struct IndirectDeviceContextWrapper
{
    IndirectDeviceContext* pContext;

    void Cleanup()
    {
        delete pContext;
        pContext = nullptr;
    }
};

struct IndirectMonitorContextWrapper
{
    IndirectMonitorContext* pContext;

    void Cleanup()
    {
        delete pContext;
        pContext = nullptr;
    }
};

// This macro creates the methods for accessing an IndirectDeviceContextWrapper as a context for a WDF object
WDF_DECLARE_CONTEXT_TYPE(IndirectDeviceContextWrapper);

WDF_DECLARE_CONTEXT_TYPE(IndirectMonitorContextWrapper);

extern "C" BOOL WINAPI DllMain(
    _In_ HINSTANCE hInstance,
    _In_ UINT dwReason,
    _In_opt_ LPVOID lpReserved)
{
    UNREFERENCED_PARAMETER(hInstance);
    UNREFERENCED_PARAMETER(lpReserved);

    if (dwReason == DLL_PROCESS_DETACH)
    {
        // Normally already done by OpenSidecarDriverUnload; this covers a host process that exits without unload.
        LogShutdown();
    }

    return TRUE;
}

_Use_decl_annotations_
extern "C" NTSTATUS DriverEntry(
    PDRIVER_OBJECT  pDriverObject,
    PUNICODE_STRING pRegistryPath
)
{
    LogInitialize();
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::DriverEntryEntered, STATUS_PENDING);
#endif
#if !defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogDriverImage();
#endif
    LogFlush();

    WDF_DRIVER_CONFIG Config;
    NTSTATUS Status;

    WDF_OBJECT_ATTRIBUTES Attributes;
    WDF_OBJECT_ATTRIBUTES_INIT(&Attributes);

    WDF_DRIVER_CONFIG_INIT(&Config,
        OpenSidecarDeviceAdd
    );
    Config.EvtDriverUnload = OpenSidecarDriverUnload;

    Status = WdfDriverCreate(pDriverObject, pRegistryPath, &Attributes, &Config, WDF_NO_HANDLE);
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::WdfDriverCreateResult, Status);
#endif
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("DriverEntry", "WdfDriverCreate failed 0x%08lX", Status);
        LogFlush();
        LogShutdown();
#if defined(OPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE)
        // Use parameter 4 as a diagnostic tag for DriverEntry's only
        // status-returning framework call. The tag distinguishes this path
        // from failures in the three AddDevice calls below.
        if (IsInvalidParameterStatus(Status)) return STATUS_INVALID_PARAMETER_4;
#endif
        return Status;
    }

    LOG_INFO("DriverEntry", "WdfDriverCreate succeeded 0x%08lX", Status);
    LogFlush();
    return Status;
}

_Use_decl_annotations_
void OpenSidecarDriverUnload(WDFDRIVER Driver)
{
    UNREFERENCED_PARAMETER(Driver);

    LOG_INFO("DriverUnload", "OpenSidecar Virtual Display driver shutting down");
    LogShutdown();
}

_Use_decl_annotations_
NTSTATUS OpenSidecarDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT pDeviceInit)
{
    NTSTATUS Status = STATUS_SUCCESS;
    WDF_PNPPOWER_EVENT_CALLBACKS PnpPowerCallbacks;

    UNREFERENCED_PARAMETER(Driver);

#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::DeviceAddEntered, STATUS_PENDING);
#endif

    LOG_INFO("DeviceAdd", "adding OpenSidecar adapter device");
    LogFlush();

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&PnpPowerCallbacks);
    PnpPowerCallbacks.EvtDeviceD0Entry = OpenSidecarDeviceD0Entry;
    PnpPowerCallbacks.EvtDeviceD0Exit = OpenSidecarDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(pDeviceInit, &PnpPowerCallbacks);

    IDD_CX_CLIENT_CONFIG IddConfig;
    IDD_CX_CLIENT_CONFIG_INIT(&IddConfig);

    IddConfig.EvtIddCxAdapterInitFinished = OpenSidecarAdapterInitFinished;

    IddConfig.EvtIddCxParseMonitorDescription = OpenSidecarParseMonitorDescription;
    IddConfig.EvtIddCxMonitorGetDefaultDescriptionModes = OpenSidecarMonitorGetDefaultModes;
    IddConfig.EvtIddCxMonitorQueryTargetModes = OpenSidecarMonitorQueryModes;
    IddConfig.EvtIddCxAdapterCommitModes = OpenSidecarAdapterCommitModes;
    IddConfig.EvtIddCxMonitorAssignSwapChain = OpenSidecarMonitorAssignSwapChain;
    IddConfig.EvtIddCxMonitorUnassignSwapChain = OpenSidecarMonitorUnassignSwapChain;

    LOG_INFO("DeviceAdd", "calling IddCxDeviceInitConfig");
    LogFlush();
    Status = IddCxDeviceInitConfig(pDeviceInit, &IddConfig);
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::IddCxDeviceInitConfigResult, Status);
#endif
    LOG_INFO("DeviceAdd", "IddCxDeviceInitConfig returned 0x%08lX", Status);
    LogFlush();
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("DeviceAdd", "IddCxDeviceInitConfig failed 0x%08lX", Status);
        LogFlush();
#if defined(OPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE)
        if (IsInvalidParameterStatus(Status)) return STATUS_INVALID_PARAMETER_1;
#endif
        return Status;
    }

    WDF_OBJECT_ATTRIBUTES Attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&Attr, IndirectDeviceContextWrapper);
    Attr.EvtCleanupCallback = [](WDFOBJECT Object)
    {
        LOG_INFO("DeviceCleanup", "adapter device object is being deleted");

        // Automatically cleanup the context when the WDF object is about to be deleted
        auto* pContext = WdfObjectGet_IndirectDeviceContextWrapper(Object);
        if (pContext)
        {
            pContext->Cleanup();
        }
    };

    WDFDEVICE Device = nullptr;
    LOG_INFO("DeviceAdd", "calling WdfDeviceCreate");
    LogFlush();
    Status = WdfDeviceCreate(&pDeviceInit, &Attr, &Device);
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::WdfDeviceCreateResult, Status);
#endif
    LOG_INFO("DeviceAdd", "WdfDeviceCreate returned 0x%08lX", Status);
    LogFlush();
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("DeviceAdd", "WdfDeviceCreate failed 0x%08lX", Status);
        LogFlush();
#if defined(OPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE)
        if (IsInvalidParameterStatus(Status)) return STATUS_INVALID_PARAMETER_2;
#endif
        return Status;
    }

    LOG_INFO("DeviceAdd", "calling IddCxDeviceInitialize");
    LogFlush();
    Status = IddCxDeviceInitialize(Device);
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::IddCxDeviceInitializeResult, Status);
#endif
    LOG_INFO("DeviceAdd", "IddCxDeviceInitialize returned 0x%08lX", Status);
    LogFlush();
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("DeviceAdd", "IddCxDeviceInitialize failed 0x%08lX", Status);
        LogFlush();
#if defined(OPENSIDECAR_DIAGNOSTIC_ADDDEVICE_STAGE)
        if (IsInvalidParameterStatus(Status)) return STATUS_INVALID_PARAMETER_3;
#endif
        return Status;
    }

    // Create a new device context object and attach it to the WDF device object
    auto* pContext = WdfObjectGet_IndirectDeviceContextWrapper(Device);
    pContext->pContext = new (nothrow) IndirectDeviceContext(Device);
    if (!pContext->pContext)
    {
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
        LogAddDeviceStage(AddDeviceStage::ContextAllocationResult, STATUS_NO_MEMORY);
#endif
        LOG_ERROR("DeviceAdd", "out of memory allocating the device context");
        return STATUS_NO_MEMORY;
    }

#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    LogAddDeviceStage(AddDeviceStage::ContextAllocationResult, STATUS_SUCCESS);
#endif

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarDeviceD0Entry(WDFDEVICE Device, WDF_POWER_DEVICE_STATE PreviousState)
{
    auto* pContext = WdfObjectGet_IndirectDeviceContextWrapper(Device);

    // The adapter is created once per device lifetime. The Microsoft sample re-initialized it on every D0 entry,
    // which also runs when resuming from sleep; IddCx keeps the adapter and monitor across power transitions.
    if (pContext->pContext->AdapterInitialized())
    {
        LOG_INFO("D0Entry", "power-up from D%d, adapter already initialized", (int)PreviousState - 1);
        return STATUS_SUCCESS;
    }

    LOG_INFO("D0Entry", "first power-up from D%d, initializing adapter", (int)PreviousState - 1);
    return pContext->pContext->InitAdapter();
}

_Use_decl_annotations_
NTSTATUS OpenSidecarDeviceD0Exit(WDFDEVICE Device, WDF_POWER_DEVICE_STATE TargetState)
{
    UNREFERENCED_PARAMETER(Device);

    LOG_INFO("D0Exit", "powering down to D%d", (int)TargetState - 1);
    return STATUS_SUCCESS;
}

#pragma region Direct3DDevice

Direct3DDevice::Direct3DDevice(LUID AdapterLuid) : AdapterLuid(AdapterLuid)
{
}

Direct3DDevice::~Direct3DDevice()
{
    // Explicit release order also makes remaining references visible during lifetime diagnostics.
    if (DeviceContext)
    {
        DeviceContext->ClearState();
        DeviceContext->Flush();
    }
    DeviceContext.Reset();
    ULONG RemainingReferences = 0;
    if (Device)
    {
        auto RawDevice = Device.Detach();
        RemainingReferences = RawDevice->Release();
    }
    Adapter.Reset();
    DxgiFactory.Reset();
    // COM's returned reference count is diagnostic evidence only, never a lifetime decision.
    LOG_INFO("D3DRelease", "device released, diagnostic remaining references=%lu", RemainingReferences);
}

HRESULT Direct3DDevice::Init()
{
    // The DXGI factory could be cached, but if a new render adapter appears on the system, a new factory needs to be
    // created. If caching is desired, check DxgiFactory->IsCurrent() each time and recreate the factory if !IsCurrent.
    HRESULT hr = CreateDXGIFactory2(0, IID_PPV_ARGS(&DxgiFactory));
    if (FAILED(hr))
    {
        LOG_ERROR("D3DInit", "CreateDXGIFactory2 failed 0x%08lX", hr);
        return hr;
    }

    // Find the specified render adapter
    hr = DxgiFactory->EnumAdapterByLuid(AdapterLuid, IID_PPV_ARGS(&Adapter));
    if (FAILED(hr))
    {
        LOG_ERROR("D3DInit", "EnumAdapterByLuid %08lX:%08lX failed 0x%08lX", AdapterLuid.HighPart, AdapterLuid.LowPart, hr);
        return hr;
    }

    // Create a D3D device using the render adapter. BGRA support is required by the WHQL test suite.
    hr = D3D11CreateDevice(Adapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0, D3D11_SDK_VERSION, &Device, nullptr, &DeviceContext);
    if (FAILED(hr))
    {
        // If creating the D3D device failed, it's possible the render GPU was lost (e.g. detachable GPU) or else the
        // system is in a transient state.
        LOG_ERROR("D3DInit", "D3D11CreateDevice failed 0x%08lX", hr);
        return hr;
    }

    DXGI_ADAPTER_DESC1 Desc = {};
    Adapter->GetDesc1(&Desc);
    LOG_INFO("D3DInit", "D3D11 device created on render adapter %08lX:%08lX \"%ls\" vendor=0x%04X device=0x%04X feature level 0x%X",
        AdapterLuid.HighPart, AdapterLuid.LowPart, Desc.Description, Desc.VendorId, Desc.DeviceId,
        (unsigned)Device->GetFeatureLevel());

    return S_OK;
}

#pragma endregion

#pragma region SwapChainProcessor

SwapChainProcessor::SwapChainProcessor(IDDCX_SWAPCHAIN hSwapChain, shared_ptr<Direct3DDevice> Device,
    shared_ptr<IFrameConsumer> Consumer, HANDLE NewFrameEvent)
    : m_hSwapChain(hSwapChain), m_Device(Device), m_Consumer(Consumer), m_hAvailableBufferEvent(NewFrameEvent)
{
    m_hTerminateEvent.Attach(CreateEvent(nullptr, FALSE, FALSE, nullptr));
    if (!m_hTerminateEvent.IsValid())
    {
        LOG_ERROR("SwapChainStart", "CreateEvent failed %lu", GetLastError());
        return;
    }

    // Immediately create and run the swap-chain processing thread, passing 'this' as the thread parameter
    m_hThread.Attach(CreateThread(nullptr, 0, RunThread, this, 0, nullptr));
    if (!m_hThread.IsValid())
    {
        LOG_ERROR("SwapChainStart", "CreateThread failed %lu", GetLastError());
    }
}

SwapChainProcessor::~SwapChainProcessor()
{
    if (m_hThread.IsValid())
    {
        // Alert the swap-chain processing thread to terminate and wait for it
        SetEvent(m_hTerminateEvent.Get());
        WaitForSingleObject(m_hThread.Get(), INFINITE);
    }
}

DWORD CALLBACK SwapChainProcessor::RunThread(LPVOID Argument)
{
    reinterpret_cast<SwapChainProcessor*>(Argument)->Run();
    return 0;
}

void SwapChainProcessor::Run()
{
    // For improved performance, make use of the Multimedia Class Scheduler Service, which will intelligently
    // prioritize this thread for improved throughput in high CPU-load scenarios.
    DWORD AvTask = 0;
    HANDLE AvTaskHandle = AvSetMmThreadCharacteristicsW(L"Distribution", &AvTask);

    m_Consumer->OnSwapChainStart(m_Device->Device.Get(), m_Device->AdapterLuid);

    RunCore();

    m_Consumer->OnSwapChainStop();

    // D3D11 destroys released objects lazily, on the next flush of the immediate context. This driver submits no
    // work of its own, so flush explicitly to free this swap chain's surfaces now rather than with the device.
    m_Device->DeviceContext->ClearState();
    m_Device->DeviceContext->Flush();

    // Always delete the swap-chain object when swap-chain processing loop terminates in order to kick the system to
    // provide a new swap-chain if necessary.
    WdfObjectDelete((WDFOBJECT)m_hSwapChain);
    m_hSwapChain = nullptr;

    if (AvTaskHandle)
    {
        AvRevertMmThreadCharacteristics(AvTaskHandle);
    }

    LOG_INFO("SwapChainStop", "swap-chain processing thread exited");
}

void SwapChainProcessor::RunCore()
{
    // Get the DXGI device interface
    ComPtr<IDXGIDevice> DxgiDevice;
    HRESULT hr = m_Device->Device.As(&DxgiDevice);
    if (FAILED(hr))
    {
        LOG_ERROR("SwapChainSetDevice", "query IDXGIDevice failed 0x%08lX", hr);
        return;
    }

    IDARG_IN_SWAPCHAINSETDEVICE SetDevice = {};
    SetDevice.pDevice = DxgiDevice.Get();

    hr = IddCxSwapChainSetDevice(m_hSwapChain, &SetDevice);
    if (hr == DXGI_ERROR_ACCESS_LOST)
    {
        // The OS already replaced this swap chain (common right after a mode commit); the device is fine.
        LOG_INFO("SwapChainSetDevice", "swap chain was abandoned before binding (DXGI_ERROR_ACCESS_LOST), waiting for the next one");
        return;
    }
    if (FAILED(hr))
    {
        // The OS assigns a new swap chain (with a new D3D device) after this one is deleted.
        LOG_ERROR("SwapChainSetDevice", "IddCxSwapChainSetDevice failed 0x%08lX", hr);
        return;
    }
    LOG_INFO("SwapChainSetDevice", "swap chain bound to D3D device, waiting for frames");

    // Acquire and release buffers in a loop
    for (;;)
    {
        // Ask for the next buffer from the producer
        IDARG_OUT_RELEASEANDACQUIREBUFFER Buffer = {};
        hr = IddCxSwapChainReleaseAndAcquireBuffer(m_hSwapChain, &Buffer);

        // AcquireBuffer immediately returns STATUS_PENDING if no buffer is yet available
        if (hr == E_PENDING)
        {
            // We must wait for a new buffer
            HANDLE WaitHandles [] =
            {
                m_hAvailableBufferEvent,
                m_hTerminateEvent.Get()
            };
            DWORD WaitResult = WaitForMultipleObjects(ARRAYSIZE(WaitHandles), WaitHandles, FALSE, 16);
            if (WaitResult == WAIT_OBJECT_0 || WaitResult == WAIT_TIMEOUT)
            {
                // We have a new buffer, so try the AcquireBuffer again
                continue;
            }
            else if (WaitResult == WAIT_OBJECT_0 + 1)
            {
                LOG_INFO("SwapChainStop", "termination requested");
                break;
            }
            else
            {
                // The wait was cancelled or something unexpected happened
                LOG_ERROR("SwapChainWait", "WaitForMultipleObjects returned %lu, error %lu", WaitResult, GetLastError());
                break;
            }
        }
        else if (SUCCEEDED(hr))
        {
            ProcessFrame(Buffer);

            // Indicate to OS that we have finished inital processing of the frame, it is a hint that
            // OS could start preparing another frame
            hr = IddCxSwapChainFinishedProcessingFrame(m_hSwapChain);
            if (FAILED(hr))
            {
                LOG_WARNING("SwapChainFinishFrame", "IddCxSwapChainFinishedProcessingFrame returned 0x%08lX, leaving loop", hr);
                break;
            }
        }
        else
        {
            // The swap-chain was likely abandoned (e.g. DXGI_ERROR_ACCESS_LOST), so exit the processing loop
            LOG_INFO("SwapChainAcquire", "IddCxSwapChainReleaseAndAcquireBuffer returned 0x%08lX, swap chain abandoned", hr);
            break;
        }
    }
}

void SwapChainProcessor::ProcessFrame(const IDARG_OUT_RELEASEANDACQUIREBUFFER& Buffer)
{
    // We have new frame to process, the surface has a reference on it that the driver has to release.
    // The surface stays owned by the driver until the next IddCxSwapChainReleaseAndAcquireBuffer call.
    ComPtr<IDXGIResource> AcquiredBuffer;
    AcquiredBuffer.Attach(Buffer.MetaData.pSurface);

    LARGE_INTEGER AcquireQpc;
    QueryPerformanceCounter(&AcquireQpc);

    ComPtr<ID3D11Texture2D> Texture;
    HRESULT hr = AcquiredBuffer.As(&Texture);
    if (FAILED(hr))
    {
        LOG_ERROR("FrameAcquire", "acquired surface is not an ID3D11Texture2D: 0x%08lX", hr);
        return;
    }

    D3D11_TEXTURE2D_DESC Desc = {};
    Texture->GetDesc(&Desc);

    FrameInfo Info = {};
    Info.PresentationFrameNumber = Buffer.MetaData.PresentationFrameNumber;
    Info.PresentDisplayQpcTime = Buffer.MetaData.PresentDisplayQPCTime;
    Info.AcquireQpcTime = (UINT64)AcquireQpc.QuadPart;
    Info.DirtyRectCount = Buffer.MetaData.DirtyRectCount;
    Info.MoveRegionCount = Buffer.MetaData.MoveRegionCount;
    Info.Width = Desc.Width;
    Info.Height = Desc.Height;
    Info.Format = Desc.Format;

    m_Consumer->OnFrame(Texture.Get(), Info);

    // Releasing our reference here; if the driver forgets it, the surfaces leak past the swap chain's lifetime.
}

#pragma endregion

#pragma region IndirectDeviceContext

IndirectDeviceContext::IndirectDeviceContext(_In_ WDFDEVICE WdfDevice) :
    m_WdfDevice(WdfDevice), m_Adapter(nullptr), m_Monitor(nullptr)
{
}

IndirectDeviceContext::~IndirectDeviceContext()
{
}

NTSTATUS IndirectDeviceContext::InitAdapter()
{
    IDDCX_ADAPTER_CAPS AdapterCaps = {};
    AdapterCaps.Size = sizeof(AdapterCaps);

    // One virtual monitor per adapter
    AdapterCaps.MaxMonitorsSupported = 1;
    AdapterCaps.EndPointDiagnostics.Size = sizeof(AdapterCaps.EndPointDiagnostics);
    AdapterCaps.EndPointDiagnostics.GammaSupport = IDDCX_FEATURE_IMPLEMENTATION_NONE;
    AdapterCaps.EndPointDiagnostics.TransmissionType = IDDCX_TRANSMISSION_TYPE_WIRED_OTHER;

    // Device strings for telemetry (required)
    AdapterCaps.EndPointDiagnostics.pEndPointFriendlyName = L"OpenSidecar Virtual Display";
    AdapterCaps.EndPointDiagnostics.pEndPointManufacturerName = L"OpenSidecar";
    AdapterCaps.EndPointDiagnostics.pEndPointModelName = L"OpenSidecar Virtual Display";

    IDDCX_ENDPOINT_VERSION Version = {};
    Version.Size = sizeof(Version);
    Version.MajorVer = 1;
    AdapterCaps.EndPointDiagnostics.pFirmwareVersion = &Version;
    AdapterCaps.EndPointDiagnostics.pHardwareVersion = &Version;

    // Initialize a WDF context that can store a pointer to the device context object. No cleanup callback: the
    // device object owns the context.
    WDF_OBJECT_ATTRIBUTES Attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&Attr, IndirectDeviceContextWrapper);

    IDARG_IN_ADAPTER_INIT AdapterInit = {};
    AdapterInit.WdfDevice = m_WdfDevice;
    AdapterInit.pCaps = &AdapterCaps;
    AdapterInit.ObjectAttributes = &Attr;

    // Start the initialization of the adapter, which will trigger the AdapterFinishInit callback later
    IDARG_OUT_ADAPTER_INIT AdapterInitOut;
    NTSTATUS Status = IddCxAdapterInitAsync(&AdapterInit, &AdapterInitOut);
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("AdapterInit", "IddCxAdapterInitAsync failed 0x%08lX", Status);
        return Status;
    }

    // Store a reference to the WDF adapter handle
    m_Adapter = AdapterInitOut.AdapterObject;

    // Store the device context object into the WDF object context
    auto* pContext = WdfObjectGet_IndirectDeviceContextWrapper(AdapterInitOut.AdapterObject);
    pContext->pContext = this;

    LOG_INFO("AdapterInit", "adapter creation started (IddCxAdapterInitAsync succeeded)");
    return STATUS_SUCCESS;
}

void IndirectDeviceContext::FinishInit()
{
    if (m_Monitor)
    {
        LOG_WARNING("MonitorCreate", "monitor already reported, not creating another");
        return;
    }

    WDF_OBJECT_ATTRIBUTES Attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&Attr, IndirectMonitorContextWrapper);
    Attr.EvtCleanupCallback = [](WDFOBJECT Object)
    {
        auto* pContext = WdfObjectGet_IndirectMonitorContextWrapper(Object);
        if (pContext)
        {
            pContext->Cleanup();
        }
    };

    // The virtual monitor is always connected, so it is reported as soon as the adapter is ready.
    IDDCX_MONITOR_INFO MonitorInfo = {};
    MonitorInfo.Size = sizeof(MonitorInfo);
    MonitorInfo.MonitorType = DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HDMI;
    MonitorInfo.ConnectorIndex = 0;

    MonitorInfo.MonitorDescription.Size = sizeof(MonitorInfo.MonitorDescription);
    MonitorInfo.MonitorDescription.Type = IDDCX_MONITOR_DESCRIPTION_TYPE_EDID;
    MonitorInfo.MonitorDescription.DataSize = sizeof(c_Edid);
    MonitorInfo.MonitorDescription.pData = const_cast<BYTE*>(c_Edid);

    MonitorInfo.MonitorContainerId = c_MonitorContainerId;

    IDARG_IN_MONITORCREATE MonitorCreate = {};
    MonitorCreate.ObjectAttributes = &Attr;
    MonitorCreate.pMonitorInfo = &MonitorInfo;

    // Create a monitor object with the specified monitor descriptor
    IDARG_OUT_MONITORCREATE MonitorCreateOut;
    NTSTATUS Status = IddCxMonitorCreate(m_Adapter, &MonitorCreate, &MonitorCreateOut);
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("MonitorCreate", "IddCxMonitorCreate failed 0x%08lX", Status);
        return;
    }

    // Create a new monitor context object and attach it to the Idd monitor object
    auto* pMonitorContextWrapper = WdfObjectGet_IndirectMonitorContextWrapper(MonitorCreateOut.MonitorObject);
    pMonitorContextWrapper->pContext = new (nothrow) IndirectMonitorContext(MonitorCreateOut.MonitorObject);
    if (!pMonitorContextWrapper->pContext)
    {
        LOG_ERROR("MonitorCreate", "out of memory allocating the monitor context");
        WdfObjectDelete(MonitorCreateOut.MonitorObject);
        return;
    }
    LOG_INFO("MonitorCreate", "monitor object created, EDID name \"OpenSidecar\" serial OSC0001");

    // Tell the OS that the monitor has been plugged in
    IDARG_OUT_MONITORARRIVAL ArrivalOut;
    Status = IddCxMonitorArrival(MonitorCreateOut.MonitorObject, &ArrivalOut);
    if (!NT_SUCCESS(Status))
    {
        LOG_ERROR("MonitorArrival", "IddCxMonitorArrival failed 0x%08lX", Status);
        WdfObjectDelete(MonitorCreateOut.MonitorObject);
        return;
    }

    m_Monitor = MonitorCreateOut.MonitorObject;
    LOG_INFO("MonitorArrival", "monitor arrival reported, OS adapter LUID %08lX:%08lX target id %u",
        ArrivalOut.OsAdapterLuid.HighPart, ArrivalOut.OsAdapterLuid.LowPart, ArrivalOut.OsTargetId);
}

IndirectMonitorContext::IndirectMonitorContext(_In_ IDDCX_MONITOR Monitor) :
    m_Monitor(Monitor)
{
}

IndirectMonitorContext::~IndirectMonitorContext()
{
    m_ProcessingThread.reset();
    LOG_INFO("MonitorDeparture", "monitor object destroyed (adapter stopping or device removed)");
}

void IndirectMonitorContext::AssignSwapChain(IDDCX_SWAPCHAIN SwapChain, LUID RenderAdapter, HANDLE NewFrameEvent)
{
    // Tear down the previous swap chain's processor first. Its destructor joins the processing thread and releases
    // the only reference to that swap chain's D3D device, so the device (and the sync objects IddCx opened on it) is
    // destroyed here, before the new one is created, rather than lingering until the next assignment.
    m_ProcessingThread.reset();
    LogHandleCount("SwapChainAssign");

    LOG_INFO("SwapChainAssign", "new swap chain on render adapter %08lX:%08lX", RenderAdapter.HighPart, RenderAdapter.LowPart);

    // A fresh D3D device per swap chain, as in the Microsoft sample. The device is owned solely by the processor
    // below, never retained by the monitor context, so its lifetime is exactly the swap chain's.
    auto Device = make_shared<Direct3DDevice>(RenderAdapter);
    HRESULT hr = Device->Init();
    if (FAILED(hr))
    {
        // It's important to delete the swap-chain if D3D initialization fails, so that the OS knows to generate a
        // new swap-chain and try again.
        LOG_ERROR("SwapChainAssign", "D3D init failed 0x%08lX, deleting swap chain so the OS retries", hr);
        WdfObjectDelete(SwapChain);
        return;
    }

    try
    {
        auto client = make_shared<AvcAccessUnitNamedPipeClient>();
        m_Consumer = make_shared<PipeAwareAvcFrameConsumer>(std::move(client));
    }
    catch (...)
    {
        LOG_WARNING("AvcIpcConnect", "could not allocate the AVC pipe consumer; using diagnostics");
        m_Consumer = make_shared<DiagnosticFrameConsumer>();
    }

    m_ProcessingThread.reset(new (nothrow) SwapChainProcessor(SwapChain, Device, m_Consumer, NewFrameEvent));
    if (!m_ProcessingThread || !m_ProcessingThread->Started())
    {
        LOG_ERROR("SwapChainAssign", "could not start the swap-chain processing thread, deleting swap chain");
        m_ProcessingThread.reset();
        WdfObjectDelete(SwapChain);
    }
}

void IndirectMonitorContext::UnassignSwapChain()
{
    LOG_INFO("SwapChainUnassign", "swap chain unassigned, stopping frame processing");

    // Stop processing the last swap-chain. This joins the thread and destroys that swap chain's D3D device, so its
    // sync objects are released now. The post-teardown handle count should return toward the pre-assign baseline.
    m_ProcessingThread.reset();
    LogHandleCount("SwapChainUnassign");
}

#pragma endregion

#pragma region DDI Callbacks

_Use_decl_annotations_
NTSTATUS OpenSidecarAdapterInitFinished(IDDCX_ADAPTER AdapterObject, const IDARG_IN_ADAPTER_INIT_FINISHED* pInArgs)
{
    // This is called when the OS has finished setting up the adapter for use by the IddCx driver. It's now possible
    // to report attached monitors.

    if (!NT_SUCCESS(pInArgs->AdapterInitStatus))
    {
        LOG_ERROR("AdapterInitFinished", "adapter initialization failed 0x%08lX", pInArgs->AdapterInitStatus);
        return STATUS_SUCCESS;
    }

    LOG_INFO("AdapterInitFinished", "adapter ready, reporting monitor");

    auto* pDeviceContextWrapper = WdfObjectGet_IndirectDeviceContextWrapper(AdapterObject);
    pDeviceContextWrapper->pContext->FinishInit();

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarAdapterCommitModes(IDDCX_ADAPTER AdapterObject, const IDARG_IN_COMMITMODES* pInArgs)
{
    UNREFERENCED_PARAMETER(AdapterObject);

    // The swap chain is handled by IddCx; there is no hardware to reprogram, so this only records the selection.
    if (pInArgs->PathCount == 0)
    {
        LOG_INFO("CommitModes", "no paths: virtual display is disconnected from the desktop");
    }

    for (UINT i = 0; i < pInArgs->PathCount; i++)
    {
        const IDDCX_PATH& Path = pInArgs->pPaths[i];
        const DISPLAYCONFIG_VIDEO_SIGNAL_INFO& Signal = Path.TargetVideoSignalInfo;
        const bool Active = (Path.Flags & IDDCX_PATH_FLAGS_ACTIVE) != 0;
        const bool Changed = (Path.Flags & IDDCX_PATH_FLAGS_CHANGED) != 0;

        if (Active)
        {
            const UINT64 RefreshMilliHz = MilliHertz(Signal.vSyncFreq);
            const unsigned long long RefreshHz =
                static_cast<unsigned long long>(RefreshMilliHz / 1000u);
            const unsigned long long RefreshFractionMilliHz =
                static_cast<unsigned long long>(RefreshMilliHz % 1000u);
            LOG_INFO("CommitModes", "path %u active%s: %ux%u @ %llu.%03llu Hz, desktop update divider %u",
                i, Changed ? " (changed)" : "",
                static_cast<unsigned>(Signal.activeSize.cx),
                static_cast<unsigned>(Signal.activeSize.cy),
                RefreshHz, RefreshFractionMilliHz,
                (unsigned)Signal.AdditionalSignalInfo.vSyncFreqDivider);
        }
        else
        {
            LOG_INFO("CommitModes", "path %u inactive%s", i, Changed ? " (changed)" : "");
        }
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarParseMonitorDescription(const IDARG_IN_PARSEMONITORDESCRIPTION* pInArgs, IDARG_OUT_PARSEMONITORDESCRIPTION* pOutArgs)
{
    // We only ever report our own EDID, so its modes are the mode table.
    pOutArgs->MonitorModeBufferOutputCount = c_DisplayModeCount;

    if (pInArgs->MonitorModeBufferInputCount < c_DisplayModeCount)
    {
        // Return success if there was no buffer, since the caller was only asking for a count of modes
        return (pInArgs->MonitorModeBufferInputCount > 0) ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
    }

    if (pInArgs->MonitorDescription.DataSize != sizeof(c_Edid) ||
        memcmp(pInArgs->MonitorDescription.pData, c_Edid, sizeof(c_Edid)) != 0)
    {
        LOG_ERROR("ParseMonitorDescription", "unexpected monitor description (%u bytes)", pInArgs->MonitorDescription.DataSize);
        return STATUS_INVALID_PARAMETER;
    }

    for (UINT ModeIndex = 0; ModeIndex < c_DisplayModeCount; ModeIndex++)
    {
        pInArgs->pMonitorModes[ModeIndex] = CreateIddCxMonitorMode(c_DisplayModes[ModeIndex], IDDCX_MONITOR_MODE_ORIGIN_MONITORDESCRIPTOR);
    }
    pOutArgs->PreferredMonitorModeIdx = c_PreferredModeIndex;

    LOG_INFO("ParseMonitorDescription", "reported %u monitor modes, preferred %ux%u", c_DisplayModeCount,
        c_DisplayModes[c_PreferredModeIndex].Width, c_DisplayModes[c_PreferredModeIndex].Height);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarMonitorGetDefaultModes(IDDCX_MONITOR MonitorObject, const IDARG_IN_GETDEFAULTDESCRIPTIONMODES* pInArgs, IDARG_OUT_GETDEFAULTDESCRIPTIONMODES* pOutArgs)
{
    UNREFERENCED_PARAMETER(MonitorObject);

    // Only called for monitors without a description. Ours has an EDID, but answer consistently anyway.
    pOutArgs->DefaultMonitorModeBufferOutputCount = c_DisplayModeCount;

    if (pInArgs->DefaultMonitorModeBufferInputCount == 0)
    {
        return STATUS_SUCCESS;
    }
    if (pInArgs->DefaultMonitorModeBufferInputCount < c_DisplayModeCount)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    for (UINT ModeIndex = 0; ModeIndex < c_DisplayModeCount; ModeIndex++)
    {
        pInArgs->pDefaultMonitorModes[ModeIndex] = CreateIddCxMonitorMode(c_DisplayModes[ModeIndex], IDDCX_MONITOR_MODE_ORIGIN_DRIVER);
    }
    pOutArgs->PreferredMonitorModeIdx = c_PreferredModeIndex;

    LOG_INFO("GetDefaultModes", "reported %u default monitor modes", c_DisplayModeCount);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarMonitorQueryModes(IDDCX_MONITOR MonitorObject, const IDARG_IN_QUERYTARGETMODES* pInArgs, IDARG_OUT_QUERYTARGETMODES* pOutArgs)
{
    UNREFERENCED_PARAMETER(MonitorObject);

    // Target modes are what the frame path can process. They are the same table as the monitor modes, so the OS
    // offers exactly the modes in MonitorDescription.h.
    pOutArgs->TargetModeBufferOutputCount = c_DisplayModeCount;

    if (pInArgs->TargetModeBufferInputCount >= c_DisplayModeCount)
    {
        for (UINT ModeIndex = 0; ModeIndex < c_DisplayModeCount; ModeIndex++)
        {
            pInArgs->pTargetModes[ModeIndex] = CreateIddCxTargetMode(c_DisplayModes[ModeIndex]);
        }
        LOG_VERBOSE("QueryTargetModes", "reported %u target modes", c_DisplayModeCount);
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarMonitorAssignSwapChain(IDDCX_MONITOR MonitorObject, const IDARG_IN_SETSWAPCHAIN* pInArgs)
{
    auto* pMonitorContextWrapper = WdfObjectGet_IndirectMonitorContextWrapper(MonitorObject);
    pMonitorContextWrapper->pContext->AssignSwapChain(pInArgs->hSwapChain, pInArgs->RenderAdapterLuid, pInArgs->hNextSurfaceAvailable);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS OpenSidecarMonitorUnassignSwapChain(IDDCX_MONITOR MonitorObject)
{
    auto* pMonitorContextWrapper = WdfObjectGet_IndirectMonitorContextWrapper(MonitorObject);
    pMonitorContextWrapper->pContext->UnassignSwapChain();
    return STATUS_SUCCESS;
}

#pragma endregion
