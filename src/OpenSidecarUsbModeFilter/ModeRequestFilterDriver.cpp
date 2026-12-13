#include <ntddk.h>
#include <wdf.h>
#include <bcrypt.h>
#include <TraceLoggingProvider.h>
extern "C" {
#include <usb.h>
#include <usbdlib.h>
}
#include <wdfusb.h>
#ifdef OPENSIDECAR_MODE_FILTER_PARENT
#include "ParentHardwareId.h"
#endif

#define OPENSIDECAR_MODE_FILTER_KERNEL
#include "ModeRequestFilterProtocol.h"
#undef OPENSIDECAR_MODE_FILTER_KERNEL

TRACELOGGING_DEFINE_PROVIDER(
    g_hOpenSidecarModeFilterProvider,
    "OpenSidecarUsbModeFilter",
    (0x4b2aa538, 0xb954, 0x44b1, 0x86, 0xfc, 0x67, 0xbb, 0xb5, 0x6a, 0xf4, 0x13));

namespace
{
enum class DriverStartStage : ULONG
{
    DriverCreate = 1,
    ReadyDevicesLockCreate,
    ControlDeviceLockCreate,
    InvalidDeviceInit,
    HardwareIdQueryOrValidation,
    RandomTokenGeneration,
    FilterDeviceCreate,
    ControlDeviceInitAllocate,
    ControlDeviceNameAssign,
    ControlDeviceCreate,
    ControlDeviceSymbolicLink,
    ControlDeviceQueueCreate,
    ControlDeviceReady,
    DeviceAddComplete,
    DriverUnload,
    // Append only: existing numeric stage IDs are part of the trace contract.
    PrepareHardwareEnter = 16,
    PrepareHardwareStateCheck,
    UsbTargetCreate,
    UsbDescriptorValidation,
    PrepareHardwareComplete,
    D0EntryEnter,
    D0EntrySuppressed,
    D0EntryComplete,
};

volatile LONG g_traceProviderRegistered = FALSE;

void WriteStartTrace(DriverStartStage stage, NTSTATUS status)
{
    if (InterlockedCompareExchange(&g_traceProviderRegistered, FALSE, FALSE))
    {
        TraceLoggingWrite(
            g_hOpenSidecarModeFilterProvider,
            "DriverStartStage",
            TraceLoggingUInt32(static_cast<ULONG>(stage), "Stage"),
            TraceLoggingUInt32(static_cast<ULONG>(status), "Status"));
    }
}

void UnregisterStartTraceProvider()
{
    if (InterlockedExchange(&g_traceProviderRegistered, FALSE))
        TraceLoggingUnregister(g_hOpenSidecarModeFilterProvider);
}

constexpr ULONG ModeReplyLength = 4;
constexpr ULONG SetModeReplyLength = 1;
constexpr ULONG HardwareIdBufferBytes = 1024;
const LONGLONG ControlTransferTimeout = WDF_REL_TIMEOUT_IN_SEC(5);

enum class DevicePhase : LONG
{
    Starting = 0,
    Ready,
    AwaitingEnumeration,
    Removed,
};

struct DeviceContext
{
    WDFDRIVER Driver;
    WDFDEVICE Device;
    WDFUSBDEVICE UsbDevice;
    LIST_ENTRY ReadyLink;
    DevicePhase Phase;
    BOOLEAN RegisteredReady;
    BOOLEAN HardwareReady;
    BOOLEAN ModeRequestAttempted;
    UCHAR AttachmentToken[OPENSIDECAR_MODE_FILTER_ATTACHMENT_TOKEN_BYTES];
    ULONG ActiveOperationCount;
    KEVENT NoActiveOperations;
};

struct DriverContext
{
    WDFWAITLOCK ReadyDevicesLock;
    WDFWAITLOCK ControlDeviceLock;
    LIST_ENTRY ReadyDevices;
    WDFDEVICE ControlDevice;
    ULONG FilterDeviceCount;
};

struct ControlDeviceContext
{
    WDFDRIVER Driver;
};

NTSTATUS ValidateTargetInterfaceHardwareId(PWDFDEVICE_INIT deviceInit)
{
    if (!deviceInit)
        return STATUS_INVALID_PARAMETER;

    WCHAR hardwareIds[HardwareIdBufferBytes / sizeof(WCHAR)]{};
    ULONG resultLength = 0;
    const auto queryStatus = WdfFdoInitQueryProperty(
        deviceInit,
        DevicePropertyHardwareID,
        sizeof(hardwareIds),
        hardwareIds,
        &resultLength);
    if (!NT_SUCCESS(queryStatus))
        return queryStatus;
    if (resultLength < 2 * sizeof(WCHAR) ||
        resultLength > sizeof(hardwareIds) ||
        (resultLength % sizeof(WCHAR)) != 0)
        return STATUS_DEVICE_CONFIGURATION_ERROR;

#ifdef OPENSIDECAR_MODE_FILTER_PARENT
    // Separate parent Extension INF: never accept an MI_nn function here.
    return OpenSidecar::UsbModeFilter::IsExactParentMultiSz(
        hardwareIds, resultLength / sizeof(WCHAR))
        ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
#else
    UNICODE_STRING expectedPrefix{};
    RtlInitUnicodeString(&expectedPrefix,
        L"USB\\VID_05AC&PID_12AB&MI_00");
    const ULONG prefixChars = expectedPrefix.Length / sizeof(WCHAR);
    const ULONG characterCount = resultLength / sizeof(WCHAR);
    ULONG offset = 0;
    bool anyId = false;
    bool matched = false;
    while (offset < characterCount)
    {
        if (hardwareIds[offset] == L'\0')
        {
            if (!anyId)
                return STATUS_DEVICE_CONFIGURATION_ERROR;
            for (ULONG tail = offset; tail < characterCount; ++tail)
            {
                if (hardwareIds[tail] != L'\0')
                    return STATUS_DEVICE_CONFIGURATION_ERROR;
            }
            return matched ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
        }

        const ULONG start = offset;
        while (offset < characterCount && hardwareIds[offset] != L'\0')
            ++offset;
        if (offset == characterCount)
            return STATUS_DEVICE_CONFIGURATION_ERROR;

        const ULONG idChars = offset - start;
        anyId = true;
        if (idChars >= prefixChars)
        {
            UNICODE_STRING candidatePrefix{};
            candidatePrefix.Buffer = hardwareIds + start;
            candidatePrefix.Length = expectedPrefix.Length;
            candidatePrefix.MaximumLength = expectedPrefix.Length;
            if (RtlEqualUnicodeString(&candidatePrefix, &expectedPrefix, TRUE) &&
                (idChars == prefixChars || hardwareIds[start + prefixChars] == L'&'))
                matched = true;
        }
        ++offset;
    }
    return STATUS_DEVICE_CONFIGURATION_ERROR;
#endif
}

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DeviceContext, GetDeviceContext)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DriverContext, GetDriverContext)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(ControlDeviceContext, GetControlDeviceContext)

void RemoveFromReadyListLocked(DeviceContext* context)
{
    if (context->RegisteredReady)
    {
        RemoveEntryList(&context->ReadyLink);
        InitializeListHead(&context->ReadyLink);
        context->RegisteredReady = FALSE;
    }
}

void RemoveFromReadyList(DeviceContext* context)
{
    auto* driverContext = GetDriverContext(context->Driver);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    RemoveFromReadyListLocked(context);
    context->HardwareReady = FALSE;
    if (context->Phase != DevicePhase::Removed)
        context->Phase = context->ModeRequestAttempted
            ? DevicePhase::AwaitingEnumeration
            : DevicePhase::Starting;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);

    KeWaitForSingleObject(
        &context->NoActiveOperations,
        Executive,
        KernelMode,
        FALSE,
        nullptr);
}

NTSTATUS FindAndReferenceSingleReadyDevice(
    WDFDRIVER driver,
    WDFDEVICE* device,
    WDFUSBDEVICE* usbDevice,
    DeviceContext** context)
{
    *device = nullptr;
    *usbDevice = nullptr;
    *context = nullptr;

    auto* driverContext = GetDriverContext(driver);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);

    auto* head = &driverContext->ReadyDevices;
    if (IsListEmpty(head))
    {
        WdfWaitLockRelease(driverContext->ReadyDevicesLock);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    auto* first = head->Flink;
    if (first->Flink != head)
    {
        WdfWaitLockRelease(driverContext->ReadyDevicesLock);
        return STATUS_DEVICE_BUSY;
    }

    auto* selected = CONTAINING_RECORD(first, DeviceContext, ReadyLink);
    if (driverContext->FilterDeviceCount != 1)
    {
        WdfWaitLockRelease(driverContext->ReadyDevicesLock);
        return STATUS_DEVICE_BUSY;
    }
    if (!selected->RegisteredReady || !selected->HardwareReady ||
        selected->Phase != DevicePhase::Ready || !selected->UsbDevice)
    {
        WdfWaitLockRelease(driverContext->ReadyDevicesLock);
        return STATUS_DEVICE_NOT_READY;
    }

    WdfObjectReference(selected->Device);
    WdfObjectReference(selected->UsbDevice);
    if (selected->ActiveOperationCount == 0)
        KeResetEvent(&selected->NoActiveOperations);
    ++selected->ActiveOperationCount;
    *device = selected->Device;
    *usbDevice = selected->UsbDevice;
    *context = selected;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);
    return STATUS_SUCCESS;
}

NTSTATUS SendVendorDeviceIn(
    WDFUSBDEVICE usbDevice,
    UCHAR request,
    USHORT index,
    UCHAR* buffer,
    ULONG length,
    PULONG transferred)
{
    if (!usbDevice || !buffer || !length || !transferred)
        return STATUS_INVALID_PARAMETER;

    *transferred = 0;
    WDF_USB_CONTROL_SETUP_PACKET setup{};
    WDF_USB_CONTROL_SETUP_PACKET_INIT_VENDOR(
        &setup,
        BmRequestDeviceToHost,
        BmRequestToDevice,
        request,
        0,
        index);

    WDF_MEMORY_DESCRIPTOR memory;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&memory, buffer, length);

    WDF_REQUEST_SEND_OPTIONS options;
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, ControlTransferTimeout);

    return WdfUsbTargetDeviceSendControlTransferSynchronously(
        usbDevice,
        WDF_NO_HANDLE,
        &options,
        &setup,
        &memory,
        transferred);
}

void ReleaseReferencedOperation(
    WDFDRIVER driver,
    WDFDEVICE device,
    WDFUSBDEVICE usbDevice,
    DeviceContext* context)
{
    WdfObjectDereference(usbDevice);

    auto* driverContext = GetDriverContext(driver);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    if (context->ActiveOperationCount != 0)
    {
        --context->ActiveOperationCount;
        if (context->ActiveOperationCount == 0)
            KeSetEvent(&context->NoActiveOperations, IO_NO_INCREMENT, FALSE);
    }
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);

    WdfObjectDereference(device);
}

NTSTATUS PrepareHardware(WDFDEVICE device, WDFCMRESLIST, WDFCMRESLIST)
{
    WriteStartTrace(DriverStartStage::PrepareHardwareEnter, STATUS_SUCCESS);
    auto* context = GetDeviceContext(device);
    auto* driverContext = GetDriverContext(context->Driver);

    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    const bool removed = context->Phase == DevicePhase::Removed;
    const bool attempted = context->ModeRequestAttempted;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);
    if (removed)
    {
        WriteStartTrace(DriverStartStage::PrepareHardwareStateCheck, STATUS_DEVICE_REMOVED);
        return STATUS_DEVICE_REMOVED;
    }
    if (attempted)
    {
        WriteStartTrace(DriverStartStage::PrepareHardwareStateCheck, STATUS_DEVICE_NOT_READY);
        return STATUS_DEVICE_NOT_READY;
    }

    if (!context->UsbDevice)
    {
        WDF_USB_DEVICE_CREATE_CONFIG createConfig;
        WDF_USB_DEVICE_CREATE_CONFIG_INIT(
            &createConfig,
            USBD_CLIENT_CONTRACT_VERSION_602);
        const auto createStatus = WdfUsbTargetDeviceCreateWithParameters(
            device,
            &createConfig,
            WDF_NO_OBJECT_ATTRIBUTES,
            &context->UsbDevice);
        WriteStartTrace(DriverStartStage::UsbTargetCreate, createStatus);
        if (!NT_SUCCESS(createStatus))
            return createStatus;
    }

    // Microsoft documents this target creation as opening the USB device for
    // I/O; framework initialization may also retrieve standard descriptors.
    // This is not a bus-idle attachment. Do not select a function
    // configuration or create interface/pipe handles: USBCCGP/WPD own that
    // state. On the MI_00 variant this call measured STATUS_NOT_SUPPORTED
    // (the UMDF reflector below cannot accept internal URB IOCTLs). The
    // parent variant sits above the USBCCGP FDO instead; its forwarding of
    // these requests is not yet validated on live hardware. A parent start
    // failure disables the whole composite device, not only MI_00.
    USB_DEVICE_DESCRIPTOR descriptor{};
    WdfUsbTargetDeviceGetDeviceDescriptor(context->UsbDevice, &descriptor);
    if (descriptor.idVendor != 0x05ac || descriptor.idProduct != 0x12ab)
    {
        WdfObjectDelete(context->UsbDevice);
        context->UsbDevice = nullptr;
        WriteStartTrace(DriverStartStage::UsbDescriptorValidation, STATUS_DEVICE_CONFIGURATION_ERROR);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }

    WriteStartTrace(DriverStartStage::PrepareHardwareComplete, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

NTSTATUS ReleaseHardware(WDFDEVICE device, WDFCMRESLIST)
{
    auto* context = GetDeviceContext(device);
    RemoveFromReadyList(context);
    // The USB target is created for this prepared-hardware lifetime. Drain
    // synchronous control operations above before deleting it so a later
    // PrepareHardware cannot reuse a target associated with released
    // resources.
    if (context->UsbDevice)
    {
        const WDFUSBDEVICE usbDevice = context->UsbDevice;
        context->UsbDevice = nullptr;
        WdfObjectDelete(usbDevice);
    }
    return STATUS_SUCCESS;
}

NTSTATUS D0Entry(WDFDEVICE device, WDF_POWER_DEVICE_STATE)
{
    WriteStartTrace(DriverStartStage::D0EntryEnter, STATUS_SUCCESS);
    auto* context = GetDeviceContext(device);
    auto* driverContext = GetDriverContext(context->Driver);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);

    if (context->Phase == DevicePhase::Removed || context->ModeRequestAttempted)
    {
        context->HardwareReady = FALSE;
        context->Phase = context->ModeRequestAttempted
            ? DevicePhase::AwaitingEnumeration
            : DevicePhase::Removed;
        WdfWaitLockRelease(driverContext->ReadyDevicesLock);
        WriteStartTrace(DriverStartStage::D0EntrySuppressed, STATUS_SUCCESS);
        return STATUS_SUCCESS;
    }

    context->HardwareReady = context->UsbDevice != nullptr;
    if (context->HardwareReady)
    {
        context->Phase = DevicePhase::Ready;
        if (!context->RegisteredReady)
        {
            InsertTailList(&driverContext->ReadyDevices, &context->ReadyLink);
            context->RegisteredReady = TRUE;
        }
    }
    const auto status = context->HardwareReady ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);
    WriteStartTrace(DriverStartStage::D0EntryComplete, status);
    return status;
}

NTSTATUS D0Exit(WDFDEVICE device, WDF_POWER_DEVICE_STATE)
{
    RemoveFromReadyList(GetDeviceContext(device));
    return STATUS_SUCCESS;
}

VOID SurpriseRemoval(WDFDEVICE device)
{
    auto* context = GetDeviceContext(device);
    auto* driverContext = GetDriverContext(context->Driver);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    RemoveFromReadyListLocked(context);
    context->HardwareReady = FALSE;
    context->Phase = DevicePhase::Removed;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);
}

VOID DeviceCleanup(WDFOBJECT object)
{
    auto device = static_cast<WDFDEVICE>(object);
    auto* context = GetDeviceContext(device);
    auto* driverContext = GetDriverContext(context->Driver);
    WDFDEVICE controlDevice = nullptr;

    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    RemoveFromReadyListLocked(context);
    context->HardwareReady = FALSE;
    context->Phase = DevicePhase::Removed;
    if (driverContext->FilterDeviceCount != 0)
        --driverContext->FilterDeviceCount;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);

    KeWaitForSingleObject(
        &context->NoActiveOperations,
        Executive,
        KernelMode,
        FALSE,
        nullptr);

    // The token identifies this WDF device instance, not one D0 or hardware-
    // resource lifetime. Preserve it through D0Exit/ReleaseHardware so a
    // later D0Entry can expose the same valid attachment token. Erase it only
    // once the device object is permanently cleaning up.
    RtlSecureZeroMemory(context->AttachmentToken,
        sizeof(context->AttachmentToken));

    // Serialize the last-instance deletion with a new DeviceAdd. A fast
    // mode-switch re-enumeration can otherwise see ControlDevice cleared while
    // the old global DOS link still exists and fail to create its replacement.
    WdfWaitLockAcquire(driverContext->ControlDeviceLock, nullptr);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    if (driverContext->FilterDeviceCount == 0 && driverContext->ControlDevice)
    {
        controlDevice = driverContext->ControlDevice;
        driverContext->ControlDevice = nullptr;
    }
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);
    if (controlDevice)
        WdfObjectDelete(controlDevice);
    WdfWaitLockRelease(driverContext->ControlDeviceLock);
}

void CompleteOperation(
    WDFREQUEST request,
    OpenSidecarModeFilterReply* reply,
    NTSTATUS operationStatus)
{
    reply->OperationStatus = operationStatus;
    WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*reply));
}

VOID IoDeviceControl(
    WDFQUEUE queue,
    WDFREQUEST request,
    size_t outputLength,
    size_t inputLength,
    ULONG controlCode)
{
    auto* controlDevice = WdfIoQueueGetDevice(queue);
    auto* controlContext = GetControlDeviceContext(controlDevice);
    OpenSidecarModeFilterSetMode3Input setInput{};
    struct InputWiper final
    {
        OpenSidecarModeFilterSetMode3Input& Value;
        ~InputWiper() { RtlSecureZeroMemory(&Value, sizeof(Value)); }
    } inputWiper{ setInput };

    if (controlCode == IOCTL_OPENSIDECAR_MODE_FILTER_GET_MODE)
    {
        if (inputLength != 0)
        {
            WdfRequestComplete(request, STATUS_INVALID_BUFFER_SIZE);
            return;
        }
    }
    else if (controlCode == IOCTL_OPENSIDECAR_MODE_FILTER_SET_MODE3)
    {
        if (inputLength != sizeof(setInput))
        {
            WdfRequestComplete(request, STATUS_INVALID_BUFFER_SIZE);
            return;
        }
        OpenSidecarModeFilterSetMode3Input* input = nullptr;
        auto inputStatus = WdfRequestRetrieveInputBuffer(
            request, sizeof(setInput), reinterpret_cast<void**>(&input), nullptr);
        if (!NT_SUCCESS(inputStatus))
        {
            WdfRequestComplete(request, inputStatus);
            return;
        }
        RtlCopyMemory(&setInput, input, sizeof(setInput));
    }
    else
    {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }

    if (outputLength < sizeof(OpenSidecarModeFilterReply))
    {
        WdfRequestComplete(request, STATUS_BUFFER_TOO_SMALL);
        return;
    }

    OpenSidecarModeFilterReply* reply = nullptr;
    auto status = WdfRequestRetrieveOutputBuffer(
        request,
        sizeof(OpenSidecarModeFilterReply),
        reinterpret_cast<void**>(&reply),
        nullptr);
    if (!NT_SUCCESS(status))
    {
        WdfRequestComplete(request, status);
        return;
    }
    RtlZeroMemory(reply, sizeof(*reply));
    reply->Size = sizeof(*reply);
    reply->Version = OPENSIDECAR_MODE_FILTER_REPLY_VERSION;
    reply->Operation = controlCode == IOCTL_OPENSIDECAR_MODE_FILTER_GET_MODE
        ? static_cast<ULONG>(OpenSidecarModeFilterOperation::GetMode)
        : static_cast<ULONG>(OpenSidecarModeFilterOperation::SetMode3);

    WDFDEVICE device = nullptr;
    WDFUSBDEVICE usbDevice = nullptr;
    DeviceContext* context = nullptr;
    status = FindAndReferenceSingleReadyDevice(
        controlContext->Driver, &device, &usbDevice, &context);
    if (!NT_SUCCESS(status))
    {
        CompleteOperation(request, reply, status);
        return;
    }

    ULONG transferred = 0;
    if (controlCode == IOCTL_OPENSIDECAR_MODE_FILTER_GET_MODE)
    {
        RtlCopyMemory(reply->AttachmentToken, context->AttachmentToken,
            sizeof(reply->AttachmentToken));
        status = SendVendorDeviceIn(
            usbDevice, 0x45, 0, reply->Data, ModeReplyLength, &transferred);
        if (NT_SUCCESS(status) && transferred != ModeReplyLength)
            status = STATUS_DEVICE_DATA_ERROR;
        reply->BytesTransferred = transferred;
        CompleteOperation(request, reply, status);
    }
    else
    {
        // The global control endpoint may now see a different sole-ready
        // device than the one that answered GET_MODE. Require the ephemeral
        // per-DeviceContext token to match before any USB request is sent.
        if (RtlCompareMemory(context->AttachmentToken,
                setInput.ExpectedAttachmentToken,
                sizeof(context->AttachmentToken)) != sizeof(context->AttachmentToken))
        {
            CompleteOperation(request, reply, STATUS_REVISION_MISMATCH);
            ReleaseReferencedOperation(controlContext->Driver,
                device, usbDevice, context);
            return;
        }
        RtlCopyMemory(reply->AttachmentToken, context->AttachmentToken,
            sizeof(reply->AttachmentToken));
        status = SendVendorDeviceIn(
            usbDevice,
            0x45,
            0,
            reply->ModeBeforeRequest,
            ModeReplyLength,
            &transferred);
        reply->ModeBeforeRequestBytes = transferred;
        if (NT_SUCCESS(status) && transferred != ModeReplyLength)
            status = STATUS_DEVICE_DATA_ERROR;
        if (NT_SUCCESS(status) &&
            RtlCompareMemory(reply->ModeBeforeRequest,
                setInput.ExpectedModeReply, ModeReplyLength) != ModeReplyLength)
            status = STATUS_REVISION_MISMATCH;

        auto* driverContext = GetDriverContext(controlContext->Driver);
        WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
        const bool stillReady = context->RegisteredReady && context->HardwareReady &&
            context->Phase == DevicePhase::Ready && !context->ModeRequestAttempted;
        if (NT_SUCCESS(status) && !stillReady)
            status = STATUS_DEVICE_NOT_READY;
        if (NT_SUCCESS(status))
        {
            // Consume the attempt and remove this device from the commandable
            // set before issuing the potentially disconnecting request.
            context->ModeRequestAttempted = TRUE;
            context->Phase = DevicePhase::AwaitingEnumeration;
            context->HardwareReady = FALSE;
            RemoveFromReadyListLocked(context);
        }
        WdfWaitLockRelease(driverContext->ReadyDevicesLock);

        if (NT_SUCCESS(status))
        {
            ULONG setTransferred = 0;
            // The caller durably records its attempt before reaching this IOCTL.
            // Set this immediately before dispatch so a reply can distinguish
            // fail-fast checks from a transfer with an ambiguous outcome.
            reply->Flags |=
                OPENSIDECAR_MODE_FILTER_REPLY_FLAG_SETMODE3_TRANSFER_INVOKED;
            status = SendVendorDeviceIn(
                usbDevice, 0x52, 3, reply->Data, SetModeReplyLength, &setTransferred);
            reply->BytesTransferred = setTransferred;
            if (NT_SUCCESS(status) && setTransferred != SetModeReplyLength)
                status = STATUS_DEVICE_DATA_ERROR;
        }
        CompleteOperation(request, reply, status);
    }

    ReleaseReferencedOperation(controlContext->Driver, device, usbDevice, context);
}

NTSTATUS CreateControlDevice(WDFDRIVER driver)
{
    // Only the LocalSystem service may call GET/SET. Elevated operators use
    // its authenticated local pipe; direct admin IOCTL access would bypass
    // the durable journal and one-shot transaction owner.
    // Restrict the endpoint to this service identity. Granting SYSTEM would
    // also let unrelated LocalSystem processes bypass the durable owner.
    DECLARE_CONST_UNICODE_STRING(sddl,
        L"D:P(A;;GA;;;S-1-5-80-1856924102-1647572494-2492990846-2238348702-2486450135)");
    PWDFDEVICE_INIT init = WdfControlDeviceInitAllocate(driver, &sddl);
    if (!init)
    {
        WriteStartTrace(DriverStartStage::ControlDeviceInitAllocate, STATUS_INSUFFICIENT_RESOURCES);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    DECLARE_CONST_UNICODE_STRING(deviceName, L"\\Device\\OpenSidecarModeRequest");
    auto status = WdfDeviceInitAssignName(init, &deviceName);
    if (!NT_SUCCESS(status))
    {
        WdfDeviceInitFree(init);
        WriteStartTrace(DriverStartStage::ControlDeviceNameAssign, status);
        return status;
    }
    WdfDeviceInitSetDeviceType(init, FILE_DEVICE_UNKNOWN);
    WdfDeviceInitSetCharacteristics(init, FILE_DEVICE_SECURE_OPEN, FALSE);
    WdfDeviceInitSetIoType(init, WdfDeviceIoBuffered);

    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, ControlDeviceContext);
    attributes.ExecutionLevel = WdfExecutionLevelPassive;
    attributes.SynchronizationScope = WdfSynchronizationScopeDevice;

    WDFDEVICE controlDevice = nullptr;
    status = WdfDeviceCreate(&init, &attributes, &controlDevice);
    if (!NT_SUCCESS(status))
    {
        WdfDeviceInitFree(init);
        WriteStartTrace(DriverStartStage::ControlDeviceCreate, status);
        return status;
    }

    auto* controlContext = GetControlDeviceContext(controlDevice);
    controlContext->Driver = driver;

    DECLARE_CONST_UNICODE_STRING(symbolicLink, L"\\DosDevices\\OpenSidecarModeRequest");
    status = WdfDeviceCreateSymbolicLink(controlDevice, &symbolicLink);
    if (!NT_SUCCESS(status))
    {
        WdfObjectDelete(controlDevice);
        WriteStartTrace(DriverStartStage::ControlDeviceSymbolicLink, status);
        return status;
    }

    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchSequential);
    queueConfig.EvtIoDeviceControl = IoDeviceControl;
    queueConfig.PowerManaged = WdfFalse;
    status = WdfIoQueueCreate(controlDevice, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, nullptr);
    if (!NT_SUCCESS(status))
    {
        WdfObjectDelete(controlDevice);
        WriteStartTrace(DriverStartStage::ControlDeviceQueueCreate, status);
        return status;
    }

    auto* driverContext = GetDriverContext(driver);
    driverContext->ControlDevice = controlDevice;
    WdfControlFinishInitializing(controlDevice);
    WriteStartTrace(DriverStartStage::ControlDeviceReady, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

NTSTATUS DeviceAdd(WDFDRIVER driver, PWDFDEVICE_INIT deviceInit)
{
    if (!deviceInit)
    {
        WriteStartTrace(DriverStartStage::InvalidDeviceInit, STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    const auto hardwareIdStatus = ValidateTargetInterfaceHardwareId(deviceInit);
    if (!NT_SUCCESS(hardwareIdStatus))
    {
        WriteStartTrace(DriverStartStage::HardwareIdQueryOrValidation, hardwareIdStatus);
        return hardwareIdStatus;
    }

    WdfFdoInitSetFilter(deviceInit);
    WdfDeviceInitSetIoType(deviceInit, WdfDeviceIoBuffered);

    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDevicePrepareHardware = PrepareHardware;
    pnpCallbacks.EvtDeviceReleaseHardware = ReleaseHardware;
    pnpCallbacks.EvtDeviceD0Entry = D0Entry;
    pnpCallbacks.EvtDeviceD0Exit = D0Exit;
    pnpCallbacks.EvtDeviceSurpriseRemoval = SurpriseRemoval;
    WdfDeviceInitSetPnpPowerEventCallbacks(deviceInit, &pnpCallbacks);

    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, DeviceContext);
    attributes.ExecutionLevel = WdfExecutionLevelPassive;
    attributes.SynchronizationScope = WdfSynchronizationScopeDevice;
    attributes.EvtCleanupCallback = DeviceCleanup;

    UCHAR attachmentToken[OPENSIDECAR_MODE_FILTER_ATTACHMENT_TOKEN_BYTES]{};
    auto status = BCryptGenRandom(nullptr, attachmentToken,
        static_cast<ULONG>(sizeof(attachmentToken)),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!NT_SUCCESS(status))
    {
        RtlSecureZeroMemory(attachmentToken, sizeof(attachmentToken));
        WriteStartTrace(DriverStartStage::RandomTokenGeneration, status);
        return status;
    }

    WDFDEVICE device = nullptr;
    status = WdfDeviceCreate(&deviceInit, &attributes, &device);
    if (!NT_SUCCESS(status))
    {
        RtlSecureZeroMemory(attachmentToken, sizeof(attachmentToken));
        WriteStartTrace(DriverStartStage::FilterDeviceCreate, status);
        return status;
    }

    auto* context = GetDeviceContext(device);
    RtlZeroMemory(context, sizeof(*context));
    context->Driver = driver;
    context->Device = device;
    context->Phase = DevicePhase::Starting;
    RtlCopyMemory(context->AttachmentToken, attachmentToken,
        sizeof(context->AttachmentToken));
    RtlSecureZeroMemory(attachmentToken, sizeof(attachmentToken));
    InitializeListHead(&context->ReadyLink);
    KeInitializeEvent(&context->NoActiveOperations, NotificationEvent, TRUE);

    auto* driverContext = GetDriverContext(driver);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    ++driverContext->FilterDeviceCount;
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);

    WdfWaitLockAcquire(driverContext->ControlDeviceLock, nullptr);
    WdfWaitLockAcquire(driverContext->ReadyDevicesLock, nullptr);
    if (!driverContext->ControlDevice)
        status = CreateControlDevice(driver);
    WdfWaitLockRelease(driverContext->ReadyDevicesLock);
    WdfWaitLockRelease(driverContext->ControlDeviceLock);
    if (NT_SUCCESS(status))
        WriteStartTrace(DriverStartStage::DeviceAddComplete, status);
    return status;
}
}

void DriverUnload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    WriteStartTrace(DriverStartStage::DriverUnload, STATUS_SUCCESS);
    UnregisterStartTraceProvider();
}

extern "C" DRIVER_INITIALIZE DriverEntry;
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath)
{
    const auto traceStatus = TraceLoggingRegister(g_hOpenSidecarModeFilterProvider);
    if (NT_SUCCESS(traceStatus))
        InterlockedExchange(&g_traceProviderRegistered, TRUE);

    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, DeviceAdd);
    config.EvtDriverUnload = DriverUnload;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, DriverContext);

    WDFDRIVER driver = nullptr;
    auto status = WdfDriverCreate(
        driverObject,
        registryPath,
        &attributes,
        &config,
        &driver);
    if (!NT_SUCCESS(status))
    {
        WriteStartTrace(DriverStartStage::DriverCreate, status);
        UnregisterStartTraceProvider();
        return status;
    }

    auto* driverContext = GetDriverContext(driver);
    RtlZeroMemory(driverContext, sizeof(*driverContext));
    InitializeListHead(&driverContext->ReadyDevices);

    WDF_OBJECT_ATTRIBUTES lockAttributes;
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttributes);
    lockAttributes.ParentObject = driver;
    status = WdfWaitLockCreate(&lockAttributes, &driverContext->ReadyDevicesLock);
    if (!NT_SUCCESS(status))
    {
        WriteStartTrace(DriverStartStage::ReadyDevicesLockCreate, status);
        UnregisterStartTraceProvider();
        return status;
    }

    status = WdfWaitLockCreate(&lockAttributes, &driverContext->ControlDeviceLock);
    if (!NT_SUCCESS(status))
    {
        WriteStartTrace(DriverStartStage::ControlDeviceLockCreate, status);
        UnregisterStartTraceProvider();
        return status;
    }

    WriteStartTrace(DriverStartStage::ControlDeviceLockCreate, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}
