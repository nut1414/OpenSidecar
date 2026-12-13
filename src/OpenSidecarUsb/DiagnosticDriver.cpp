#include "ConfigSelection.h"
#include <usbioctl.h>
#include "DiagnosticProtocol.h"
#include "SubmitUsb.h"
#include "NcmPlan.h"
#include "BulkPlan.h"
using namespace opensidecar::usb;
namespace {
constexpr ULONG PoolTag = 'dCsO';
struct Context {
    USBD_HANDLE registration;
    USB_DEVICE_DESCRIPTOR descriptor;
    Selection selection;
    DiagnosticReply reply;
    ControlTrace lastControl;
    WDFQUEUE bulkQueue;
    volatile LONG pendingBulk;
    volatile LONG activePipe[6];
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Context, GetContext);
struct BulkContext {
    WDFDEVICE device;
    PURB urb;
    BulkReply* output;
    ULONG slot;
    ULONG length;
    ULONG packetSize;
    bool read;
    bool forwarded;
    bool ownsPipe;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BulkContext, GetBulk);
EVT_WDF_DRIVER_DEVICE_ADD AddDevice;
EVT_WDF_DEVICE_PREPARE_HARDWARE Prepare;
EVT_WDF_DEVICE_RELEASE_HARDWARE Release;
EVT_WDF_DEVICE_D0_ENTRY EnterD0;
EVT_WDF_DEVICE_D0_EXIT ExitD0;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL Control;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL Bulk;
EVT_WDF_IO_QUEUE_IO_STOP StopBulk;
EVT_WDF_IO_QUEUE_IO_CANCELED_ON_QUEUE CancelQueuedBulk;
EVT_WDF_REQUEST_COMPLETION_ROUTINE BulkCompleted;

void FinishBulk(WDFREQUEST request, NTSTATUS status) {
    auto* transfer = GetBulk(request);
    auto* ctx = GetContext(transfer->device);
    ULONG actual = 0, flags = 0, usbStatus = 0;
    if (transfer->urb) {
        usbStatus = transfer->urb->UrbHeader.Status;
        // TransferBufferLength is the completed byte count even when a
        // timeout/cancel ends an IN URB. Preserve only that metadata on error:
        // the failed-transfer path below never returns partial payload bytes.
        const ULONG transferred = transfer->forwarded
            ? transfer->urb->UrbBulkOrInterruptTransfer.TransferBufferLength : 0;
        if (transferred > transfer->length) {
            status = STATUS_DEVICE_DATA_ERROR;
        } else {
            actual = transferred;
        }
        if (NT_SUCCESS(status) && !USBD_SUCCESS(usbStatus)) status = STATUS_IO_DEVICE_ERROR;
        if (NT_SUCCESS(status)) {
            if ((!transfer->read && actual != transfer->length)) {
                actual = 0; status = STATUS_DEVICE_DATA_ERROR;
            } else if (transfer->read && actual < transfer->length) flags = BulkShortPacket;
        }
        // URB context stays alive until lower-stack completion, including cancellation.
#pragma warning(suppress:6386)
        USBD_UrbFree(ctx->registration, transfer->urb);
        transfer->urb = nullptr;
    }
    size_t information = 0;
    if (transfer->output) {
        *transfer->output = {1, static_cast<ULONG>(status), usbStatus, actual, flags, transfer->packetSize};
        // Partial IN data from a failed URB is intentionally never surfaced.
        information = sizeof(BulkReply) + (NT_SUCCESS(status) && transfer->read ? actual : 0);
    }
    if (transfer->ownsPipe) {
        InterlockedExchange(&ctx->activePipe[transfer->slot], 0);
        transfer->ownsPipe = false;
    }
    InterlockedDecrement(&ctx->pendingBulk);
    // Cancellation/removal propagates as an IRP failure. Completed USB errors
    // with an output envelope remain diagnosable, and expose no partial payload.
    if (status == STATUS_CANCELLED || status == STATUS_DEVICE_REMOVED || !information)
        WdfRequestComplete(request, status);
    else WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, information);
}

void BulkCompleted(WDFREQUEST request, WDFIOTARGET target,
                   PWDF_REQUEST_COMPLETION_PARAMS parameters, WDFCONTEXT context) {
    UNREFERENCED_PARAMETER(target); UNREFERENCED_PARAMETER(context);
    FinishBulk(request, parameters->IoStatus.Status);
}

void StopBulk(WDFQUEUE queue, WDFREQUEST request, ULONG flags) {
    UNREFERENCED_PARAMETER(queue); UNREFERENCED_PARAMETER(flags);
    // The original request was sent to the USB target; its completion owns all
    // cleanup. Do not acknowledge/requeue or free buffers while the bus uses them.
    (void)WdfRequestCancelSentRequest(request);
}

void CancelQueuedBulk(WDFQUEUE queue, WDFREQUEST request) {
    UNREFERENCED_PARAMETER(queue);
    FinishBulk(request, STATUS_CANCELLED);
}

void Bulk(WDFQUEUE queue, WDFREQUEST request, size_t outputSize, size_t inputSize, ULONG code) {
    auto device = WdfIoQueueGetDevice(queue);
    auto* ctx = GetContext(device);
    auto* transfer = GetBulk(request);
    BulkRequest* input = nullptr;
    auto status = WdfRequestRetrieveInputBuffer(request, sizeof(BulkRequest),
        reinterpret_cast<void**>(&input), nullptr);
    if (!NT_SUCCESS(status)) { FinishBulk(request, status); return; }
    const BulkRequest options = *input; // METHOD_BUFFERED shares input/output memory.
    const bool read = code == BulkRead;
    if ((code != BulkRead && code != BulkWrite) ||
        !ValidateBulk(read, options.version, options.slot, options.length, options.timeoutMs, inputSize, outputSize)) {
        FinishBulk(request, STATUS_INVALID_PARAMETER); return;
    }
    // OUT bytes start at offset 16; reply starts at 0 and is written only after
    // the lower driver finishes, so the overlap cannot corrupt a pending write.
    status = WdfRequestRetrieveOutputBuffer(request, outputSize,
        reinterpret_cast<void**>(&transfer->output), nullptr);
    if (!NT_SUCCESS(status)) { FinishBulk(request, status); return; }
    transfer->read = read; transfer->length = options.length; transfer->slot = options.slot;
    if (!ctx->registration || ctx->reply.phase != Phase::Configured || !ctx->selection.bulk[options.slot]) {
        FinishBulk(request, STATUS_DEVICE_NOT_READY); return;
    }
    const auto packet = ctx->selection.packetSizes[options.slot];
    if (!packet || (read && (options.length < packet || options.length % packet))) {
        FinishBulk(request, STATUS_INVALID_PARAMETER); return;
    }
    if (options.slot >= 2) {
        const auto& ncm = ctx->reply.ncm[(options.slot - 2) / 2];
        if (ncm.alternate != 1 || options.length > (read ? ncm.inputSize : ncm.outputSize)) {
            FinishBulk(request, STATUS_INVALID_PARAMETER); return;
        }
    }
    if (InterlockedCompareExchange(&ctx->activePipe[options.slot], 1, 0) != 0) {
        FinishBulk(request, STATUS_DEVICE_BUSY); return;
    }
    transfer->ownsPipe = true; transfer->packetSize = packet;
    status = WdfRequestAllocateTimer(request);
    if (!NT_SUCCESS(status)) { FinishBulk(request, status); return; }
    PURB urb = nullptr;
    status = USBD_UrbAllocate(ctx->registration, &urb);
    if (!NT_SUCCESS(status)) { FinishBulk(request, status); return; }
    auto* buffer = read ? reinterpret_cast<UCHAR*>(transfer->output) + sizeof(BulkReply) :
                          reinterpret_cast<UCHAR*>(input) + sizeof(BulkRequest);
    UsbBuildInterruptOrBulkTransferRequest(urb, sizeof(_URB_BULK_OR_INTERRUPT_TRANSFER),
        ctx->selection.bulk[options.slot], options.length ? buffer : nullptr, nullptr, options.length,
        read ? USBD_TRANSFER_DIRECTION_IN | USBD_SHORT_TRANSFER_OK : USBD_TRANSFER_DIRECTION_OUT, nullptr);
    IO_STACK_LOCATION stack{};
    stack.MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
    stack.Parameters.DeviceIoControl.IoControlCode = IOCTL_INTERNAL_USB_SUBMIT_URB;
    // USBD_UrbAllocate returns a full URB plus opaque context. SDK's URB SAL
    // tracks compact Header.Length across this association, losing that allocation.
#pragma warning(suppress:6386)
    USBD_AssignUrbToIoStackLocation(ctx->registration, &stack, urb);
    transfer->urb = urb;
    WdfRequestWdmFormatUsingStackLocation(request, &stack);
    WdfRequestSetCompletionRoutine(request, BulkCompleted, nullptr);
    WDF_REQUEST_SEND_OPTIONS send;
    WDF_REQUEST_SEND_OPTIONS_INIT(&send, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&send, WDF_REL_TIMEOUT_IN_MS(options.timeoutMs));
    transfer->forwarded = true;
    if (!WdfRequestSend(request, WdfDeviceGetIoTarget(device), &send)) {
        transfer->forwarded = false;
        FinishBulk(request, WdfRequestGetStatus(request));
    }
    // A successful send can complete inline. Never touch the request afterward.
}

NTSTATUS Submit(WDFDEVICE device, PURB urb) {
    return SubmitUsb(GetContext(device)->registration, WdfDeviceGetIoTarget(device), urb);
}

NTSTATUS ReadDescriptor(WDFDEVICE device, UCHAR type, UCHAR index, void* buffer,
                        ULONG capacity, ULONG* actual) {
    *actual = 0;
    auto* ctx = GetContext(device);
    PURB urb = nullptr;
    auto status = USBD_UrbAllocate(ctx->registration, &urb);
    if (!NT_SUCCESS(status)) return status;
    UsbBuildGetDescriptorRequest(urb, sizeof(_URB_CONTROL_DESCRIPTOR_REQUEST),
        type, index, 0, buffer, nullptr, capacity, nullptr);
    status = Submit(device, urb);
    if (NT_SUCCESS(status)) {
        *actual = urb->UrbControlDescriptorRequest.TransferBufferLength;
        if (*actual > capacity) status = STATUS_DEVICE_DATA_ERROR;
    }
    // Full-size USBD_UrbAllocate allocation; SDK struct-size SAL uses compact wire length.
#pragma warning(suppress:6386)
    USBD_UrbFree(ctx->registration, urb);
    return status;
}

NTSTATUS ControlIn(WDFDEVICE device, USHORT function, UCHAR request, USHORT index,
                   UCHAR* buffer, ULONG capacity, ULONG* actual) {
    *actual = 0;
    auto* ctx = GetContext(device);
    ctx->lastControl = {1, 0, 0, capacity, 0, function, 0, index, request, 1};
    PURB urb = nullptr;
    auto status = USBD_UrbAllocate(ctx->registration, &urb);
    if (!NT_SUCCESS(status)) return status;
    UsbBuildVendorRequest(urb, function, sizeof(_URB_CONTROL_VENDOR_OR_CLASS_REQUEST),
        USBD_TRANSFER_DIRECTION_IN | USBD_SHORT_TRANSFER_OK, 0, request, 0, index,
        buffer, nullptr, capacity, nullptr);
    status = Submit(device, urb);
    ctx->lastControl.operationStatus = static_cast<ULONG>(status);
    ctx->lastControl.usbStatus = urb->UrbHeader.Status;
    ctx->lastControl.actual = urb->UrbControlVendorClassRequest.TransferBufferLength;
    if (NT_SUCCESS(status)) {
        *actual = urb->UrbControlVendorClassRequest.TransferBufferLength;
        if (*actual > capacity) status = STATUS_DEVICE_DATA_ERROR;
    }
    // Full-size USBD_UrbAllocate allocation; SDK struct-size SAL uses compact wire length.
#pragma warning(suppress:6386)
    USBD_UrbFree(ctx->registration, urb);
    return status;
}

NTSTATUS ControlOut(WDFDEVICE device, UCHAR request, USHORT value, USHORT index,
                    UCHAR* buffer = nullptr, ULONG length = 0) {
    auto* ctx = GetContext(device);
    ctx->lastControl = {1, 0, 0, length, 0, URB_FUNCTION_CLASS_INTERFACE, value, index, request, 0};
    PURB urb = nullptr;
    auto status = USBD_UrbAllocate(ctx->registration, &urb);
    if (!NT_SUCCESS(status)) return status;
    UsbBuildVendorRequest(urb, URB_FUNCTION_CLASS_INTERFACE,
        sizeof(_URB_CONTROL_VENDOR_OR_CLASS_REQUEST), USBD_TRANSFER_DIRECTION_OUT,
        0, request, value, index, buffer, nullptr, length, nullptr);
    status = Submit(device, urb);
    ctx->lastControl.operationStatus = static_cast<ULONG>(status);
    ctx->lastControl.usbStatus = urb->UrbHeader.Status;
    ctx->lastControl.actual = urb->UrbControlVendorClassRequest.TransferBufferLength;
    if (NT_SUCCESS(status) && urb->UrbControlVendorClassRequest.TransferBufferLength != length)
        status = STATUS_DEVICE_DATA_ERROR;
#pragma warning(suppress:6386)
    USBD_UrbFree(ctx->registration, urb);
    return status;
}

NTSTATUS ReadClassExact(WDFDEVICE device, UCHAR request, USHORT index, UCHAR* buffer, ULONG length) {
    ULONG actual = 0;
    auto status = ControlIn(device, URB_FUNCTION_CLASS_INTERFACE, request, index, buffer, length, &actual);
    return NT_SUCCESS(status) && actual != length ? STATUS_DEVICE_DATA_ERROR : status;
}

void DrainNcm2Notifications(WDFDEVICE device, NotifyDrainReply* report = nullptr) {
    auto* ctx = GetContext(device);
    NotifyDrainReply local{};
    local.version = 1;
    local.lastConnectValue = 0xff;
    local.pipePresent = ctx->selection.ncm2Notify ? 1 : 0;
    if (ctx->reply.phase == Phase::Configured && ctx->selection.ncm2Notify) {
        const ULONG readSize = ctx->selection.ncm2NotifyPacketSize >= 16 &&
            ctx->selection.ncm2NotifyPacketSize <= 64 ? ctx->selection.ncm2NotifyPacketSize : 64;
        for (unsigned attempt = 0; attempt < 8; ++attempt) {
            PURB urb = nullptr;
            auto status = USBD_UrbAllocate(ctx->registration, &urb);
            if (!NT_SUCCESS(status)) { local.lastStatus = static_cast<ULONG>(status); break; }
            UCHAR buffer[64]{};
            UsbBuildInterruptOrBulkTransferRequest(urb, sizeof(_URB_BULK_OR_INTERRUPT_TRANSFER),
                ctx->selection.ncm2Notify, buffer, nullptr, readSize,
                USBD_TRANSFER_DIRECTION_IN | USBD_SHORT_TRANSFER_OK, nullptr);
            status = SubmitUsbMs(ctx->registration, WdfDeviceGetIoTarget(device), urb, 40);
            const ULONG transferred = urb->UrbBulkOrInterruptTransfer.TransferBufferLength;
#pragma warning(suppress:6386)
            USBD_UrbFree(ctx->registration, urb);
            local.lastStatus = static_cast<ULONG>(status);
            if (!NT_SUCCESS(status) || transferred == 0) break;
            ++local.drained;
            if (transferred >= 8 && buffer[0] == 0xa1 && buffer[4] == 2 && buffer[5] == 0) {
                if (buffer[1] == 0x00 && transferred == 8) {
                    ++local.networkConnection;
                    local.lastConnectValue = buffer[2];
                } else if (buffer[1] == 0x2a && transferred == 16) {
                    ++local.speedChange;
                } else {
                    ++local.other;
                }
            } else {
                ++local.other;
            }
        }
    }
    if (report) *report = local;
}

NTSTATUS StartNcm(WDFDEVICE device, UCHAR function) {
    auto* ctx = GetContext(device);
    if (ctx->reply.phase != Phase::Configured || function > 1 ||
        ctx->selection.dataAlternate[function] != 0) return STATUS_INVALID_DEVICE_STATE;
    const USHORT index = function == 0 ? 2 : 4;
    const UCHAR capabilities = ctx->selection.ncmCapabilities[function];
    UCHAR parameters[28]{};
    auto status = ReadClassExact(device, 0x80, index, parameters, sizeof(parameters));
    if (!NT_SUCCESS(status)) return status;
    NcmPlan plan{};
    if (!MakeNcmPlan(parameters, sizeof(parameters), capabilities,
                     ctx->selection.maxSegment[function], plan)) return STATUS_DEVICE_DATA_ERROR;
    UCHAR readback[8]{};
    // All setup runs with data alt 0. The native transport uses mandatory NTB16;
    // never switch to optional NTB32 just because the device advertises it.
    if (plan.formatRequest) {
        status = ControlOut(device, 0x84, plan.format, index);
        if (!NT_SUCCESS(status)) return status;
        status = ReadClassExact(device, 0x83, index, readback, 2);
        if (!AcceptNcmFormatReadback(NT_SUCCESS(status), ctx->lastControl.usbStatus,
                                    ctx->lastControl.actual, Le16(readback), plan.format))
            return NT_SUCCESS(status) ? STATUS_DEVICE_DATA_ERROR : status;
        // Only the measured GET-format STALL is tolerated. SET succeeded;
        // received NTBs must independently match the selected format in the codec.
    }
    UCHAR input[8]{};
    input[0] = static_cast<UCHAR>(plan.inputSize); input[1] = static_cast<UCHAR>(plan.inputSize >> 8);
    input[2] = static_cast<UCHAR>(plan.inputSize >> 16); input[3] = static_cast<UCHAR>(plan.inputSize >> 24);
    input[4] = static_cast<UCHAR>(plan.inputDatagrams); input[5] = static_cast<UCHAR>(plan.inputDatagrams >> 8);
    const ULONG inputLength = plan.extendedInput ? 8 : 4;
    status = ControlOut(device, 0x86, 0, index, input, inputLength);
    if (!NT_SUCCESS(status)) return status;
    status = ReadClassExact(device, 0x85, index, readback, inputLength);
    if (!NT_SUCCESS(status)) return status;
    if (Le32(readback) != plan.inputSize || (plan.extendedInput && Le16(readback + 4) != plan.inputDatagrams))
        return STATUS_DEVICE_DATA_ERROR;
    if (capabilities & 8) {
        UCHAR frame[2] = {static_cast<UCHAR>(plan.maxFrame), static_cast<UCHAR>(plan.maxFrame >> 8)};
        status = ControlOut(device, 0x88, 0, index, frame, 2);
        if (!NT_SUCCESS(status)) return status;
        status = ReadClassExact(device, 0x87, index, readback, 2);
        if (!NT_SUCCESS(status)) return status;
        if (Le16(readback) != plan.maxFrame) return STATUS_DEVICE_DATA_ERROR;
    }
    if (capabilities & 16) {
        status = ControlOut(device, 0x8a, 0, index);
        if (!NT_SUCCESS(status)) return status;
        status = ReadClassExact(device, 0x89, index, readback, 2);
        if (!NT_SUCCESS(status)) return status;
        if (Le16(readback) != 0) return STATUS_DEVICE_DATA_ERROR;
    }
    if (capabilities & 1) {
        // Directed, broadcast and all multicast (IPv6 discovery needs multicast).
        status = ControlOut(device, 0x43, 0x0e, index);
        if (!NT_SUCCESS(status)) return status;
    }
    if (function == 0) DrainNcm2Notifications(device);
    status = SelectNcmData(ctx->registration, WdfDeviceGetIoTarget(device), function, &ctx->selection);
    if (!NT_SUCCESS(status)) return status;
    if (function == 0) DrainNcm2Notifications(device);
    auto& state = ctx->reply.ncm[function];
    state.format = plan.format; state.maxFrame = plan.maxFrame;
    state.inputSize = plan.inputSize; state.outputSize = plan.outputSize;
    state.inputDatagrams = plan.inputDatagrams; state.outputDatagrams = plan.outputDatagrams;
    state.outputDivisor = plan.outputDivisor; state.outputRemainder = plan.outputRemainder;
    state.outputAlignment = plan.outputAlignment; state.crc = 0; state.alternate = 1;
    RtlCopyMemory(ctx->reply.bulkEndpoints, ctx->selection.addresses, 6);
    RtlCopyMemory(ctx->reply.ntbParameters, parameters, 28);
    ctx->reply.ntbParametersLength = 28;
    return STATUS_SUCCESS;
}

void ClearSelection(Context* ctx, Phase phase) {
    RtlZeroMemory(&ctx->selection, sizeof(ctx->selection));
    RtlZeroMemory(ctx->reply.bulkEndpoints, sizeof(ctx->reply.bulkEndpoints));
    RtlZeroMemory(ctx->reply.ntbParameters, sizeof(ctx->reply.ntbParameters));
    ctx->reply.ntbParametersLength = 0;
    RtlZeroMemory(ctx->reply.ncm, sizeof(ctx->reply.ncm));
    ctx->reply.configuration = 0;
    ctx->reply.phase = phase;
}

NTSTATUS Configure(WDFDEVICE device) {
    auto* ctx = GetContext(device);
    USB_DEVICE_DESCRIPTOR descriptor{};
    ULONG actual = 0;
    auto status = ReadDescriptor(device, USB_DEVICE_DESCRIPTOR_TYPE, 0,
        &descriptor, sizeof(descriptor), &actual);
    if (!NT_SUCCESS(status)) return status;
    if (actual != sizeof(descriptor) || descriptor.bLength != sizeof(descriptor) ||
        descriptor.bDescriptorType != USB_DEVICE_DESCRIPTOR_TYPE ||
        descriptor.idVendor != 0x05ac || descriptor.idProduct != 0x12ab ||
        !descriptor.bNumConfigurations || descriptor.bNumConfigurations > 8)
        return STATUS_DEVICE_DATA_ERROR;
    ctx->descriptor = descriptor;
    ctx->reply.configurationCount = descriptor.bNumConfigurations;
    for (UCHAR index = 0; index < descriptor.bNumConfigurations; ++index) {
        USB_CONFIGURATION_DESCRIPTOR header{};
        status = ReadDescriptor(device, USB_CONFIGURATION_DESCRIPTOR_TYPE, index,
            &header, sizeof(header), &actual);
        if (!NT_SUCCESS(status)) return status;
        if (actual != sizeof(header) || header.bLength != sizeof(header) ||
            header.bDescriptorType != USB_CONFIGURATION_DESCRIPTOR_TYPE ||
            header.wTotalLength < sizeof(header)) return STATUS_DEVICE_DATA_ERROR;
        if (header.bConfigurationValue != 5) continue;
        auto* blob = static_cast<PUCHAR>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
            header.wTotalLength, PoolTag));
        if (!blob) return STATUS_INSUFFICIENT_RESOURCES;
        status = ReadDescriptor(device, USB_CONFIGURATION_DESCRIPTOR_TYPE, index,
            blob, header.wTotalLength, &actual);
        if (NT_SUCCESS(status) && actual != header.wTotalLength) status = STATUS_DEVICE_DATA_ERROR;
        if (NT_SUCCESS(status)) {
            ConfigPlan plan{};
            if (!ParseConfig5(blob, actual, plan)) status = STATUS_DEVICE_DATA_ERROR;
        }
        if (NT_SUCCESS(status)) {
            // Descriptor discovery and validation are read-only. Keep Ready
            // until the selection URB may change the active bus configuration.
            ClearSelection(ctx, Phase::RecoveryRequired);
            status = SelectConfig5(ctx->registration,
                WdfDeviceGetIoTarget(device), blob, actual, &ctx->selection);
        }
        ExFreePoolWithTag(blob, PoolTag);
        if (NT_SUCCESS(status)) {
            ctx->reply.configuration = 5;
            ctx->reply.phase = Phase::Configured;
            RtlCopyMemory(ctx->reply.bulkEndpoints, ctx->selection.addresses, 6);
        }
        return status;
    }
    return STATUS_NOT_FOUND;
}

NTSTATUS Unconfigure(WDFDEVICE device) {
    auto* ctx = GetContext(device);
    ClearSelection(ctx, Phase::RecoveryRequired);
    PURB urb = nullptr;
    auto status = USBD_UrbAllocate(ctx->registration, &urb);
    if (!NT_SUCCESS(status)) return status;
    UsbBuildSelectConfigurationRequest(urb, sizeof(_URB_SELECT_CONFIGURATION), nullptr);
    status = Submit(device, urb);
    // Full-size USBD_UrbAllocate allocation; SDK struct-size SAL uses compact wire length.
#pragma warning(suppress:6386)
    USBD_UrbFree(ctx->registration, urb);
    if (NT_SUCCESS(status)) ctx->reply.phase = Phase::Ready;
    return status;
}

NTSTATUS Prepare(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated) {
    UNREFERENCED_PARAMETER(raw); UNREFERENCED_PARAMETER(translated);
    auto* ctx = GetContext(device);
    ctx->reply = {};
    ctx->reply.size = sizeof(ctx->reply); ctx->reply.version = 2;
    auto status = USBD_CreateHandle(WdfDeviceWdmGetDeviceObject(device),
        WdfDeviceWdmGetAttachedDevice(device), USBD_CLIENT_CONTRACT_VERSION_602,
        PoolTag, &ctx->registration);
    if (!NT_SUCCESS(status)) return status;
    ULONG actual = 0;
    status = ReadDescriptor(device, USB_DEVICE_DESCRIPTOR_TYPE, 0,
        &ctx->descriptor, sizeof(ctx->descriptor), &actual);
    if (NT_SUCCESS(status) && (actual != sizeof(ctx->descriptor) ||
        ctx->descriptor.bLength != sizeof(ctx->descriptor) ||
        ctx->descriptor.bDescriptorType != USB_DEVICE_DESCRIPTOR_TYPE ||
        ctx->descriptor.idVendor != 0x05ac || ctx->descriptor.idProduct != 0x12ab))
        status = STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!NT_SUCCESS(status)) {
        USBD_CloseHandle(ctx->registration); ctx->registration = nullptr;
        return status;
    }
    ctx->reply.vid = ctx->descriptor.idVendor; ctx->reply.pid = ctx->descriptor.idProduct;
    ctx->reply.configurationCount = ctx->descriptor.bNumConfigurations;
    return STATUS_SUCCESS;
}

NTSTATUS Release(WDFDEVICE device, WDFCMRESLIST translated) {
    UNREFERENCED_PARAMETER(translated);
    auto* ctx = GetContext(device);
    ClearSelection(ctx, Phase::Unavailable);
    if (ctx->registration) USBD_CloseHandle(ctx->registration);
    ctx->registration = nullptr;
    return STATUS_SUCCESS;
}
NTSTATUS EnterD0(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous) {
    UNREFERENCED_PARAMETER(previous);
    ClearSelection(GetContext(device), Phase::Ready);
    return STATUS_SUCCESS;
}
NTSTATUS ExitD0(WDFDEVICE device, WDF_POWER_DEVICE_STATE next) {
    UNREFERENCED_PARAMETER(next);
    ClearSelection(GetContext(device), Phase::Unavailable);
    return STATUS_SUCCESS;
}

void Control(WDFQUEUE queue, WDFREQUEST request, size_t outputSize,
             size_t inputSize, ULONG code) {
    auto device = WdfIoQueueGetDevice(queue);
    auto* ctx = GetContext(device);
    if (code == QueryLastControl) {
        if (inputSize || outputSize != sizeof(ControlTrace)) {
            WdfRequestComplete(request, STATUS_INVALID_BUFFER_SIZE); return;
        }
        ControlTrace* trace = nullptr;
        auto retrieved = WdfRequestRetrieveOutputBuffer(request, sizeof(ControlTrace),
            reinterpret_cast<void**>(&trace), nullptr);
        if (!NT_SUCCESS(retrieved)) { WdfRequestComplete(request, retrieved); return; }
        *trace = ctx->lastControl;
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(ControlTrace)); return;
    }
    if (code == DrainNotify2) {
        if (inputSize || outputSize != sizeof(NotifyDrainReply)) {
            WdfRequestComplete(request, STATUS_INVALID_BUFFER_SIZE); return;
        }
        if (ctx->reply.phase != Phase::Configured) {
            WdfRequestComplete(request, STATUS_DEVICE_NOT_READY); return;
        }
        NotifyDrainReply* notify = nullptr;
        auto retrieved = WdfRequestRetrieveOutputBuffer(request, sizeof(NotifyDrainReply),
            reinterpret_cast<void**>(&notify), nullptr);
        if (!NT_SUCCESS(retrieved)) { WdfRequestComplete(request, retrieved); return; }
        DrainNcm2Notifications(device, notify);
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(NotifyDrainReply)); return;
    }
    if (code == QueryPipes) {
        if (inputSize || outputSize != sizeof(PipeReply)) {
            WdfRequestComplete(request, STATUS_INVALID_BUFFER_SIZE); return;
        }
        if (ctx->reply.phase != Phase::Configured) {
            WdfRequestComplete(request, STATUS_DEVICE_NOT_READY); return;
        }
        PipeReply* metadata = nullptr;
        auto retrieved = WdfRequestRetrieveOutputBuffer(request, sizeof(PipeReply),
            reinterpret_cast<void**>(&metadata), nullptr);
        if (!NT_SUCCESS(retrieved)) { WdfRequestComplete(request, retrieved); return; }
        metadata->version = 1;
        RtlCopyMemory(metadata->packetSizes, ctx->selection.packetSizes, sizeof(metadata->packetSizes));
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(PipeReply)); return;
    }
    if (code == BulkRead || code == BulkWrite) {
        auto* transfer = GetBulk(request);
        RtlZeroMemory(transfer, sizeof(*transfer)); transfer->device = device;
        if (InterlockedIncrement(&ctx->pendingBulk) > 12) {
            InterlockedDecrement(&ctx->pendingBulk);
            WdfRequestComplete(request, STATUS_DEVICE_BUSY); return;
        }
        const auto forwarded = WdfRequestForwardToIoQueue(request, ctx->bulkQueue);
        if (!NT_SUCCESS(forwarded)) FinishBulk(request, forwarded);
        return;
    }
    if (inputSize != 0 || outputSize != sizeof(DiagnosticReply)) {
        WdfRequestComplete(request, STATUS_INVALID_BUFFER_SIZE); return;
    }
    DiagnosticReply* output = nullptr;
    auto status = WdfRequestRetrieveOutputBuffer(request, sizeof(*output),
        reinterpret_cast<void**>(&output), nullptr);
    if (!NT_SUCCESS(status)) { WdfRequestComplete(request, status); return; }
    if (!ctx->registration || ctx->reply.phase == Phase::Unavailable) {
        WdfRequestComplete(request, STATUS_DEVICE_NOT_READY); return;
    }
    if (InterlockedCompareExchange(&ctx->pendingBulk, 0, 0) != 0) {
        // Including queued/canceling requests: configuration/pipes must remain alive.
        status = STATUS_DEVICE_BUSY;
    } else if (ctx->reply.phase == Phase::AwaitingEnumeration) {
        // Never repeat SET_MODE or use stale handles while removal is pending.
        status = STATUS_DEVICE_NOT_READY;
    } else if (code == Query) {
        RtlZeroMemory(ctx->reply.modeReply, sizeof(ctx->reply.modeReply));
        status = ControlIn(device, URB_FUNCTION_VENDOR_DEVICE, 0x45, 0,
            ctx->reply.modeReply, 4, &ctx->reply.modeReplyLength);
        if (NT_SUCCESS(status) && ctx->reply.modeReplyLength != 4) status = STATUS_DEVICE_DATA_ERROR;
    } else if (code == Mode3) {
        if (!CanRequestMode3(ctx->reply.phase)) {
            // Do not discard selected pipe state or send SET_MODE from a configured
            // or recovery-required state. The device must be cleanly re-enumerated.
            status = STATUS_INVALID_DEVICE_STATE;
        } else {
            ClearSelection(ctx, Phase::AwaitingEnumeration);
            UCHAR reply = 0; ULONG length = 0;
            status = ControlIn(device, URB_FUNCTION_VENDOR_DEVICE, 0x52, 3, &reply, 1, &length);
            if (NT_SUCCESS(status) && length != 1) status = STATUS_DEVICE_DATA_ERROR;
            // Stay awaiting enumeration even on removal/timeout: no automatic retry.
        }
    } else if (code == Configure5) {
        status = CanConfigure5(ctx->reply.phase)
            ? Configure(device) : STATUS_INVALID_DEVICE_STATE;
    } else if (code == Ncm2 || code == Ncm4) {
        RtlZeroMemory(ctx->reply.ntbParameters, sizeof(ctx->reply.ntbParameters));
        ctx->reply.ntbParametersLength = 0;
        if (ctx->reply.phase != Phase::Configured) status = STATUS_DEVICE_NOT_READY;
        else status = ControlIn(device, URB_FUNCTION_CLASS_INTERFACE, 0x80,
            code == Ncm2 ? 2 : 4, ctx->reply.ntbParameters, 28, &ctx->reply.ntbParametersLength);
        if (NT_SUCCESS(status) && ctx->reply.ntbParametersLength != 28) status = STATUS_DEVICE_DATA_ERROR;
    } else if (code == Deconfigure) {
        status = Unconfigure(device);
    } else if (code == StartNcm2 || code == StartNcm4) {
        // Reject duplicate starts without disturbing an already configured link.
        const UCHAR function = code == StartNcm2 ? 0 : 1;
        if (ctx->reply.phase != Phase::Configured || ctx->selection.dataAlternate[function] != 0)
            status = STATUS_INVALID_DEVICE_STATE;
        else {
            status = StartNcm(device, function);
            if (!NT_SUCCESS(status)) ClearSelection(ctx, Phase::RecoveryRequired);
        }
    } else {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_REQUEST); return;
    }
    ctx->reply.operationStatus = static_cast<ULONG>(status);
    *output = ctx->reply;
    // USB failure is returned in a complete, fixed ABI reply so it remains diagnosable.
    WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*output));
}

NTSTATUS AddDevice(WDFDRIVER driver, PWDFDEVICE_INIT init) {
    UNREFERENCED_PARAMETER(driver);
    WdfDeviceInitSetExclusive(init, TRUE);
    WdfDeviceInitSetIoType(init, WdfDeviceIoBuffered);
    WDF_OBJECT_ATTRIBUTES requestAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&requestAttrs, BulkContext);
    WdfDeviceInitSetRequestAttributes(init, &requestAttrs);
    WDF_PNPPOWER_EVENT_CALLBACKS callbacks;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&callbacks);
    callbacks.EvtDevicePrepareHardware = Prepare;
    callbacks.EvtDeviceReleaseHardware = Release;
    callbacks.EvtDeviceD0Entry = EnterD0; callbacks.EvtDeviceD0Exit = ExitD0;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &callbacks);
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, Context);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    attrs.SynchronizationScope = WdfSynchronizationScopeDevice;
    WDFDEVICE device;
    auto status = WdfDeviceCreate(&init, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;
    status = WdfDeviceCreateDeviceInterface(device, &DiagnosticInterface, nullptr);
    if (!NT_SUCCESS(status)) return status;
    WDF_IO_QUEUE_CONFIG config;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&config, WdfIoQueueDispatchSequential);
    config.EvtIoDeviceControl = Control;
    status = WdfIoQueueCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES, nullptr);
    if (!NT_SUCCESS(status)) return status;
    WDF_IO_QUEUE_CONFIG_INIT(&config, WdfIoQueueDispatchParallel);
    config.PowerManaged = WdfTrue;
    config.EvtIoDeviceControl = Bulk;
    config.EvtIoStop = StopBulk;
    config.EvtIoCanceledOnQueue = CancelQueuedBulk;
    return WdfIoQueueCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES, &GetContext(device)->bulkQueue);
}
}
extern "C" DRIVER_INITIALIZE DriverEntry;
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT object, PUNICODE_STRING path) {
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, AddDevice);
    return WdfDriverCreate(object, path, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
}
