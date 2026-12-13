#pragma once
#include "ConfigSelection.h"
#include <usbioctl.h>
namespace opensidecar::usb {
_IRQL_requires_(PASSIVE_LEVEL)
inline NTSTATUS SubmitUsbMs(USBD_HANDLE registration, WDFIOTARGET target, PURB urb, ULONG timeoutMs) {
    WDFREQUEST request = nullptr;
    auto status = WdfRequestCreate(WDF_NO_OBJECT_ATTRIBUTES, target, &request);
    if (!NT_SUCCESS(status)) return status;
    status = WdfRequestAllocateTimer(request);
    if (NT_SUCCESS(status)) {
        IO_STACK_LOCATION stack{};
        stack.MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
        stack.Parameters.DeviceIoControl.IoControlCode = IOCTL_INTERNAL_USB_SUBMIT_URB;
        // This also assigns the bus's FileObject/opaque context. Arg1 alone is
        // insufficient under the modern USBD allocation contract.
        USBD_AssignUrbToIoStackLocation(registration, &stack, urb);
        WdfRequestWdmFormatUsingStackLocation(request, &stack);
        WDF_REQUEST_SEND_OPTIONS options;
        WDF_REQUEST_SEND_OPTIONS_INIT(&options,
            WDF_REQUEST_SEND_OPTION_SYNCHRONOUS | WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_MS(timeoutMs));
        const BOOLEAN sent = WdfRequestSend(request, target, &options);
        status = WdfRequestGetStatus(request);
        if (!sent && NT_SUCCESS(status)) status = STATUS_UNSUCCESSFUL;
        if (NT_SUCCESS(status) && !USBD_SUCCESS(urb->UrbHeader.Status)) status = STATUS_IO_DEVICE_ERROR;
    }
    WdfObjectDelete(request);
    return status;
}
_IRQL_requires_(PASSIVE_LEVEL)
inline NTSTATUS SubmitUsb(USBD_HANDLE registration, WDFIOTARGET target, PURB urb) {
    return SubmitUsbMs(registration, target, urb, 3000);
}
}
