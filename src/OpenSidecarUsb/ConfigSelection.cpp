#include "ConfigSelection.h"
#include <usbioctl.h>
#include "ConfigPlan.h"
#include "SubmitUsb.h"

namespace opensidecar::usb {
static NTSTATUS VerifyAlternate(USBD_HANDLE registration, WDFIOTARGET target, UCHAR number, UCHAR alternate) {
    PURB urb = nullptr;
    auto status = USBD_UrbAllocate(registration, &urb);
    if (!NT_SUCCESS(status)) return status;
    UCHAR actual = 255;
    urb->UrbHeader.Length = sizeof(_URB_CONTROL_GET_INTERFACE_REQUEST);
    urb->UrbHeader.Function = URB_FUNCTION_GET_INTERFACE;
    urb->UrbControlGetInterfaceRequest.Interface = number;
    urb->UrbControlGetInterfaceRequest.TransferBufferLength = 1;
    urb->UrbControlGetInterfaceRequest.TransferBuffer = &actual;
    status = SubmitUsb(registration, target, urb);
    if (NT_SUCCESS(status) && (actual != alternate || urb->UrbControlGetInterfaceRequest.TransferBufferLength != 1))
        status = STATUS_DEVICE_CONFIGURATION_ERROR;
#pragma warning(suppress:6386)
    USBD_UrbFree(registration, urb);
    return status;
}
static NTSTATUS VerifyConfiguration(USBD_HANDLE registration, WDFIOTARGET target) {
    PURB urb = nullptr;
    auto status = USBD_UrbAllocate(registration, &urb);
    if (!NT_SUCCESS(status)) return status;
    UCHAR actual = 0;
    // USBD_UrbAllocate zeroes public fields and retains its opaque bus context.
    urb->UrbHeader.Length = sizeof(_URB_CONTROL_GET_CONFIGURATION_REQUEST);
    urb->UrbHeader.Function = URB_FUNCTION_GET_CONFIGURATION;
    urb->UrbControlGetConfigurationRequest.TransferBufferLength = sizeof(actual);
    urb->UrbControlGetConfigurationRequest.TransferBuffer = &actual;
    status = SubmitUsb(registration, target, urb);
    if (NT_SUCCESS(status) && (actual != 5 ||
        urb->UrbControlGetConfigurationRequest.TransferBufferLength != sizeof(actual)))
        status = STATUS_DEVICE_CONFIGURATION_ERROR;
    // SDK _URB struct-size SAL follows wire Header.Length, not the full allocation.
    // USBD_UrbAllocate guarantees sizeof(URB); the completed request uses 136 bytes.
#pragma warning(suppress:6386)
    USBD_UrbFree(registration, urb);
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS SelectConfig5(USBD_HANDLE registration, WDFIOTARGET lowerTarget,
                      const UCHAR* descriptor, size_t length, Selection* result) {
    if (!result) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(result, sizeof(*result));
    if (!registration || !lowerTarget || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_PARAMETER;
    ConfigPlan plan{};
    if (!ParseConfig5(descriptor, length, plan)) return STATUS_DEVICE_DATA_ERROR;
    for (size_t f = 0; f < 2; ++f) {
        const UCHAR dataInterface = plan.dataInterfaceNumbers[f];
        if (length < sizeof(USB_INTERFACE_DESCRIPTOR) ||
            plan.inactiveDataOffsets[f] > length - sizeof(USB_INTERFACE_DESCRIPTOR) ||
            dataInterface >= RTL_NUMBER_OF(plan.interfaceOffsets) ||
            plan.interfaceOffsets[dataInterface] > length - sizeof(USB_INTERFACE_DESCRIPTOR))
            return STATUS_DEVICE_DATA_ERROR;
    }
    // Copy into mutable, aligned pool memory for the bus allocation API.
    auto* copy = static_cast<PUCHAR>(ExAllocatePool2(POOL_FLAG_NON_PAGED, length, '5CsO'));
    if (!copy) return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(copy, descriptor, length);
    USBD_INTERFACE_LIST_ENTRY list[7]{}; // terminating null entry
    for (size_t i = 0; i < 6; ++i) {
        size_t function = 0;
        while (function < RTL_NUMBER_OF(plan.dataInterfaceNumbers) &&
            plan.dataInterfaceNumbers[function] != i) ++function;
        const auto offset = function < RTL_NUMBER_OF(plan.dataInterfaceNumbers)
            ? plan.inactiveDataOffsets[function] : plan.interfaceOffsets[i];
        list[i].InterfaceDescriptor = reinterpret_cast<PUSB_INTERFACE_DESCRIPTOR>(
            copy + offset);
    }
    PURB urb = nullptr;
    auto status = USBD_SelectConfigUrbAllocateAndBuild(registration,
        reinterpret_cast<PUSB_CONFIGURATION_DESCRIPTOR>(copy), list, &urb);
    if (NT_SUCCESS(status)) {
        // A select-configuration URB builds real bus pipe handles, unlike EP0 SET_CONFIGURATION.
        status = SubmitUsb(registration, lowerTarget, urb);
        if (NT_SUCCESS(status)) {
            Selection selected{};
            RtlCopyMemory(selected.plannedAddresses, plan.bulkAddresses, sizeof(plan.bulkAddresses));
            selected.configuration = urb->UrbSelectConfiguration.ConfigurationHandle;
            for (size_t f = 0; f < 2; ++f) {
                // Keep the range visible here to the kernel static analyzer.
                if (length < sizeof(USB_INTERFACE_DESCRIPTOR) ||
                    plan.inactiveDataOffsets[f] > length - sizeof(USB_INTERFACE_DESCRIPTOR) ||
                    plan.dataInterfaceNumbers[f] >= RTL_NUMBER_OF(plan.interfaceOffsets) ||
                    plan.interfaceOffsets[plan.dataInterfaceNumbers[f]] > length - sizeof(USB_INTERFACE_DESCRIPTOR)) {
                    status = STATUS_DEVICE_DATA_ERROR; break;
                }
                RtlCopyMemory(&selected.dataDescriptors[f][0], copy + plan.inactiveDataOffsets[f], sizeof(USB_INTERFACE_DESCRIPTOR));
                RtlCopyMemory(&selected.dataDescriptors[f][1], copy + plan.interfaceOffsets[plan.dataInterfaceNumbers[f]], sizeof(USB_INTERFACE_DESCRIPTOR));
                selected.dataInterfaceNumbers[f] = plan.dataInterfaceNumbers[f];
                selected.ncmCapabilities[f] = plan.ncmCapabilities[f];
                selected.maxSegment[f] = plan.maxSegment[f];
            }
            const auto* wanted = plan.bulkAddresses;
            for (size_t i = 0; i < 6 && NT_SUCCESS(status); ++i) {
                auto* info = list[i].Interface;
                if (!info || info->InterfaceNumber != i ||
                    info->AlternateSetting != 0 || !info->InterfaceHandle ||
                    info->NumberOfPipes != list[i].InterfaceDescriptor->bNumEndpoints ||
                    info->Length < FIELD_OFFSET(USBD_INTERFACE_INFORMATION, Pipes) +
                        info->NumberOfPipes * sizeof(USBD_PIPE_INFORMATION)) {
                    status = STATUS_DEVICE_DATA_ERROR;
                    break;
                }
                selected.interfaces[i] = info->InterfaceHandle;
                for (ULONG pipe = 0; pipe < info->NumberOfPipes; ++pipe) {
                    const auto& p = info->Pipes[pipe];
                    if (i == 2 && p.PipeType == UsbdPipeTypeInterrupt &&
                        (p.EndpointAddress & 0x80) != 0 && p.PipeHandle &&
                        p.MaximumPacketSize >= 8) {
                        selected.ncm2Notify = p.PipeHandle;
                        selected.ncm2NotifyPacketSize = p.MaximumPacketSize;
                    }
                    for (size_t slot = 0; slot < 6; ++slot) {
                        const size_t owner = slot < 2 ? 1 : (slot < 4 ? 3 : 5);
                        if (i == owner && p.EndpointAddress == wanted[slot] &&
                            p.PipeType == UsbdPipeTypeBulk && p.PipeHandle) {
                            selected.bulk[slot] = p.PipeHandle;
                            selected.addresses[slot] = p.EndpointAddress;
                            selected.packetSizes[slot] = p.MaximumPacketSize;
                        }
                    }
                }
            }
            if (!selected.configuration) status = STATUS_DEVICE_DATA_ERROR;
            for (size_t slot = 0; slot < 2; ++slot)
                if (!selected.bulk[slot] || !selected.packetSizes[slot]) status = STATUS_DEVICE_DATA_ERROR;
            if (NT_SUCCESS(status)) status = VerifyConfiguration(registration, lowerTarget);
            if (NT_SUCCESS(status)) status = VerifyAlternate(registration, lowerTarget, plan.dataInterfaceNumbers[0], 0);
            if (NT_SUCCESS(status)) status = VerifyAlternate(registration, lowerTarget, plan.dataInterfaceNumbers[1], 0);
            if (NT_SUCCESS(status)) *result = selected;
        }
    }
    if (urb) USBD_UrbFree(registration, urb);
    ExFreePoolWithTag(copy, '5CsO');
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS SelectNcmData(USBD_HANDLE registration, WDFIOTARGET lowerTarget,
                       UCHAR function, Selection* selection) {
    if (!registration || !lowerTarget || !selection || function > 1 ||
        !selection->configuration || selection->dataAlternate[function] != 0 ||
        selection->dataInterfaceNumbers[function] >= RTL_NUMBER_OF(selection->interfaces) ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_PARAMETER;
    const size_t slot = 2 + 2 * function;
    const UCHAR number = selection->dataInterfaceNumbers[function];
    selection->bulk[slot] = selection->bulk[slot + 1] = nullptr;
    selection->addresses[slot] = selection->addresses[slot + 1] = 0;
    selection->packetSizes[slot] = selection->packetSizes[slot + 1] = 0;
    selection->interfaces[number] = nullptr;
    USBD_INTERFACE_LIST_ENTRY list{};
    list.InterfaceDescriptor = &selection->dataDescriptors[function][1];
    PURB urb = nullptr;
    auto status = USBD_SelectInterfaceUrbAllocateAndBuild(registration,
        selection->configuration, &list, &urb);
    if (NT_SUCCESS(status)) {
        status = SubmitUsb(registration, lowerTarget, urb);
        if (NT_SUCCESS(status)) {
            auto* info = list.Interface;
            if (!info || info->InterfaceNumber != number || info->AlternateSetting != 1 ||
                !info->InterfaceHandle || info->NumberOfPipes != 2 ||
                info->Length < FIELD_OFFSET(USBD_INTERFACE_INFORMATION, Pipes) + 2 * sizeof(USBD_PIPE_INFORMATION)) {
                status = STATUS_DEVICE_DATA_ERROR;
            } else {
                const auto* wanted = selection->plannedAddresses + slot;
                for (ULONG p = 0; p < 2; ++p) {
                    const auto& pipe = info->Pipes[p];
                    if (pipe.PipeType != UsbdPipeTypeBulk || !pipe.PipeHandle || !pipe.MaximumPacketSize) { status = STATUS_DEVICE_DATA_ERROR; break; }
                    const size_t which = pipe.EndpointAddress == wanted[0] ? 0 : 1;
                    if (pipe.EndpointAddress != wanted[which] || selection->bulk[slot + which]) { status = STATUS_DEVICE_DATA_ERROR; break; }
                    selection->bulk[slot + which] = pipe.PipeHandle;
                    selection->addresses[slot + which] = pipe.EndpointAddress;
                    selection->packetSizes[slot + which] = pipe.MaximumPacketSize;
                }
                if (!selection->bulk[slot] || !selection->bulk[slot + 1]) status = STATUS_DEVICE_DATA_ERROR;
                if (NT_SUCCESS(status)) {
                    selection->interfaces[number] = info->InterfaceHandle;
                    selection->dataAlternate[function] = 1;
                }
            }
        }
    }
    if (urb) USBD_UrbFree(registration, urb);
    if (NT_SUCCESS(status)) status = VerifyAlternate(registration, lowerTarget, number, 1);
    if (!NT_SUCCESS(status)) {
        selection->bulk[slot] = selection->bulk[slot + 1] = nullptr;
        selection->addresses[slot] = selection->addresses[slot + 1] = 0;
        selection->packetSizes[slot] = selection->packetSizes[slot + 1] = 0;
        selection->interfaces[number] = nullptr;
        // Caller discards the entire selection: the actual bus setting may have changed.
    }
    return status;
}
}
