#pragma once
#include <ntddk.h>
#include <wdf.h>
extern "C" {
#include <usb.h>
#include <usbdlib.h>
}

namespace opensidecar::usb {
struct Selection {
    USBD_CONFIGURATION_HANDLE configuration;
    USBD_INTERFACE_HANDLE interfaces[6];
    // Configured bulk pipes: usbmux IN/OUT, NCM function 1 IN/OUT, function 2 IN/OUT.
    USBD_PIPE_HANDLE bulk[6];
    UCHAR addresses[6];
    UCHAR plannedAddresses[6]; // Validated descriptors, retained while NCM alt0 is inactive.
    USHORT packetSizes[6];
    USB_INTERFACE_DESCRIPTOR dataDescriptors[2][2]; // function, alternate 0/1
    UCHAR dataInterfaceNumbers[2];
    UCHAR dataAlternate[2];
    UCHAR ncmCapabilities[2];
    USHORT maxSegment[2];
    USBD_PIPE_HANDLE ncm2Notify;
    USHORT ncm2NotifyPacketSize;
};

// Caller owns the whole measured iPad's stack, has registered a USBD handle,
// validated VID/PID, quiesced every request, and retrieved a fresh config blob.
// PASSIVE_LEVEL, serialized with removal/configuration changes. On failure,
// discard all old pipe handles: the bus may already have changed configuration.
// Raw USBD handles are used; WDFUSBINTERFACE/WDFUSBPIPE from config 1 are invalid.
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS SelectConfig5(USBD_HANDLE registration, WDFIOTARGET lowerTarget,
                      const UCHAR* descriptor, size_t length, Selection* result);
// Initial configuration stages both NCM data interfaces at alt 0 for setup.
// Activate only after negotiation; caller must discard selection on failure.
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS SelectNcmData(USBD_HANDLE registration, WDFIOTARGET lowerTarget,
                       UCHAR function, Selection* selection);
}
