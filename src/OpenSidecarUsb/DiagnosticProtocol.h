#pragma once
// Include ntddk.h in kernel, or Windows.h/winioctl.h in user mode, before this.
#include "Mode3Policy.h"
namespace opensidecar::usb {
inline constexpr GUID DiagnosticInterface =
    {0xb7f8dc31, 0x1723, 0x4d9f, {0xa5, 0x12, 0x90, 0xf8, 0x11, 0x30, 0x5c, 0x49}};
inline constexpr ULONG Query = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG Mode3 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG Configure5 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG Ncm2 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG Ncm4 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG Deconfigure = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG StartNcm2 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG StartNcm4 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG BulkRead = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG BulkWrite = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG QueryPipes = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80a, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG QueryLastControl = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80b, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
inline constexpr ULONG DrainNotify2 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80c, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
struct NotifyDrainReply {
    ULONG version; // 1
    ULONG drained;
    ULONG networkConnection;
    ULONG speedChange;
    ULONG other;
    ULONG lastStatus; // NTSTATUS of final read (STATUS_IO_TIMEOUT is normal end-of-drain)
    UCHAR pipePresent;
    UCHAR lastConnectValue; // 0xFF if none observed, else 0/1
    USHORT reserved;
};
static_assert(sizeof(NotifyDrainReply) == 28, "Notify drain ABI changed");
struct ControlTrace {
    ULONG version;
    ULONG operationStatus;
    ULONG usbStatus;
    ULONG requested;
    ULONG actual; // transferred bytes; metadata only on failure, payload only on success
    USHORT function;
    USHORT value;
    USHORT index;
    UCHAR request;
    UCHAR directionIn;
};
static_assert(sizeof(ControlTrace) == 28, "Control trace ABI changed");
struct PipeReply {
    ULONG version; // 1; cached bus metadata, no USB request
    USHORT packetSizes[6]; // zero for inactive data pipes
};
static_assert(sizeof(PipeReply) == 16, "Pipe metadata ABI changed");
inline constexpr ULONG BulkShortPacket = 1;
inline constexpr ULONG BulkMaximum = 1024 * 1024;
struct BulkRequest {
    ULONG version; // 1
    ULONG slot; // 0/1 usbmux IN/OUT, 2/3 NCM2 IN/OUT, 4/5 NCM4 IN/OUT
    ULONG length; // transfer capacity for IN, payload length for OUT
    ULONG timeoutMs; // 10..30000, kernel-enforced
};
struct BulkReply {
    ULONG version; // 1
    ULONG operationStatus; // NTSTATUS
    ULONG usbStatus; // USBD_STATUS, never a handle
    ULONG actual;
    ULONG flags; // BulkShortPacket only with proven successful IN short transfer
    ULONG packetSize;
};
static_assert(sizeof(BulkRequest) == 16 && sizeof(BulkReply) == 24, "Bulk ABI changed");
struct NcmState {
    USHORT format;
    USHORT maxFrame;
    ULONG inputSize;
    ULONG outputSize;
    USHORT inputDatagrams;
    USHORT outputDatagrams;
    USHORT outputDivisor;
    USHORT outputRemainder;
    USHORT outputAlignment;
    UCHAR crc;
    UCHAR alternate;
};
static_assert(sizeof(NcmState) == 24, "NCM ABI changed");
struct DiagnosticReply {
    ULONG size;
    ULONG version;
    ULONG operationStatus; // NTSTATUS bits, not Win32 error
    Phase phase;
    USHORT vid;
    USHORT pid;
    UCHAR configurationCount;
    UCHAR configuration;
    UCHAR bulkEndpoints[6]; // addresses only: never expose kernel handles
    UCHAR modeReply[4]; // raw Apple GET_MODE bytes, not an interpreted mode number
    ULONG modeReplyLength;
    UCHAR ntbParameters[28];
    ULONG ntbParametersLength;
    NcmState ncm[2]; // Published only after setup and actual select-interface success.
};
static_assert(sizeof(DiagnosticReply) == 116, "Diagnostic ABI changed");
}
