#pragma once

#if defined(OPENSIDECAR_MODE_FILTER_KERNEL)
#include <ntddk.h>
#include <wdm.h>
#else
#include <Windows.h>
#include <winioctl.h>
#endif

// Source-prototype ABI. This driver is intentionally not packaged or installed.
// The filter is intended for the iPad's MI_00/WPD function stack only.

inline constexpr ULONG IOCTL_OPENSIDECAR_MODE_FILTER_GET_MODE =
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_READ_ACCESS);
inline constexpr ULONG IOCTL_OPENSIDECAR_MODE_FILTER_SET_MODE3 =
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_WRITE_ACCESS);

inline constexpr ULONG OPENSIDECAR_MODE_FILTER_REPLY_VERSION = 3;
inline constexpr ULONG OPENSIDECAR_MODE_FILTER_REPLY_FLAG_SETMODE3_TRANSFER_INVOKED = 0x00000001;
inline constexpr ULONG OPENSIDECAR_MODE_FILTER_ATTACHMENT_TOKEN_BYTES = 16;

struct OpenSidecarModeFilterSetMode3Input
{
    // Bytes returned by the caller's last GET_MODE observation. The driver
    // performs a fresh GET_MODE and requires an exact match before SET_MODE3.
    UCHAR ExpectedModeReply[4];
    // Ephemeral token returned by GET_MODE; binds SET_MODE3 to that exact
    // DeviceContext even if another filter instance becomes the sole ready one.
    UCHAR ExpectedAttachmentToken[OPENSIDECAR_MODE_FILTER_ATTACHMENT_TOKEN_BYTES];
};

static_assert(sizeof(OpenSidecarModeFilterSetMode3Input) == 20);

enum class OpenSidecarModeFilterOperation : ULONG
{
    GetMode = 1,
    SetMode3 = 2,
};

// No stable device path/identity, serial, descriptor, pairing, or session
// payload is returned. AttachmentToken is a random per-DeviceContext value for
// local same-instance correlation only. ModeBeforeRequest and Data contain
// only bounded mode-command response bytes.
// The SETMODE3 flag is set immediately before invoking the vendor transfer API;
// true means its outcome may be ambiguous, not that the device accepted it.
struct OpenSidecarModeFilterReply
{
    ULONG Size;
    ULONG Version;
    ULONG Operation;
    LONG OperationStatus;
    ULONG BytesTransferred;
    ULONG ModeBeforeRequestBytes;
    ULONG Flags;
    UCHAR ModeBeforeRequest[4];
    UCHAR Data[4];
    // Random per-DeviceContext value. Kept only in service memory; never logged
    // or journaled. SET replies echo it only for the selected matching device.
    UCHAR AttachmentToken[OPENSIDECAR_MODE_FILTER_ATTACHMENT_TOKEN_BYTES];
};

static_assert(sizeof(OpenSidecarModeFilterReply) == 52);
