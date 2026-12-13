"""Read an attached iPad's descriptors on Windows via its parent hub.

Uses IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION on the hub device interface,
like Microsoft's USBView. Writes device + every configuration descriptor to a
file usable by usb_descriptors.py. It sends only standard GET_DESCRIPTOR
requests and makes no USB mode, configuration, or driver changes. Opening the
parent hub may still be restricted by the current process's Windows permissions.
"""
import argparse
import ctypes
from ctypes import wintypes
import re
import struct

cfgmgr = ctypes.WinDLL('cfgmgr32')
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.CreateFileW.restype = wintypes.HANDLE

IOCTL_GET_DESCRIPTOR = 0x220410
GUID_DEVINTERFACE_USB_HUB = '{f18a0e88-c30c-11d0-8815-00a0c906bed8}'
DEVPKEY_Device_Parent = ('{4340a6c5-93fa-4706-972c-7b648008a5a7}', 8)
DEVPKEY_Device_Address = ('{a45c254e-df1c-4efd-8020-67d146a850e0}', 30)


class GUID(ctypes.Structure):
    _fields_ = [('a', ctypes.c_uint32), ('b', ctypes.c_uint16), ('c', ctypes.c_uint16), ('d', ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text):
        h = text.strip('{}').replace('-', '')
        return cls(int(h[0:8], 16), int(h[8:12], 16), int(h[12:16], 16),
                   (ctypes.c_ubyte * 8)(*bytes.fromhex(h[16:])))


class DEVPROPKEY(ctypes.Structure):
    _fields_ = [('fmtid', GUID), ('pid', ctypes.c_uint32)]


def devnode(instance):
    node = wintypes.DWORD()
    if cfgmgr.CM_Locate_DevNodeW(ctypes.byref(node), instance, 0):
        raise OSError(f'device not present: {instance}')
    return node


def prop(instance, key):
    k = DEVPROPKEY(GUID.parse(key[0]), key[1])
    kind, size = wintypes.ULONG(), wintypes.ULONG(0)
    node = devnode(instance)
    cfgmgr.CM_Get_DevNode_PropertyW(node, ctypes.byref(k), ctypes.byref(kind), None, ctypes.byref(size), 0)
    buf = ctypes.create_string_buffer(size.value)
    if cfgmgr.CM_Get_DevNode_PropertyW(node, ctypes.byref(k), ctypes.byref(kind), buf, ctypes.byref(size), 0):
        raise OSError('property read failed')
    if kind.value == 0x12:  # DEVPROP_TYPE_STRING
        return buf.raw.decode('utf-16-le').rstrip('\0')
    return struct.unpack('<I', buf.raw[:4])[0]


def hub_path(hub_instance):
    guid, size = GUID.parse(GUID_DEVINTERFACE_USB_HUB), wintypes.ULONG()
    cfgmgr.CM_Get_Device_Interface_List_SizeW(ctypes.byref(size), ctypes.byref(guid), hub_instance, 0)
    buf = ctypes.create_unicode_buffer(size.value)
    if cfgmgr.CM_Get_Device_Interface_ListW(ctypes.byref(guid), hub_instance, buf, size.value, 0):
        raise OSError('hub interface lookup failed')
    return buf.value


def get_descriptor(handle, port, kind, index, length):
    request = struct.pack('<IBBHHH', port, 0x80, 6, (kind << 8) | index, 0, length) + bytes(length)
    out = ctypes.create_string_buffer(request, len(request))
    returned = wintypes.DWORD()
    if not kernel32.DeviceIoControl(handle, IOCTL_GET_DESCRIPTOR, out, len(request), out, len(request),
                                    ctypes.byref(returned), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return out.raw[12:returned.value]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('instance', help=r'e.g. USB\VID_05AC&PID_12AB\<serial>')
    parser.add_argument('output')
    args = parser.parse_args()
    if not re.match(r'^USB\\VID_05AC&PID_12AB\\', args.instance, re.I):
        raise SystemExit('Expected the iPad composite device instance')
    port = prop(args.instance, DEVPKEY_Device_Address)
    path = hub_path(prop(args.instance, DEVPKEY_Device_Parent))
    # IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION is FILE_ANY_ACCESS, so
    # request no generic file access. Avoid asking for GENERIC_WRITE just to
    # issue the read-only GET_DESCRIPTOR IOCTL.
    handle = kernel32.CreateFileW(path, 0, 3, None, 3, 0, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        device = get_descriptor(handle, port, 1, 0, 18)
        blob = bytearray(device)
        for index in range(device[17]):
            total = struct.unpack_from('<H', get_descriptor(handle, port, 2, index, 9), 2)[0]
            blob += get_descriptor(handle, port, 2, index, total)
    finally:
        kernel32.CloseHandle(handle)
    open(args.output, 'wb').write(blob)
    print(f'port {port}: {device[17]} configurations, {len(blob)} bytes -> {args.output}')


if __name__ == '__main__':
    main()
