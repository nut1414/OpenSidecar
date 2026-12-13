"""Read-only whole-device UsbDk probe of exactly one measured iPad (05ac:12ab).

Opening the device temporarily redirects it away from Apple's drivers. Always
closes the handle. No mode changes, configuration writes, pairing or services.
GET_CONFIGURATION is a real USB request: UsbDk's libusb configuration API is
a no-op/cached value and must not be used as proof of configuration selection.
"""
import argparse
import ctypes as C
import os
from pathlib import Path


class Descriptor(C.Structure):
    _fields_ = [("length", C.c_uint8), ("type", C.c_uint8),
                ("usb", C.c_uint16), ("cls", C.c_uint8),
                ("subcls", C.c_uint8), ("protocol", C.c_uint8),
                ("maxpacket", C.c_uint8), ("vid", C.c_uint16),
                ("pid", C.c_uint16), ("device", C.c_uint16),
                ("manufacturer", C.c_uint8), ("product", C.c_uint8),
                ("serial", C.c_uint8), ("configs", C.c_uint8)]


def probe(dll_path):
    helper_dir = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'UsbDk Runtime Library'
    # Official libusb loads the helper explicitly from Windows System32.
    system_helper = Path(os.environ['SystemRoot']) / 'System32/UsbDkHelper.dll'
    if not system_helper.is_file():
        raise RuntimeError('UsbDk installation is incomplete: System32/UsbDkHelper.dll is missing')
    with os.add_dll_directory(str(helper_dir)), os.add_dll_directory(str(dll_path.parent)):
        dll = C.CDLL(str(dll_path))
    ptr = C.c_void_p
    signatures = {
        'libusb_init': ([C.POINTER(ptr)], C.c_int),
        'libusb_set_option': ([ptr, C.c_int], C.c_int),
        'libusb_get_device_list': ([ptr, C.POINTER(C.POINTER(ptr))], C.c_ssize_t),
        'libusb_get_device_descriptor': ([ptr, C.POINTER(Descriptor)], C.c_int),
        'libusb_open': ([ptr, C.POINTER(ptr)], C.c_int),
        'libusb_close': ([ptr], None),
        'libusb_free_device_list': ([C.POINTER(ptr), C.c_int], None),
        'libusb_exit': ([ptr], None),
        'libusb_control_transfer': ([ptr, C.c_uint8, C.c_uint8, C.c_uint16,
                                     C.c_uint16, ptr, C.c_uint16, C.c_uint], C.c_int),
    }
    for name, (args, result) in signatures.items():
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, result

    def checked(label, result):
        print(label, result, flush=True)
        if result < 0:
            raise RuntimeError(f'{label}: libusb error {result}')
        return result

    def control(handle, request_type, request, value, index, size):
        buf = C.create_string_buffer(size)
        count = checked(f'control {request_type:02x}/{request:02x}',
                        dll.libusb_control_transfer(handle, request_type, request,
                                                   value, index, buf, size, 2000))
        return buf.raw[:count]

    ctx, handle, devices = ptr(), ptr(), C.POINTER(ptr)()
    checked('init', dll.libusb_init(C.byref(ctx)))
    try:
        checked('UsbDk backend', dll.libusb_set_option(ctx, 1))
        count = checked('device count', dll.libusb_get_device_list(ctx, C.byref(devices)))
        targets = []
        for i in range(count):
            d = Descriptor()
            checked('descriptor', dll.libusb_get_device_descriptor(devices[i], C.byref(d)))
            if (d.vid, d.pid) == (0x05ac, 0x12ab):
                targets.append(devices[i])
                print(f'iPad 05ac:12ab configurations={d.configs}', flush=True)
        if len(targets) != 1:
            raise RuntimeError(f'Expected exactly one measured iPad; found {len(targets)}')
        checked('whole-device open', dll.libusb_open(targets[0], C.byref(handle)))
        print('actual GET_CONFIGURATION:', control(handle, 0x80, 8, 0, 0, 1).hex(), flush=True)
        print('Apple GET_MODE:', control(handle, 0xc0, 0x45, 0, 0, 4).hex(), flush=True)
    finally:
        if handle:
            dll.libusb_close(handle)
            print('whole-device handle closed', flush=True)
        if devices:
            dll.libusb_free_device_list(devices, 1)
        dll.libusb_exit(ctx)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dll', type=Path, required=True)
    args = parser.parse_args()
    probe(args.dll.resolve(strict=True))
