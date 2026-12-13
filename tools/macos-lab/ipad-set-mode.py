"""Send Apple GET_MODE / SET_MODE to the imported iPad from the Oracle host.

Linux only, run as root on the exact measured node. Uses usbfs
USBDEVFS_CONTROL directly (vendor, device recipient, no interface claim).
Requests match public usbmuxd: GET_MODE 0x45 (4 bytes), SET_MODE 0x52 with the
desired mode in wIndex (1 byte reply). The iPad re-enumerates after SET_MODE.
"""
import argparse
import ctypes
import fcntl
import os
from pathlib import Path
import re
import stat


class CtrlTransfer(ctypes.Structure):
    _fields_ = [('bRequestType', ctypes.c_uint8), ('bRequest', ctypes.c_uint8),
                ('wValue', ctypes.c_uint16), ('wIndex', ctypes.c_uint16),
                ('wLength', ctypes.c_uint16), ('timeout', ctypes.c_uint32),
                ('data', ctypes.c_void_p)]


USBDEVFS_CONTROL = (3 << 30) | (ctypes.sizeof(CtrlTransfer) << 16) | (ord('U') << 8) | 0


def control(fd, request_type, request, value, index, length):
    buffer = ctypes.create_string_buffer(length)
    transfer = CtrlTransfer(request_type, request, value, index, length, 2000,
                            ctypes.cast(buffer, ctypes.c_void_p))
    count = fcntl.ioctl(fd, USBDEVFS_CONTROL, transfer)
    return buffer.raw[:count]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('node')
    parser.add_argument('--mode', type=int, choices=(1, 2, 3), default=3)
    parser.add_argument('--get-only', action='store_true')
    args = parser.parse_args()
    if args.node == 'auto':
        found = [f'/dev/bus/usb/{int((d / "busnum").read_text()):03d}/{int((d / "devnum").read_text()):03d}'
                 for d in Path('/sys/bus/usb/devices').iterdir()
                 if (d / 'idVendor').exists() and (d / 'idVendor').read_text().strip() == '05ac'
                 and (d / 'idProduct').read_text().strip() == '12ab']
        if len(found) != 1:
            raise SystemExit(f'Expected exactly one iPad, found {found}')
        args.node = found[0]
        print('node:', args.node)
    if not re.fullmatch(r'/dev/bus/usb/[0-9]{3}/[0-9]{3}', args.node):
        raise SystemExit('Expected an exact USB node')
    info = os.stat(args.node)
    sysfs = (Path('/sys/dev/char') / f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}').resolve(strict=True)
    if not stat.S_ISCHR(info.st_mode) or (sysfs / 'idVendor').read_text().strip() != '05ac' \
            or (sysfs / 'idProduct').read_text().strip() != '12ab':
        raise SystemExit('Node is not the measured iPad product')
    print('configurations:', (sysfs / 'bNumConfigurations').read_text().strip())
    fd = os.open(args.node, os.O_RDWR)
    try:
        print('GET_MODE:', control(fd, 0xc0, 0x45, 0, 0, 4).hex())
        if not args.get_only:
            print(f'SET_MODE {args.mode}:', control(fd, 0xc0, 0x52, 0, args.mode, 1).hex())
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()
