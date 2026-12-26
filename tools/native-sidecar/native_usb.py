"""Persistent Windows diagnostic-driver client. No pairing or native auth.

Import is portable for offline ABI tests. WindowsBackend opens only our custom
device interface, never Apple's stack; constructing it does not bind a driver.
"""
from dataclasses import dataclass, replace
import ctypes
import os
import struct
import threading
import uuid

from ncm_codec import Parameters, Receiver, encode


def ioctl(function):
    return (0x22 << 16) | (3 << 14) | (function << 2)


QUERY, MODE3, CONFIGURE, NCM2, NCM4, RELEASE, START2, START4, READ, WRITE = \
    (ioctl(n) for n in range(0x800, 0x80a))
NCM_STATE = struct.Struct("<HHIIHHHHHBB")
PIPE_INFO = ioctl(0x80a)


class NativeUsbError(RuntimeError):
    pass


class BulkTransferError(NativeUsbError):
    """Completed bulk IOCTL carrying a failed USB transfer status envelope."""
    def __init__(self, operation_status, usb_status, actual):
        self.operation_status = operation_status
        self.usb_status = usb_status
        self.actual = actual
        super().__init__(f"bulk transfer failed: NTSTATUS 0x{operation_status:08x}, "
                         f"USBD 0x{usb_status:08x}")


@dataclass(frozen=True)
class State:
    format: int
    max_frame: int
    input_size: int
    output_size: int
    input_datagrams: int
    output_datagrams: int
    divisor: int
    remainder: int
    alignment: int
    crc: int
    alternate: int


@dataclass(frozen=True)
class Diagnostic:
    phase: int
    configuration: int
    endpoints: bytes
    ntb_parameters: bytes
    ncm: tuple[State, State]

    @classmethod
    def parse(cls, data):
        if len(data) != 116:
            raise NativeUsbError("diagnostic ABI length mismatch")
        size, version, status, phase, vid, pid, _, configuration, endpoints, _, mode_len, raw, raw_len = \
            struct.unpack_from("<IIIIHHBB6s4sI28sI", data)
        if size != 116 or version != 2 or (vid, pid) != (0x05ac, 0x12ab) or phase > 4 or mode_len > 4 or raw_len not in (0, 28):
            raise NativeUsbError("invalid diagnostic ABI")
        if status & 0x80000000:
            raise NativeUsbError(f"USB control failed: NTSTATUS 0x{status:08x}")
        states = tuple(State(*NCM_STATE.unpack_from(data, 68 + f * 24)) for f in range(2))
        if any(s.format > 1 or s.crc > 1 or s.alternate > 1 for s in states):
            raise NativeUsbError("invalid NCM state")
        return cls(phase, configuration, endpoints, raw[:raw_len], states)


class WindowsBackend:
    def __init__(self):
        if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise NativeUsbError("64-bit Windows (ARM64 or x64) is required")
        from ctypes import wintypes as w
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.s = ctypes.WinDLL("setupapi", use_last_error=True)

        class Interface(ctypes.Structure):
            _fields_ = [("size", w.DWORD), ("guid", ctypes.c_byte * 16),
                        ("flags", w.DWORD), ("reserved", ctypes.c_size_t)]

        class Overlapped(ctypes.Structure):
            _fields_ = [("internal", ctypes.c_size_t), ("internal_high", ctypes.c_size_t),
                        ("offset", w.DWORD), ("offset_high", w.DWORD), ("event", w.HANDLE)]

        self.Overlapped = Overlapped
        self.s.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, w.LPCWSTR, w.HWND, w.DWORD]
        self.s.SetupDiGetClassDevsW.restype = w.HANDLE
        self.s.SetupDiEnumDeviceInterfaces.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.POINTER(Interface)]
        self.s.SetupDiEnumDeviceInterfaces.restype = w.BOOL
        self.s.SetupDiGetDeviceInterfaceDetailW.argtypes = [w.HANDLE, ctypes.POINTER(Interface), ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
        self.s.SetupDiGetDeviceInterfaceDetailW.restype = w.BOOL
        self.s.SetupDiDestroyDeviceInfoList.argtypes = [w.HANDLE]
        self.s.SetupDiDestroyDeviceInfoList.restype = w.BOOL
        self.k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
        self.k.CreateFileW.restype = w.HANDLE
        self.k.CloseHandle.argtypes = [w.HANDLE]; self.k.CloseHandle.restype = w.BOOL
        self.k.CreateEventW.argtypes = [ctypes.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR]; self.k.CreateEventW.restype = w.HANDLE
        self.k.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.POINTER(Overlapped)]
        self.k.DeviceIoControl.restype = w.BOOL
        self.k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]; self.k.WaitForSingleObject.restype = w.DWORD
        self.k.CancelIoEx.argtypes = [w.HANDLE, ctypes.POINTER(Overlapped)]; self.k.CancelIoEx.restype = w.BOOL
        self.k.GetOverlappedResult.argtypes = [w.HANDLE, ctypes.POINTER(Overlapped), ctypes.POINTER(w.DWORD), w.BOOL]
        self.k.GetOverlappedResult.restype = w.BOOL
        self._condition = threading.Condition()
        self._active = 0
        self._closing = False
        invalid = ctypes.c_void_p(-1).value
        guid = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID("b7f8dc31-1723-4d9f-a512-90f811305c49").bytes_le)
        listing = self.s.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, 0x12)
        if listing == invalid:
            raise NativeUsbError(f"device enumeration failed: WinError {ctypes.get_last_error()}")
        paths = []
        try:
            for index in range(32):
                item = Interface(); item.size = ctypes.sizeof(item)
                if not self.s.SetupDiEnumDeviceInterfaces(listing, None, ctypes.byref(guid), index, ctypes.byref(item)):
                    if ctypes.get_last_error() != 259:
                        raise NativeUsbError("device interface enumeration failed")
                    break
                size = w.DWORD()
                self.s.SetupDiGetDeviceInterfaceDetailW(listing, ctypes.byref(item), None, 0, ctypes.byref(size), None)
                if ctypes.get_last_error() != 122 or not 8 <= size.value <= 65536:
                    raise NativeUsbError("invalid device detail size")
                detail = ctypes.create_string_buffer(size.value)
                ctypes.cast(detail, ctypes.POINTER(w.DWORD))[0] = 8
                if not self.s.SetupDiGetDeviceInterfaceDetailW(listing, ctypes.byref(item), detail, size, None, None):
                    raise NativeUsbError("device detail retrieval failed")
                path = detail.raw[4:].decode("utf-16-le").split("\0", 1)[0]
                paths.append(path)
            else:
                raise NativeUsbError("too many diagnostic interfaces")
        finally:
            self.s.SetupDiDestroyDeviceInfoList(listing)
        if len(paths) != 1:
            raise NativeUsbError(f"need one installed diagnostic iPad; found {len(paths)}")
        self.handle = self.k.CreateFileW(paths[0], 0xc0000000, 0, None, 3, 0x40000080, None)
        if self.handle == invalid:
            raise NativeUsbError(f"device open failed: WinError {ctypes.get_last_error()}")

    def exchange(self, code, payload, output_size, timeout_ms):
        from ctypes import wintypes as w
        with self._condition:
            if self._closing:
                raise NativeUsbError("device handle is closing")
            self._active += 1
        event = None
        pending = False
        try:
            event = self.k.CreateEventW(None, True, False, None)
            if not event:
                raise NativeUsbError("completion event creation failed")
            overlap = self.Overlapped(); overlap.event = event
            source = ctypes.create_string_buffer(payload) if payload else None
            output = ctypes.create_string_buffer(output_size)
            actual = w.DWORD()
            with self._condition:
                if self._closing:
                    raise NativeUsbError("device handle is closing")
                ok = self.k.DeviceIoControl(self.handle, code, source, len(payload), output, output_size, ctypes.byref(actual), ctypes.byref(overlap))
                pending = not ok and ctypes.get_last_error() == 997
            if not ok and ctypes.get_last_error() != 997:
                raise NativeUsbError(f"IOCTL failed: WinError {ctypes.get_last_error()}")
            if not ok:
                wait = self.k.WaitForSingleObject(event, timeout_ms + 5000)
                if wait != 0:
                    self.k.CancelIoEx(self.handle, ctypes.byref(overlap))
                    # Drain cancellation before freeing OVERLAPPED/event/buffers.
                    self.k.GetOverlappedResult(self.handle, ctypes.byref(overlap), ctypes.byref(actual), True)
                    pending = False
                    raise NativeUsbError("IOCTL wait failed or timed out; transport needs reset")
                if not self.k.GetOverlappedResult(self.handle, ctypes.byref(overlap), ctypes.byref(actual), False):
                    raise NativeUsbError(f"IOCTL completion failed: WinError {ctypes.get_last_error()}")
                pending = False
            if actual.value > output_size:
                raise NativeUsbError("driver returned an oversized reply")
            return output.raw[:actual.value]
        finally:
            if pending:
                self.k.CancelIoEx(self.handle, ctypes.byref(overlap))
                self.k.GetOverlappedResult(self.handle, ctypes.byref(overlap), ctypes.byref(actual), True)
            if event:
                self.k.CloseHandle(event)
            with self._condition:
                self._active -= 1
                self._condition.notify_all()

    def close(self):
        with self._condition:
            if self._closing:
                return
            self._closing = True
            self.k.CancelIoEx(self.handle, None)
            while self._active:
                self._condition.wait()
            self.k.CloseHandle(self.handle)


class UsbSession:
    def __init__(self, backend=None):
        self.backend = backend if backend is not None else WindowsBackend()

    def control(self, code=QUERY):
        if code not in (QUERY, MODE3, CONFIGURE, NCM2, NCM4, RELEASE, START2, START4):
            raise NativeUsbError("unsupported control operation")
        return Diagnostic.parse(self.backend.exchange(code, b"", 116, 60000))

    def _bulk(self, read, slot, length, timeout_ms, payload=b""):
        if (slot not in range(6) or (slot % 2 == 0) != read or
                not (1 if read else 0) <= length <= 1048576 or not 10 <= timeout_ms <= 30000):
            raise NativeUsbError("invalid bulk request")
        request = struct.pack("<IIII", 1, slot, length, timeout_ms) + payload
        reply = self.backend.exchange(READ if read else WRITE, request, 24 + (length if read else 0), timeout_ms)
        if len(reply) < 24:
            raise NativeUsbError("truncated bulk reply")
        version, status, usb_status, actual, flags, packet = struct.unpack_from("<IIIIII", reply)
        if version != 1 or actual > length or flags & ~1 or not 1 <= packet <= 1024:
            raise NativeUsbError("invalid bulk completion envelope")
        if status & 0x80000000 or usb_status & 0x80000000:
            if len(reply) != 24 or flags:
                raise NativeUsbError("failed bulk reply exposed unexpected payload or flags")
            raise BulkTransferError(status, usb_status, actual)
        if (len(reply) != 24 + (actual if read else 0) or
                bool(flags & 1) != bool(read and actual < length) or (not read and actual != length)):
            raise NativeUsbError("invalid bulk completion envelope")
        return reply[24:], bool(flags & 1)

    def read(self, slot, capacity=16384, timeout_ms=3000):
        return self._bulk(True, slot, capacity, timeout_ms)

    def pipe_sizes(self):
        reply = self.backend.exchange(PIPE_INFO, b"", 16, 3000)
        if len(reply) != 16:
            raise NativeUsbError("invalid pipe metadata length")
        version, *sizes = struct.unpack("<I6H", reply)
        if version != 1 or any(size not in (0, 8, 16, 32, 64, 512, 1024) for size in sizes):
            raise NativeUsbError("invalid pipe packet sizes")
        return tuple(sizes)

    def write(self, slot, payload, timeout_ms=3000):
        if not isinstance(payload, bytes):
            raise NativeUsbError("bulk payload must be bytes")
        self._bulk(False, slot, len(payload), timeout_ms, payload)

    def close(self):
        self.backend.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class NcmLink:
    """Attach to an already started link. No automatic mode/configuration writes."""
    def __init__(self, session: UsbSession, interface=4):
        if interface not in (2, 4):
            raise NativeUsbError("invalid NCM control interface")
        self.session = session
        reply = session.control(NCM2 if interface == 2 else NCM4)
        state = reply.ncm[0 if interface == 2 else 1]
        if reply.phase != 3 or reply.configuration != 5 or state.alternate != 1:
            raise NativeUsbError("NCM link was not negotiated and activated")
        parameters = Parameters.parse(reply.ntb_parameters)
        if not (2048 <= state.input_size <= parameters.incoming.size_cap and
                2048 <= state.output_size <= parameters.outgoing.size_cap and
                1514 <= state.max_frame <= 65535 and 0 <= state.input_datagrams <= 256 and
                1 <= state.output_datagrams <= parameters.outgoing.frame_cap and
                (state.divisor, state.remainder, state.alignment) ==
                (parameters.outgoing.divisor, parameters.outgoing.remainder, parameters.outgoing.alignment)):
            raise NativeUsbError("negotiated NCM limits conflict with device parameters")
        self.parameters = replace(parameters,
            incoming=replace(parameters.incoming, max_size=state.input_size, max_datagrams=state.input_datagrams),
            outgoing=replace(parameters.outgoing, max_size=state.output_size, max_datagrams=state.output_datagrams))
        self.bits = 32 if state.format else 16
        self.max_frame = state.max_frame
        self.crc = bool(state.crc)
        self.receiver = Receiver(self.parameters, bits=self.bits, crc=self.crc, max_frame=self.max_frame)
        self.slot = 2 if interface == 2 else 4
        self.sequence = 0
        self.failed = False

    def read(self, timeout_ms=3000):
        if self.failed:
            raise NativeUsbError("NCM link needs transport reset")
        try:
            chunk, boundary = self.session.read(self.slot, self.parameters.incoming.max_size, timeout_ms)
            return self.receiver.feed(chunk, short_packet=boundary)
        except Exception:
            self.failed = True
            raise

    def write(self, frames, timeout_ms=3000):
        if self.failed:
            raise NativeUsbError("NCM link needs transport reset")
        block = encode(frames, self.parameters, bits=self.bits, sequence=self.sequence,
                       crc=self.crc, max_frame=self.max_frame)
        try:
            self.session.write(self.slot + 1, block, timeout_ms)
            self.sequence = (self.sequence + 1) & 0xffff
        except Exception:
            self.failed = True
            raise  # An uncertain OUT must never be retried automatically.
