"""Win32 facade tests: no handle enumeration, driver binding or USB request."""
import ctypes
import os
import threading
import unittest

from native_usb import NativeUsbError, WindowsBackend


class Overlapped(ctypes.Structure):
    _fields_ = [('internal', ctypes.c_size_t), ('internal_high', ctypes.c_size_t),
                ('offset', ctypes.c_uint32), ('offset_high', ctypes.c_uint32),
                ('event', ctypes.c_void_p)]


class Kernel:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.started = threading.Event()
        self.cancelled = threading.Event()
        self.drained = mode == 'inline'

    def CreateEventW(self, *args):
        self.calls.append('event_create')
        return 7

    def DeviceIoControl(self, handle, code, source, size, output, capacity, actual, overlap):
        self.calls.append('ioctl')
        self.output, self.actual = output, actual._obj
        if self.mode == 'inline':
            ctypes.memmove(output, b'abc', 3)
            self.actual.value = 3
            return 1
        ctypes.set_last_error(997)
        return 0

    def WaitForSingleObject(self, event, timeout):
        self.calls.append('wait')
        self.started.set()
        if self.mode == 'interrupt':
            raise KeyboardInterrupt()
        if self.mode == 'timeout':
            return 258
        if self.mode == 'close':
            if not self.cancelled.wait(2):
                raise RuntimeError('close did not cancel pending I/O')
        return 0

    def CancelIoEx(self, handle, overlap):
        self.calls.append('cancel_all' if overlap is None else 'cancel_one')
        self.cancelled.set()
        return 1

    def GetOverlappedResult(self, handle, overlap, actual, wait):
        self.calls.append('drain' if wait else 'result')
        self.drained = True
        if self.mode in ('timeout', 'interrupt', 'close', 'error'):
            ctypes.set_last_error(995)
            return 0
        ctypes.memmove(self.output, b'abc', 3)
        actual._obj.value = 3
        return 1

    def CloseHandle(self, handle):
        if not self.drained:
            raise RuntimeError('freed event/handle before pending completion drained')
        self.calls.append('event_close' if handle == 7 else 'handle_close')
        return 1


def client(mode):
    backend = WindowsBackend.__new__(WindowsBackend)
    backend.k = Kernel(mode)
    backend.Overlapped = Overlapped
    backend.handle = 8
    backend._condition = threading.Condition()
    backend._active = 0
    backend._closing = False
    return backend


@unittest.skipUnless(os.name == 'nt', 'ctypes Windows last-error API required')
class OverlappedTests(unittest.TestCase):
    def test_inline_completion_releases_only_event(self):
        backend = client('inline')
        self.assertEqual(backend.exchange(123, b'input', 32, 1000), b'abc')
        self.assertEqual(backend.k.calls, ['event_create', 'ioctl', 'event_close'])
        self.assertEqual(backend._active, 0)
        backend.close()
        self.assertEqual(backend.k.calls[-2:], ['cancel_all', 'handle_close'])

    def test_pending_completion_drains_before_free(self):
        backend = client('pending')
        self.assertEqual(backend.exchange(123, b'input', 32, 1000), b'abc')
        self.assertEqual(backend.k.calls, ['event_create', 'ioctl', 'wait', 'result', 'event_close'])
        self.assertEqual(backend._active, 0)

    def test_timeout_cancels_and_drains_without_retry(self):
        backend = client('timeout')
        with self.assertRaises(NativeUsbError):
            backend.exchange(123, b'input', 32, 1000)
        self.assertEqual(backend.k.calls, ['event_create', 'ioctl', 'wait', 'cancel_one', 'drain', 'event_close'])
        self.assertEqual(backend._active, 0)

    def test_python_interrupt_also_drains_before_free(self):
        backend = client('interrupt')
        with self.assertRaises(KeyboardInterrupt):
            backend.exchange(123, b'input', 32, 1000)
        self.assertEqual(backend.k.calls[-3:], ['cancel_one', 'drain', 'event_close'])
        self.assertEqual(backend._active, 0)

    def test_completed_error_exposes_no_partial_reply(self):
        backend = client('error')
        with self.assertRaises(NativeUsbError):
            backend.exchange(123, b'input', 32, 1000)
        self.assertEqual(backend.k.calls[-4:], ['result', 'cancel_one', 'drain', 'event_close'])
        self.assertEqual(backend._active, 0)

    def test_close_waits_for_active_exchange_and_rejects_new_calls(self):
        backend = client('close')
        errors = []
        def exchange():
            try:
                backend.exchange(123, b'input', 32, 1000)
            except NativeUsbError:
                pass
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=exchange)
        worker.start()
        self.assertTrue(backend.k.started.wait(2))
        backend.close()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(backend._active, 0)
        self.assertLess(backend.k.calls.index('cancel_all'), backend.k.calls.index('event_close'))
        self.assertLess(backend.k.calls.index('event_close'), backend.k.calls.index('handle_close'))
        before = list(backend.k.calls)
        with self.assertRaises(NativeUsbError):
            backend.exchange(123, b'input', 32, 1000)
        backend.close()
        self.assertEqual(backend.k.calls, before)


if __name__ == '__main__':
    unittest.main()
