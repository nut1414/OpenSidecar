import struct
import unittest

from native_usb import (CONFIGURE, NCM4, NCM_STATE, QUERY, READ, WRITE,
                        PIPE_INFO, BulkTransferError, Diagnostic, NativeUsbError,
                        NcmLink, UsbSession)
from ncm_codec import Limits, Parameters, encode


PARAMETERS = struct.pack("<HHIHHHHIHHHH", 28, 3, 16384, 4, 0, 4, 0,
                         32768, 4, 0, 4, 16)
FRAME = b"\xff" * 6 + b"\x02\0\0\0\0\x01\x08\0" + b"test"


def diagnostic(status=0):
    prefix = struct.pack("<IIIIHHBB6s4sI28sI", 116, 2, status, 3, 0x05ac, 0x12ab,
                         5, 5, bytes.fromhex("830285038604"), b"\0" * 4, 4, PARAMETERS, 28)
    state = NCM_STATE.pack(1, 1514, 16384, 32768, 16, 16, 4, 0, 4, 0, 1)
    return prefix + state + state


class Backend:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []
        self.closed = False

    def exchange(self, *args):
        self.calls.append(args)
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response

    def close(self):
        self.closed = True


class ClientTests(unittest.TestCase):
    def test_cached_pipe_metadata(self):
        backend = Backend([struct.pack("<I6H", 1, 512, 512, 0, 0, 0, 0)])
        self.assertEqual(UsbSession(backend).pipe_sizes(), (512, 512, 0, 0, 0, 0))
        self.assertEqual(backend.calls[0][:3], (PIPE_INFO, b"", 16))
        for reply in (b"\0" * 15, struct.pack("<I6H", 2, 512, 512, 0, 0, 0, 0),
                      struct.pack("<I6H", 1, 511, 512, 0, 0, 0, 0)):
            with self.assertRaises(NativeUsbError):
                UsbSession(Backend([reply])).pipe_sizes()
    def test_diagnostic_abi_and_failure(self):
        state = Diagnostic.parse(diagnostic())
        self.assertEqual(state.ncm[1].format, 1)
        self.assertEqual(state.ntb_parameters, PARAMETERS)
        for size in range(116):
            with self.assertRaises(NativeUsbError):
                Diagnostic.parse(diagnostic()[:size])
        with self.assertRaises(NativeUsbError):
            Diagnostic.parse(diagnostic(0xc0000185))
        for offset, fmt, value in ((0, "<I", 68), (4, "<I", 1), (12, "<I", 5),
                                   (16, "<H", 0), (32, "<I", 5), (64, "<I", 27),
                                   (68, "<H", 2), (90, "<B", 2), (91, "<B", 2)):
            bad = bytearray(diagnostic()); struct.pack_into(fmt, bad, offset, value)
            with self.assertRaises(NativeUsbError):
                Diagnostic.parse(bytes(bad))

    def test_controls_never_add_automatic_writes(self):
        backend = Backend([diagnostic(), diagnostic()])
        with UsbSession(backend) as session:
            session.control()
            session.control(CONFIGURE)
        self.assertEqual([c[0] for c in backend.calls], [QUERY, CONFIGURE])
        self.assertTrue(backend.closed)

    def test_bulk_read_boundary_and_out_zlp(self):
        backend = Backend([struct.pack("<IIIIII", 1, 0, 0, 3, 1, 512) + b"abc",
                           struct.pack("<IIIIII", 1, 0, 0, 0, 0, 512)])
        session = UsbSession(backend)
        self.assertEqual(session.read(4, 4096), (b"abc", True))
        session.write(1, b"")
        self.assertEqual(backend.calls[0][:3], (READ, struct.pack("<IIII", 1, 4, 4096, 3000), 4120))
        self.assertEqual(backend.calls[1][:3], (WRITE, struct.pack("<IIII", 1, 1, 0, 3000), 24))

    def test_bulk_timeout_preserves_status_without_partial_payload(self):
        reply = struct.pack("<IIIIII", 1, 0xc00000b5, 0xc0010000, 0, 0, 512)
        session = UsbSession(Backend([reply]))
        with self.assertRaises(BulkTransferError) as caught:
            session.read(4, 4096, 3000)
        self.assertEqual(caught.exception.operation_status, 0xc00000b5)
        self.assertEqual(caught.exception.usb_status, 0xc0010000)
        self.assertEqual(caught.exception.actual, 0)

    def test_failed_bulk_reports_partial_count_but_rejects_payload(self):
        reply = struct.pack("<IIIIII", 1, 0xc00000b5, 0xc0010000, 73, 0, 512)
        with self.assertRaises(BulkTransferError) as caught:
            UsbSession(Backend([reply])).read(4, 4096, 3000)
        self.assertEqual(caught.exception.actual, 73)
        with self.assertRaisesRegex(NativeUsbError, 'unexpected payload'):
            UsbSession(Backend([reply + b'x' * 73])).read(4, 4096, 3000)

    def test_full_read_is_not_short_packet_evidence(self):
        response = struct.pack("<IIIIII", 1, 0, 0, 512, 0, 512) + b"x" * 512
        self.assertEqual(UsbSession(Backend([response])).read(0, 512), (b"x" * 512, False))

    def test_bulk_validation_and_invalid_completion(self):
        backend = Backend([]); session = UsbSession(backend)
        for slot, length, timeout in ((1, 512, 3000), (6, 512, 3000), (0, 0, 3000),
                                     (0, 1048577, 3000), (0, 512, 9), (0, 512, 30001)):
            with self.assertRaises(NativeUsbError):
                session.read(slot, length, timeout)
        self.assertEqual(backend.calls, [])
        for fields in ((1, 0, 0, 513, 1, 512), (1, 0, 0, 0, 0, 512),
                       (1, 0, 0, 0, 1, 0), (2, 0, 0, 0, 1, 512),
                       (1, 0xc0000185, 0, 0, 0, 512), (1, 0, 0xc0000004, 0, 0, 512)):
            with self.assertRaises(NativeUsbError):
                UsbSession(Backend([struct.pack("<IIIIII", *fields)])).read(0, 512)
        with self.assertRaises(NativeUsbError):
            UsbSession(Backend([b"\0" * 23])).read(0, 512)
        with self.assertRaises(NativeUsbError):
            UsbSession(Backend([struct.pack("<IIIIII", 1, 0, 0, 0, 0, 512)])).write(1, b"abc")

    def test_link_integrates_codec_and_driver_boundaries(self):
        parameters = Parameters(3, Limits(16384, 4, 0, 4), Limits(32768, 4, 0, 4, 16))
        packet = encode([FRAME], parameters, bits=32)
        backend = Backend([diagnostic(), struct.pack("<IIIIII", 1, 0, 0, len(packet), 1, 512) + packet,
                           struct.pack("<IIIIII", 1, 0, 0, len(packet), 0, 512)])
        link = NcmLink(UsbSession(backend), 4)
        self.assertEqual(link.read()[0].frames, (FRAME,))
        link.write([FRAME])
        self.assertEqual(link.sequence, 1)
        self.assertEqual([c[0] for c in backend.calls], [NCM4, READ, WRITE])
        sent = backend.calls[2][1]
        self.assertEqual(sent[16:], packet)
        self.assertEqual(struct.unpack_from("<I", sent, 4)[0], 5)

    def test_read_error_is_terminal_and_never_retried(self):
        backend = Backend([diagnostic(), NativeUsbError("USB timeout")])
        link = NcmLink(UsbSession(backend))
        with self.assertRaises(NativeUsbError):
            link.read()
        with self.assertRaises(NativeUsbError):
            link.read()
        with self.assertRaises(NativeUsbError):
            link.write([FRAME])
        self.assertEqual(len(backend.calls), 2)

    def test_uncertain_out_not_retried_or_sequence_advanced(self):
        backend = Backend([diagnostic(), NativeUsbError("USB canceled")])
        link = NcmLink(UsbSession(backend))
        with self.assertRaises(NativeUsbError):
            link.write([FRAME])
        self.assertEqual(link.sequence, 0)
        with self.assertRaises(NativeUsbError):
            link.write([FRAME])
        self.assertEqual(len(backend.calls), 2)

    def test_link_rejects_conflicting_negotiated_state(self):
        for offset, fmt, value in ((68 + 24 + 4, "<I", 32768),
                                   (68 + 24 + 8, "<I", 65536),
                                   (68 + 24 + 18, "<H", 1),
                                   (68 + 24 + 23, "<B", 0)):
            bad = bytearray(diagnostic()); struct.pack_into(fmt, bad, offset, value)
            with self.assertRaises(NativeUsbError):
                NcmLink(UsbSession(Backend([bytes(bad)])))


if __name__ == "__main__":
    unittest.main()
