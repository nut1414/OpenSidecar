import io
import json
import threading
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import usb_coexistence_probe as probe
from native_usb import CONFIGURE, RELEASE, START2, START4


class CoexistenceTests(unittest.TestCase):
    def test_parallel_readers_drain_before_release(self):
        # A real barrier requires all three workers to overlap, independent of
        # scheduling. Control/setup or cleanup during a read fails this test.
        barrier = threading.Barrier(3, timeout=3)
        lock = threading.Lock()
        active = set()
        events = []
        session = MagicMock()

        def control(code):
            with lock:
                self.assertFalse(active)
                events.append(code)

        session.control.side_effect = control

        def link_factory(unused, interface):
            self.assertEqual(events, [CONFIGURE, START2, START4])
            def read(timeout):
                with lock:
                    active.add(interface)
                barrier.wait()
                with lock:
                    active.remove(interface)
                return [SimpleNamespace(frames=[b'\xff' * 6 + b'\x02\x00\x00\x00\x00\x01' + b'\x12\x34' + b'\x00' * 46])]
            return SimpleNamespace(read=read, receiver=SimpleNamespace(pending_bytes=0))

        mux = MagicMock()
        def negotiate():
            with lock:
                active.add('mux')
            barrier.wait()
        def query_type():
            with lock:
                active.remove('mux')
            return {"mux_version": 2, "lockdown_type_verified": True}
        mux.negotiate.side_effect = negotiate
        mux.query_type.side_effect = query_type
        def close_stream():
            with lock:
                self.assertFalse(active)
                events.append('stream_close')
        mux.close_stream.side_effect = close_stream
        with patch.object(probe, 'NcmLink', side_effect=link_factory), patch.object(probe, 'DirectMux', return_value=mux):
            result = probe.run(session, reads=1)
        self.assertTrue(result['coexistence_observed'])
        self.assertFalse(result['native_session_verified'])
        self.assertEqual(events, [CONFIGURE, START2, START4, 'stream_close', RELEASE])
        self.assertEqual(set(result['ncm']), {'2', '4'})
        self.assertNotIn('observed_addresses', json.dumps(result))

    def test_setup_failure_still_releases_without_bulk(self):
        session = MagicMock()
        session.control.side_effect = [None, RuntimeError('private-identity'), None]
        with patch.object(probe, 'NcmLink') as links, patch.object(probe, 'DirectMux') as mux:
            result = probe.run(session)
        links.assert_not_called()
        mux.assert_not_called()
        self.assertEqual([c.args[0] for c in session.control.call_args_list], [CONFIGURE, START2, RELEASE])
        self.assertEqual(result['cleanup'], 'deconfigured')
        self.assertNotIn('private-identity', json.dumps(result))

    def test_partial_evidence_survives_later_timeout(self):
        link = MagicMock()
        link.receiver.pending_bytes = 12
        link.read.side_effect = [
            [SimpleNamespace(frames=[b'\xff' * 6 + b'\x02\0\0\0\0\x01' + b'\x12\x34' + b'\0' * 46])],
            RuntimeError('secret-ip-address')]
        result = probe.observe(link, 4, 1000)
        self.assertEqual(result['frames'], 1)
        self.assertEqual(result['status'], 'inconclusive')
        self.assertEqual(result['partial_bytes'], 12)
        self.assertNotIn('secret-ip-address', json.dumps(result))
        self.assertEqual(link.read.call_count, 2)

    def test_mux_failure_and_release_failure_are_distinct(self):
        session = MagicMock()
        session.control.side_effect = [None, None, None, RuntimeError('private')]
        link = SimpleNamespace(read=lambda timeout: [], receiver=SimpleNamespace(pending_bytes=0))
        mux = MagicMock()
        mux.negotiate.side_effect = RuntimeError('private')
        with patch.object(probe, 'NcmLink', return_value=link), patch.object(probe, 'DirectMux', return_value=mux):
            result = probe.run(session, reads=1)
        self.assertEqual(result['usbmux']['status'], 'failed')
        self.assertFalse(result['coexistence_observed'])
        self.assertEqual(result['cleanup'], 'operator_recovery_required')
        mux.close_stream.assert_called_once()
        self.assertNotIn('private', json.dumps(result))

    def test_missing_driver_reports_no_native_success(self):
        output = io.StringIO()
        with patch.object(probe, 'UsbSession', side_effect=RuntimeError('private-device-path')), \
                patch('sys.argv', ['probe', '--prepare']), redirect_stdout(output):
            self.assertEqual(probe.main(), 1)
        result = json.loads(output.getvalue())
        self.assertEqual(result['status'], 'unavailable')
        self.assertFalse(result['native_session_verified'])
        self.assertNotIn('private-device-path', output.getvalue())


if __name__ == '__main__':
    unittest.main()
