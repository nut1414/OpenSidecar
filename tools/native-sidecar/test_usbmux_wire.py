import datetime
import ipaddress
import json
import os
import plistlib
import ssl
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
import io
from unittest.mock import MagicMock, patch
import time

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False

from usbmux_wire import (ACK, CONTROL, FIN, MASK, RST, SETUP, SYN, TCP, VERSION,
                         Decoder, DirectMux, MuxError, decode_segment, encode_packet)


class Peer:
    """Independent synthetic peer. Never uses the production encoder/decoder."""
    def __init__(self, major=2, window=512, fragment=7, header_low=None):
        self.major = major
        self.version = 1
        self.window = window
        self.fragment = fragment
        self.header_low = header_low
        self.incoming = bytearray()
        self.outgoing = []
        self.seq = 0x12345670
        self.host_ack = 1
        self.device_mux_seq = 0
        self.body = bytearray()

    def pipe_sizes(self):
        return (512, 512, 0, 0, 0, 0)

    def emit(self, protocol, body):
        header = struct.pack("!II", protocol, (16 if self.version == 2 else 8) + len(body))
        if self.version == 2:
            header += struct.pack("!IHH", 0xfaceface, self.device_mux_seq, 9)
            self.device_mux_seq += 1
        self.incoming.extend(header + body)

    def segment(self, flags=ACK, payload=b"", ack=None):
        low = self.header_low if self.header_low is not None else (0xc if payload else 0)
        header = struct.pack("!HHIIBBHHH", 62078, 49153, self.seq,
                             self.host_ack if ack is None else ack, 0x50 | low, flags, self.window, 0, 0)
        self.emit(TCP, header + payload)
        self.seq = (self.seq + len(payload) + bool(flags & SYN) + bool(flags & FIN)) & MASK

    def write(self, slot, data, timeout_ms):
        assert slot == 1
        self.outgoing.append(data)
        if not data:
            return
        protocol, length = struct.unpack_from("!II", data)
        assert length == len(data)
        body = data[16 if self.version == 2 else 8:]
        if protocol == VERSION:
            assert data == bytes.fromhex("0000000000000014000000020000000000000000")
            self.emit(VERSION, struct.pack("!III", self.major, 0, 0))
            self.version = self.major
        elif protocol == SETUP:
            assert data == bytes.fromhex("0000000200000011feedface0000ffff07")
        elif protocol == TCP:
            source, destination, seq, ack, offset, flags, _, _, _ = struct.unpack_from("!HHIIBBHHH", body)
            assert (source, destination) == (49153, 62078)
            payload = body[(offset >> 4) * 4:]
            if flags == SYN:
                assert seq == 0
                self.segment(SYN | ACK)
            elif payload:
                assert seq == self.host_ack
                self.host_ack = (seq + len(payload)) & MASK
                self.body.extend(payload)
                self.segment(ACK)
                if len(self.body) >= 4:
                    size = struct.unpack_from("!I", self.body)[0]
                    if len(self.body) >= 4 + size:
                        query = plistlib.loads(self.body[4:4 + size])
                        assert query["Request"] == "QueryType"
                        reply = plistlib.dumps({"Request": "QueryType", "Type": "com.apple.mobile.lockdown"})
                        message = struct.pack("!I", len(reply)) + reply
                        for start in range(0, len(message), 23):
                            self.segment(ACK, message[start:start + 23])

    def read(self, slot, capacity, timeout_ms):
        assert slot == 0 and capacity == 16384
        if not self.incoming:
            raise MuxError("synthetic peer has no pending reply")
        size = min(len(self.incoming), self.fragment)
        result = bytes(self.incoming[:size]); del self.incoming[:size]
        return result, True


class MuxTests(unittest.TestCase):
    def test_handwritten_headers_and_all_fragment_boundaries(self):
        first = bytes.fromhex("0000000000000014000000020000000000000000")
        self.assertEqual(encode_packet(VERSION, struct.pack("!III", 2, 0, 0)), first)
        second = bytes.fromhex("0000000200000011feedface0000ffff07")
        self.assertEqual(encode_packet(SETUP, b"\x07", 2), second)
        for data, version in ((first, 1), (second, 2)):
            for split in range(len(data) + 1):
                decoder = Decoder(); decoder.add(data[:split]); packet = decoder.pop(version)
                if split < len(data):
                    self.assertIsNone(packet)
                    decoder.add(data[split:]); packet = decoder.pop(version)
                self.assertEqual(packet.protocol, VERSION if version == 1 else SETUP)
                self.assertEqual(packet.payload, data[8 if version == 1 else 16:])

    def test_device_marker_fragmented_synack_header(self):
        wire = bytes.fromhex("0000000600000024faceface00000000"
                             "f27ec00100000001000000015012ffff00000000")
        for split in range(len(wire) + 1):
            decoder = Decoder(); decoder.add(wire[:split]); packet = decoder.pop(2)
            if split < len(wire):
                self.assertIsNone(packet)
                decoder.add(wire[split:]); packet = decoder.pop(2)
            segment = decode_segment(packet.payload)
            self.assertEqual((segment.source, segment.destination, segment.flags), (62078, 49153, SYN | ACK))
            self.assertEqual(segment.acknowledgement, 1)
        # Device compatibility does not change host OUT encoding.
        self.assertEqual(encode_packet(TCP, b"", 2)[8:12], bytes.fromhex("feedface"))

    def test_dynamic_version_switch_inside_one_chunk(self):
        decoder = Decoder()
        decoder.add(bytes.fromhex("0000000000000014000000020000000000000000") +
                    encode_packet(CONTROL, b"\x07", 2, 1, 9))
        self.assertEqual(decoder.pop(1).protocol, VERSION)
        self.assertEqual(decoder.pop(2).rx_sequence, 9)

    def test_invalid_decoder_lengths_magic_and_terminal_state(self):
        for data in (struct.pack("!II", TCP, 7), struct.pack("!II", TCP, 65537),
                     struct.pack("!II", 0xffffffff, 8),
                     bytes.fromhex("0000000200000011000000000000ffff07")):
            decoder = Decoder(); decoder.add(data)
            with self.assertRaises(MuxError):
                decoder.pop(2 if len(data) == 17 else 1)
            with self.assertRaises(MuxError):
                decoder.add(b"x")
        with self.assertRaises(MuxError):
            encode_packet(TCP, b"x" * 49152, 2)
        decoder = Decoder()
        with self.assertRaises(MuxError):
            decoder.add(b"x" * 16385)

    def test_full_query_type_v1_v2_fragmented_and_coalesced(self):
        for version in (1, 2):
            for chunk in (7, 16384):
                peer = Peer(version, fragment=chunk)
                mux = DirectMux(peer)
                mux.negotiate(); mux.connect_lockdown()
                result = mux.query_type()
                self.assertTrue(result["lockdown_type_verified"])
                self.assertFalse(result["native_session_verified"])
                self.assertEqual(result["mux_version"], version)
                mux.close_stream()
                self.assertEqual(mux.state, "closed")

    def test_measured_mux_tcp_low_bits_and_invalid_offsets(self):
        header = bytes.fromhex('f27ec00100000001000000015c10ffff00000000')
        self.assertEqual(decode_segment(header + b'data').payload, b'data')
        # Independent 20-byte fixture for the newly observed offset dialect.
        new_header = bytes.fromhex('f27ec00100000001000000015110ffff00000000')
        self.assertEqual(decode_segment(new_header).payload, b'')
        self.assertEqual(decode_segment(new_header + b'data').payload, b'data')
        for low in range(16):
            mutated = bytearray(header); mutated[12] = 0x50 | low
            self.assertEqual(decode_segment(bytes(mutated) + b'data').payload, b'data')
        for offset in (0x10, 0x41, 0x71, 0xfc):
            mutated = bytearray(header); mutated[12] = offset
            with self.assertRaises(MuxError):
                decode_segment(bytes(mutated) + b'data')

    def test_ipad18_offset_across_fragmented_handshake_query_and_close(self):
        for version in (1, 2):
            for chunk in (1, 7, 16384):
                with self.subTest(version=version, chunk=chunk):
                    peer = Peer(version, fragment=chunk, header_low=1)
                    mux = DirectMux(peer)
                    mux.negotiate(); mux.connect_lockdown()
                    self.assertTrue(mux.query_type()['lockdown_type_verified'])
                    mux.close_stream()
                    self.assertEqual(mux.state, 'closed')

    def test_ipad18_offset_does_not_relax_connection_checks(self):
        peer = Peer(fragment=16384, header_low=1)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        peer.segment(ACK, b'data', ack=500)
        with self.assertRaisesRegex(MuxError, 'acknowledges unsent bytes'):
            mux.read_exact(4)
        self.assertEqual(mux.state, 'failed')

    def test_query_transport_error_is_not_mislabeled_as_plist(self):
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        with patch.object(mux, 'write'), patch.object(mux, 'read_exact',
                side_effect=[struct.pack('!I', 100), MuxError('measured transport failure')]):
            with self.assertRaisesRegex(MuxError, '^measured transport failure$'):
                mux.query_type()

    def test_window_limited_query_and_output_zlp(self):
        peer = Peer(window=1, fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        self.assertTrue(mux.query_type()["lockdown_type_verified"])
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        mux.write(b"x" * 476)  # Header16 + TCP20 + payload476 = 512; measured OUT packet.
        self.assertEqual(len(peer.outgoing[-2]), 512)
        self.assertEqual(peer.outgoing[-1], b"")

    def test_duplicate_payload_not_delivered_twice(self):
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        seq = peer.seq
        peer.segment(ACK, b"hello")
        peer.seq = seq
        peer.segment(ACK, b"hello")
        self.assertEqual(mux.read_exact(5), b"hello")
        mux._pump(time.monotonic() + 1)
        self.assertEqual(mux.received, b"")

    def test_gaps_and_unsent_ack_are_terminal(self):
        for gap, ack in ((1, 1), (0, 500)):
            peer = Peer(fragment=16384)
            mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
            peer.seq += gap
            peer.segment(ACK, b"hello", ack=ack)
            with self.assertRaises(MuxError):
                mux.read_exact(5)
            self.assertEqual(mux.state, "failed")
            before = len(peer.outgoing)
            with self.assertRaises(MuxError):
                mux.write(b"x")
            self.assertEqual(len(peer.outgoing), before)

    def test_device_error_rst_and_malformed_packet_omit_payload(self):
        for kind in ("control", "rst", "invalid"):
            peer = Peer(fragment=16384)
            mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
            if kind == "control":
                peer.emit(CONTROL, b"\x03private-device-name")
            elif kind == "rst":
                peer.segment(RST, b"private-device-name")
            else:
                peer.incoming.extend(struct.pack("!II", 99, 16) + b"\0" * 8)
            with self.assertRaises(Exception) as caught:
                mux.read_exact(1)
            self.assertNotIn("private-device-name", str(caught.exception))
            self.assertEqual(mux.state, "failed")

    def test_fin_and_tcp_header_bounds(self):
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        peer.segment(ACK | FIN, b"hello")
        self.assertEqual(mux.read_exact(5), b"hello")
        self.assertTrue(mux.eof)
        with self.assertRaises(MuxError):
            mux.read_exact(1)
        for size in range(20):
            with self.assertRaises(MuxError):
                decode_segment(b"\0" * size)

    def test_uncertain_out_and_zlp_are_never_retried(self):
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        original_write = peer.write

        def fail_zlp(slot, payload, timeout):
            if not payload:
                raise MuxError("uncertain ZLP")
            original_write(slot, payload, timeout)

        peer.write = fail_zlp
        with self.assertRaises(MuxError):
            mux.write(b"x" * 476)
        self.assertEqual(mux.state, "failed")
        count = len(peer.outgoing)
        with self.assertRaises(MuxError):
            mux.write(b"x" * 476)
        self.assertEqual(len(peer.outgoing), count)

    def test_mux_sequence_wrap_and_invalid_version(self):
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        mux.tx_sequence = 65535
        mux._tcp(ACK); mux._tcp(ACK)
        self.assertEqual(struct.unpack_from("!H", peer.outgoing[-2], 12)[0], 65535)
        self.assertEqual(struct.unpack_from("!H", peer.outgoing[-1], 12)[0], 0)
        self.assertEqual(struct.unpack_from("!H", peer.outgoing[-1], 14)[0], 9)
        peer = Peer(major=3, fragment=16384)
        mux = DirectMux(peer)
        with self.assertRaises(MuxError):
            mux.negotiate()
        self.assertEqual(mux.state, "failed")

    def test_stream_sequence_wrap_and_receive_window_reopens(self):
        peer = Peer(fragment=16384)
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        mux.tx_next = mux.tx_acked = peer.host_ack = 0xfffffff0
        mux.rx_next = peer.seq = 0xfffffff0
        mux.write(b"x" * 32)
        mux._pump(time.monotonic() + 1)
        self.assertEqual(mux.tx_next, 0x10)
        self.assertEqual(mux.tx_acked, 0x10)
        peer.segment(ACK, b"z" * 512)
        self.assertEqual(mux.read_exact(512), b"z" * 512)
        self.assertEqual(mux.rx_next, 0x1f0)
        last_tcp = peer.outgoing[-1][16:]
        self.assertEqual(struct.unpack_from("!H", last_tcp, 14)[0], 512)

    def test_probe_cleanup_does_not_claim_native_admission(self):
        import raw_usbmux_probe
        from native_usb import CONFIGURE, RELEASE
        session = MagicMock(); manager = MagicMock(); manager.__enter__.return_value = session
        mux = MagicMock(); mux.query_type.side_effect = MuxError("timeout")
        captured = io.StringIO()
        with patch.object(raw_usbmux_probe, "UsbSession", return_value=manager), \
                patch.object(raw_usbmux_probe, "DirectMux", return_value=mux), \
                patch("sys.argv", ["raw_usbmux_probe", "--prepare"]), redirect_stdout(captured):
            self.assertEqual(raw_usbmux_probe.main(), 1)
        self.assertEqual([call.args[0] for call in session.control.call_args_list], [CONFIGURE, RELEASE])
        mux.close_stream.assert_called_once()
        self.assertIn("native_session_verified=False", captured.getvalue())

    def test_lockdown_session_missing_pair_record_omits_udid(self):
        import raw_usbmux_lockdown_session as rls

        class PlainPeer(Peer):
            def __init__(self):
                super().__init__(fragment=16384)
                self.replies = {
                    ("QueryType", None): {"Request": "QueryType", "Type": "com.apple.mobile.lockdown"},
                    ("GetValue", "TrustedHostAttached"): {"Request": "GetValue", "Key": "TrustedHostAttached", "Value": False},
                    ("GetValue", "UniqueDeviceID"): {"Request": "GetValue", "Key": "UniqueDeviceID", "Value": "00008103-0011223344556677"},
                }

            def write(self, slot, data, timeout_ms):
                assert slot == 1
                self.outgoing.append(data)
                if not data:
                    return
                protocol, _ = struct.unpack_from("!II", data)
                body = data[16:] if self.version == 2 else data[8:]
                if protocol == VERSION:
                    self.emit(VERSION, struct.pack("!III", self.major, 0, 0))
                    self.version = self.major
                elif protocol == TCP:
                    _, _, seq, _, offset, flags, _, _, _ = struct.unpack_from("!HHIIBBHHH", body)
                    payload = body[(offset >> 4) * 4:]
                    if flags == SYN:
                        self.segment(SYN | ACK)
                    elif payload:
                        self.host_ack = (seq + len(payload)) & MASK
                        self.body.extend(payload)
                        self.segment(ACK)
                        while len(self.body) >= 4:
                            size = struct.unpack_from("!I", self.body)[0]
                            if len(self.body) < 4 + size:
                                break
                            req = plistlib.loads(bytes(self.body[4:4 + size]))
                            del self.body[:4 + size]
                            reply = self.replies[(req["Request"], req.get("Key"))]
                            raw = plistlib.dumps(reply)
                            self.segment(ACK, struct.pack("!I", len(raw)) + raw)

        peer = PlainPeer()
        mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
        with tempfile.TemporaryDirectory() as tmp:
            report = rls.run_lockdown_session(mux, lockdown_dir=tmp)
        self.assertTrue(report["lockdown_type_verified"])
        self.assertFalse(report["pair_record_found"])
        self.assertIs(report["trusted_host_attached_before"], False)
        self.assertNotIn("00008103", json.dumps(report))

    @unittest.skipUnless(_HAS_CRYPTOGRAPHY, "cryptography package required for synthetic TLS peer")
    def test_in_memory_tls_lockdown_session_roundtrip(self):
        import raw_usbmux_lockdown_session as rls

        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "opensidecar-test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )

        class TlsLockdownPeer(Peer):
            def __init__(self, srv_cert_file):
                super().__init__(fragment=16384)
                self.trusted = False
                self.tls_active = False
                self.srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                self.srv_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                self.srv_ctx.load_cert_chain(certfile=srv_cert_file)
                self.in_bio = ssl.MemoryBIO()
                self.out_bio = ssl.MemoryBIO()
                self.ssl_obj = self.srv_ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
                self.tls_handshake_done = False

            def _drain_tls_out(self):
                chunk = self.out_bio.read()
                if chunk:
                    for start in range(0, len(chunk), 137):
                        self.segment(ACK, chunk[start:start + 137])

            def _handle_plist(self, req):
                kind = req["Request"]
                if kind == "QueryType":
                    return {"Request": "QueryType", "Type": "com.apple.mobile.lockdown"}
                if kind == "GetValue":
                    k = req.get("Key")
                    if k == "TrustedHostAttached":
                        return {"Request": "GetValue", "Key": k, "Value": self.trusted}
                    if k == "UniqueDeviceID":
                        return {"Request": "GetValue", "Key": k, "Value": "00008103-AABBCCDDEEFF0011"}
                if kind == "ValidatePair":
                    raise AssertionError("legacy ValidatePair must not be sent")
                if kind == "StartSession":
                    self.tls_active = True
                    self.trusted = True
                    return {"Request": "StartSession", "SessionID": "SESSION-SECRET-1", "EnableSessionSSL": True}
                if kind == "StopSession":
                    return {"Request": "StopSession"}
                if kind == "StartService" and self.tls_handshake_done:
                    self.service_requests.append(req.get("Service"))
                    return {"Request": "StartService", "Port": 12345}
                return {"Request": kind, "Error": "Unsupported"}

            def _pump_app_bytes(self):
                while len(self.body) >= 4:
                    size = struct.unpack_from("!I", self.body)[0]
                    if len(self.body) < 4 + size:
                        break
                    req = plistlib.loads(bytes(self.body[4:4 + size]))
                    del self.body[:4 + size]
                    raw = plistlib.dumps(self._handle_plist(req))
                    framed = struct.pack("!I", len(raw)) + raw
                    if self.tls_active and self.tls_handshake_done:
                        self.ssl_obj.write(framed)
                        self._drain_tls_out()
                    else:
                        self.segment(ACK, framed)
                        if req["Request"] == "StartSession":
                            self.tls_active = True

            def write(self, slot, data, timeout_ms):
                assert slot == 1
                self.outgoing.append(data)
                if not data:
                    return
                protocol, _ = struct.unpack_from("!II", data)
                body = data[16:] if self.version == 2 else data[8:]
                if protocol == VERSION:
                    self.emit(VERSION, struct.pack("!III", self.major, 0, 0))
                    self.version = self.major
                elif protocol == TCP:
                    _, _, seq, _, offset, flags, _, _, _ = struct.unpack_from("!HHIIBBHHH", body)
                    payload = body[(offset >> 4) * 4:]
                    if flags == SYN:
                        self.segment(SYN | ACK)
                    elif payload:
                        self.host_ack = (seq + len(payload)) & MASK
                        self.segment(ACK)
                        if not self.tls_active:
                            self.body.extend(payload)
                            self._pump_app_bytes()
                        else:
                            self.in_bio.write(payload)
                            if not self.tls_handshake_done:
                                try:
                                    self.ssl_obj.do_handshake()
                                    self.tls_handshake_done = True
                                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                                    pass
                                self._drain_tls_out()
                            if self.tls_handshake_done:
                                while True:
                                    try:
                                        chunk = self.ssl_obj.read(4096)
                                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                                        break
                                    if not chunk:
                                        break
                                    self.body.extend(chunk)
                                self._pump_app_bytes()
                                self._drain_tls_out()

        with tempfile.TemporaryDirectory() as tmp:
            srv_pem_path = os.path.join(tmp, "srv.pem")
            with open(srv_pem_path, "wb") as handle:
                handle.write(cert_pem + b"\n" + key_pem)
            with open(os.path.join(tmp, "00008103aabbccddeeff0011.plist"), "wb") as handle:
                plistlib.dump({
                    "HostID": "HOST-ID-SECRET",
                    "SystemBUID": "SYSTEM-BUID-SECRET",
                    "HostCertificate": cert_pem,
                    "HostPrivateKey": key_pem,
                    "DeviceCertificate": cert_pem,
                    "RootCertificate": cert_pem,
                }, handle)
            peer = TlsLockdownPeer(srv_pem_path)
            mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
            report = rls.run_lockdown_session(mux, lockdown_dir=tmp)
            mux.close_stream()
            for names in (("notification_proxy",), ("afc",), ("notification_proxy", "afc")):
                peer = TlsLockdownPeer(srv_pem_path)
                peer.service_requests = []
                mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
                with patch.object(peer, "close", create=True) as release, patch.object(rls, "UsbSession") as reopen, patch("sys.stdin", io.StringIO("finish\n")), redirect_stdout(io.StringIO()) as events:
                    reopen.return_value.__enter__.return_value = peer
                    held = rls.run_lockdown_session(mux, lockdown_dir=tmp, hold=True, **{"start_" + name: True for name in names})
                    self.assertTrue(all(held[name + "_start_accepted"] for name in names))
                    service_ids = {"notification_proxy": "com.apple.mobile.notification_proxy", "afc": "com.apple.afc"}
                    self.assertEqual(peer.service_requests, [service_ids[name] for name in names])
                release.assert_called_once()
                self.assertTrue(json.loads(events.getvalue())["held_lockdown_ready"])
                self.assertTrue(all(held[k] for k in ("held_tls_readback_ok", "held_trusted_host_attached", "hold_release_requested", "stop_session_ok")))
                mux.close_stream()

        serialized = json.dumps(report)
        self.assertTrue(report["pair_record_found"])
        self.assertTrue(report["start_session_ok"])
        self.assertTrue(report["enable_session_ssl"])
        self.assertTrue(report["tls_handshake_ok"])
        self.assertIs(report["trusted_host_attached_before"], False)
        self.assertIs(report["trusted_host_attached_after"], True)
        self.assertTrue(report["stop_session_ok"])
        for secret in ("00008103", "HOST-ID-SECRET", "SYSTEM-BUID-SECRET", "SESSION-SECRET-1", "BEGIN CERTIFICATE"):
            self.assertNotIn(secret, serialized)

    def test_deferred_services_connect_and_exchange(self):
        import raw_usbmux_lockdown_session as rls

        class MultiPortPeer(Peer):
            def __init__(self):
                super().__init__(fragment=16384)
                self.trusted = False
                self.streams = {}
                self.np_commands = []
                self.afc_ops = []

            def _port_seg(self, src, dst, flags, payload=b"", seq=1, ack=1):
                hdr = struct.pack("!HHIIBBHHH", src, dst, seq, ack, 0x50, flags, 0x1000, 0, 0)
                self.emit(TCP, hdr + payload)

            def write(self, slot, data, timeout_ms):
                assert slot == 1
                self.outgoing.append(data)
                if not data:
                    return
                protocol, _ = struct.unpack_from("!II", data)
                body = data[16:] if self.version == 2 else data[8:]
                if protocol == VERSION:
                    self.emit(VERSION, struct.pack("!III", self.major, 0, 0))
                    self.version = self.major
                elif protocol == TCP:
                    src, dst, seq, _, offset, flags, _, _, _ = struct.unpack_from("!HHIIBBHHH", body)
                    payload = body[(offset >> 4) * 4:]
                    st = self.streams.setdefault((src, dst), {"seq": 1, "buf": bytearray()})
                    if flags == SYN:
                        self._port_seg(dst, src, SYN | ACK, seq=st["seq"], ack=seq + 1)
                        st["seq"] += 1
                    elif payload:
                        ack = (seq + len(payload)) & MASK
                        self._port_seg(dst, src, ACK, seq=st["seq"], ack=ack)
                        st["buf"].extend(payload)
                        if dst == 62078:
                            while len(st["buf"]) >= 4:
                                size = struct.unpack_from("!I", st["buf"])[0]
                                if len(st["buf"]) < 4 + size:
                                    break
                                req = plistlib.loads(bytes(st["buf"][4:4 + size]))
                                del st["buf"][:4 + size]
                                kind = req["Request"]
                                if kind == "QueryType":
                                    rep = {"Request": "QueryType", "Type": "com.apple.mobile.lockdown"}
                                elif kind == "GetValue" and req.get("Key") == "TrustedHostAttached":
                                    rep = {"Request": "GetValue", "Key": "TrustedHostAttached", "Value": self.trusted}
                                elif kind == "GetValue" and req.get("Key") == "UniqueDeviceID":
                                    rep = {"Request": "GetValue", "Key": "UniqueDeviceID", "Value": "00008103-AABBCCDDEEFF0011"}
                                elif kind == "StartSession":
                                    self.trusted = True
                                    rep = {"Request": "StartSession", "SessionID": "SESSION-SECRET-1", "EnableSessionSSL": False}
                                elif kind == "StartService":
                                    svc = req.get("Service")
                                    port = 49201 if svc == "com.apple.mobile.notification_proxy" else 49202
                                    rep = {"Request": "StartService", "Port": port, "EnableServiceSSL": False}
                                elif kind == "StopSession":
                                    rep = {"Request": "StopSession"}
                                else:
                                    rep = {"Request": kind, "Error": "Unsupported"}
                                raw = plistlib.dumps(rep)
                                framed = struct.pack("!I", len(raw)) + raw
                                self._port_seg(dst, src, ACK, framed, seq=st["seq"], ack=ack)
                                st["seq"] += len(framed)
                        elif dst == 49201:
                            while len(st["buf"]) >= 4:
                                size = struct.unpack_from("!I", st["buf"])[0]
                                if len(st["buf"]) < 4 + size:
                                    break
                                cmd = plistlib.loads(bytes(st["buf"][4:4 + size]))
                                del st["buf"][:4 + size]
                                self.np_commands.append(cmd)
                        elif dst == 49202 and len(st["buf"]) >= 40:
                            magic, entire_len, this_len, pnum, op = struct.unpack("<8sQQQQ", bytes(st["buf"][:40]))
                            del st["buf"][:40]
                            self.afc_ops.append((magic, entire_len, this_len, pnum, op))
                            secret_payload = b"DeviceName\x00SECRET-IPAD\x00"
                            reply = struct.pack("<8sQQQQ", b"CFA6LPAA", 40 + len(secret_payload), 40, pnum, 2) + secret_payload
                            self._port_seg(dst, src, ACK, reply, seq=st["seq"], ack=ack)
                            st["seq"] += len(reply)

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "00008103aabbccddeeff0011.plist"), "wb") as handle:
                plistlib.dump({"HostID": "HOST-ID", "SystemBUID": "BUID"}, handle)
            peer = MultiPortPeer()
            mux = DirectMux(peer); mux.negotiate(); mux.connect_lockdown()
            report = {}
            np_stream = rls._run_notification_proxy_exchange(mux, 49201, False, {}, report)
            afc_stream = rls._run_afc_exchange(mux, 49202, False, {}, report)
            self.assertTrue(report["notification_proxy_observe_sent"])
            self.assertTrue(report["afc_get_devinfo_ok"])
            self.assertEqual(report["afc_reply_op"], 2)
            self.assertEqual(len(peer.np_commands), 5)
            self.assertEqual(peer.afc_ops[0][4], 0x0b)
            self.assertNotIn("SECRET-IPAD", json.dumps(report))
            np_stream.close_stream()
            afc_stream.close_stream()
            mux.close_stream()


if __name__ == "__main__":
    unittest.main()
