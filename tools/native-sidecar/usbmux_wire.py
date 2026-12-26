"""Direct USB mux framing and a bounded single lockdownd diagnostic stream.

Wire fields were reviewed against public usbmuxd device.c/usb.h. This is not the
little-endian local usbmux socket protocol. No pairing, SSL session or private
service is started. A successful QueryType is NOT native Sidecar admission.
"""
from dataclasses import dataclass
import ctypes
import os
import plistlib
import struct
import time

from native_usb import UsbSession

VERSION, CONTROL, SETUP, TCP = 0, 1, 2, 6
MAX_PACKET, MAX_OUT, MAX_BUFFER = 65536, 49152, 131072
SYN, RST, ACK, FIN, PSH = 2, 4, 16, 1, 8
MASK = 0xffffffff


class MuxError(ValueError):
    pass


@dataclass(frozen=True)
class Packet:
    protocol: int
    payload: bytes
    tx_sequence: int = 0
    rx_sequence: int = 0


def encode_packet(protocol, payload, version=1, tx_sequence=0, rx_sequence=0xffff):
    if version not in (1, 2) or protocol not in (VERSION, CONTROL, SETUP, TCP) or not isinstance(payload, bytes):
        raise MuxError("invalid mux packet")
    if not 0 <= tx_sequence <= 65535 or not 0 <= rx_sequence <= 65535:
        raise MuxError("invalid mux sequence")
    size = (16 if version == 2 else 8) + len(payload)
    if size > MAX_OUT:
        raise MuxError("mux OUT packet exceeds limit")
    header = struct.pack("!II", protocol, size)
    if version == 2:
        header += struct.pack("!IHH", 0xfeedface, tx_sequence, rx_sequence)
    return header + payload


class Decoder:
    def __init__(self):
        self.buffer = bytearray()
        self.failed = False

    def add(self, chunk):
        if self.failed:
            raise MuxError("mux decoder needs transport reset")
        if not isinstance(chunk, bytes) or len(chunk) > 16384 or len(self.buffer) + len(chunk) > MAX_PACKET + 16384:
            self.failed = True; self.buffer.clear()
            raise MuxError("mux input budget exceeded")
        self.buffer.extend(chunk)

    def pop(self, version=1):
        if self.failed:
            raise MuxError("mux decoder needs transport reset")
        try:
            if version not in (1, 2):
                raise MuxError("invalid mux version")
            if len(self.buffer) < 8:
                return None
            protocol, size = struct.unpack_from("!II", self.buffer)
            header = 16 if version == 2 else 8
            if protocol not in (VERSION, CONTROL, SETUP, TCP) or not header <= size <= MAX_PACKET:
                raise MuxError("invalid mux protocol or length")
            if len(self.buffer) < size:
                return None
            tx = rx = 0
            if version == 2:
                magic, tx, rx = struct.unpack_from("!IHH", self.buffer, 8)
                # Measured Apple device-to-host marker is FACEFACE. FEEDFACE is
                # the host marker, also retained for existing reference fixtures.
                if magic not in (0xfaceface, 0xfeedface):
                    raise MuxError(f"invalid mux v2 magic: 0x{magic:08x} (protocol={protocol}, length={size})")
            packet = Packet(protocol, bytes(self.buffer[header:size]), tx, rx)
            del self.buffer[:size]
            return packet
        except MuxError:
            self.failed = True; self.buffer.clear()
            raise


@dataclass(frozen=True)
class Segment:
    source: int
    destination: int
    sequence: int
    acknowledgement: int
    flags: int
    window: int
    payload: bytes


def decode_segment(data):
    if len(data) < 20:
        raise MuxError("truncated mux TCP header")
    source, destination, seq, ack, offset, flags, window, _, _ = struct.unpack_from("!HHIIBBHHH", data)
    size = (offset >> 4) * 4
    # This is Apple's mux TCP-like header, not an IP TCP segment. Live
    # QueryType on the two measured iPads used 0x5c, 0x51 and 0x59. Public
    # usbmuxd device.c extracts a fixed tcphdr-sized header without interpreting
    # these low bits. Ignore this non-semantic nibble; keep length checks
    # and connection validation rather than interpreting them as IP TCP flags.
    if not 20 <= size <= min(60, len(data)) or not source or not destination:
        raise MuxError(f"invalid mux TCP header (length={len(data)}, offset=0x{offset:02x}, source_port={source}, destination_port={destination})")
    # There is no IP pseudo-header on this transport; the reference host leaves
    # TCP checksum zero and uses an implicit 8-bit window scale.
    return Segment(source, destination, seq, ack, flags, window << 8, data[size:])


class MuxStream:
    """One TCP-like stream multiplexed over a negotiated DirectMux."""

    def __init__(self, mux, source_port, destination_port):
        self.mux = mux
        self.source_port = source_port
        self.destination_port = destination_port
        self.state = "new"
        self.tx_next = self.tx_acked = self.rx_next = 0
        self.peer_window = 0
        self.received = bytearray()
        self.eof = False
        self._tls = None

    def _fail(self, message):
        self.state = "failed"
        if self is self.mux._primary:
            self.mux.state = "failed"
        raise MuxError(message)

    def _tcp(self, flags, payload=b""):
        window = max(0, (MAX_BUFFER - len(self.received)) >> 8)
        header = struct.pack("!HHIIBBHHH", self.source_port, self.destination_port,
                             self.tx_next, self.rx_next, 0x50, flags, window, 0, 0)
        self.mux._send(TCP, header + payload)

    def connect(self):
        if self.mux.state in ("new", "negotiating", "failed", "closed"):
            self._fail("mux version must be negotiated before connect")
        self.state = "connecting"
        self._tcp(SYN)
        self.tx_next = 1
        deadline = time.monotonic() + self.mux.timeout_ms / 1000
        while True:
            segment = self.mux._next_segment_for(self.source_port, self.destination_port, deadline)
            if segment is not None:
                break
        if segment.flags != SYN | ACK or segment.acknowledgement != 1 or segment.payload:
            self._fail("invalid mux SYN acknowledgement")
        self.rx_next = (segment.sequence + 1) & MASK
        self.tx_acked = 1
        self.peer_window = segment.window
        self._tcp(ACK)
        self.state = "connected"

    def _handle_segment(self, segment):
        if segment.flags & RST:
            self._fail("mux connection reset (reason omitted)")
        if not segment.flags & ACK or segment.flags & ~(ACK | PSH | FIN):
            self._fail("unexpected mux TCP flags")
        advance = (segment.acknowledgement - self.tx_acked) & MASK
        inflight = (self.tx_next - self.tx_acked) & MASK
        if advance <= inflight:
            self.tx_acked = segment.acknowledgement
            self.peer_window = segment.window
        elif advance < 0x80000000:
            self._fail("mux TCP acknowledges unsent bytes")
        payload = segment.payload
        delta = (segment.sequence - self.rx_next) & MASK
        if delta and payload:
            if delta < 0x80000000:
                self._fail("unexpected mux TCP sequence gap")
            behind = (self.rx_next - segment.sequence) & MASK
            if behind > MAX_BUFFER:
                self._fail("mux TCP sequence outside receive budget")
            payload = payload[min(behind, len(payload)):]
        if len(self.received) + len(payload) > MAX_BUFFER:
            self._fail("mux TCP receive budget exceeded")
        self.received.extend(payload)
        self.rx_next = (self.rx_next + len(payload)) & MASK
        if segment.flags & FIN:
            if (segment.sequence + len(segment.payload)) & MASK != self.rx_next:
                self._fail("out-of-sequence mux FIN")
            self.rx_next = (self.rx_next + 1) & MASK
            self.eof = True
        if segment.payload or segment.flags & FIN:
            self._tcp(ACK)

    def _pump(self, deadline):
        segment = self.mux._next_segment_for(self.source_port, self.destination_port, deadline)
        self._handle_segment(segment)

    def write(self, data):
        if self.state != "connected" or self.eof or not isinstance(data, bytes) or len(data) > MAX_BUFFER:
            self._fail("invalid mux stream write")
        deadline = time.monotonic() + self.mux.timeout_ms / 1000
        position = 0
        while position < len(data):
            if time.monotonic() >= deadline:
                self._fail("mux write deadline exceeded")
            inflight = (self.tx_next - self.tx_acked) & MASK
            available = min(max(0, self.peer_window - inflight), MAX_OUT - 36, MAX_BUFFER - inflight)
            if not available:
                self._pump(deadline)
                if self.eof:
                    self._fail("peer closed before stream write")
                continue
            count = min(len(data) - position, available)
            self._tcp(ACK, data[position:position + count])
            self.tx_next = (self.tx_next + count) & MASK
            position += count

    def read_exact(self, size):
        if self.state != "connected" or not 0 <= size <= MAX_BUFFER:
            self._fail("invalid mux stream read")
        deadline = time.monotonic() + self.mux.timeout_ms / 1000
        while len(self.received) < size:
            if self.eof:
                self._fail("peer closed before complete reply")
            self._pump(deadline)
        previous_window = (MAX_BUFFER - len(self.received)) >> 8
        data = bytes(self.received[:size]); del self.received[:size]
        if (MAX_BUFFER - len(self.received)) >> 8 > previous_window:
            self._tcp(ACK)
        return data

    def read_some(self, deadline=None):
        if self.state != "connected":
            self._fail("invalid mux stream read")
        if deadline is None:
            deadline = time.monotonic() + self.mux.timeout_ms / 1000
        while not self.received:
            if self.eof:
                return b""
            self._pump(deadline)
        previous_window = (MAX_BUFFER - len(self.received)) >> 8
        data = bytes(self.received)
        self.received.clear()
        if (MAX_BUFFER - len(self.received)) >> 8 > previous_window:
            self._tcp(ACK)
        return data

    def enable_ssl_session(self, host_cert_pem, host_key_pem):
        if self.state != "connected" or self._tls is not None:
            self._fail("invalid stream state for TLS upgrade")
        self._tls = _InMemorySslStream(self, host_cert_pem, host_key_pem)
        self._tls.handshake(time.monotonic() + self.mux.timeout_ms / 1000)

    def _app_write(self, data):
        if self._tls is not None:
            self._tls.write(data)
        else:
            self.write(data)

    def _app_read_exact(self, size):
        if self._tls is not None:
            return self._tls.read_exact(size, time.monotonic() + self.mux.timeout_ms / 1000)
        return self.read_exact(size)

    def plist_send(self, request_dict):
        body = plistlib.dumps(request_dict)
        self._app_write(struct.pack("!I", len(body)) + body)

    def plist_roundtrip(self, request_dict):
        self.plist_send(request_dict)
        size = struct.unpack("!I", self._app_read_exact(4))[0]
        if not 0 < size <= 65536:
            self._fail("lockdownd reply exceeds diagnostic limit")
        payload = self._app_read_exact(size)
        try:
            reply = plistlib.loads(payload)
        except Exception as error:
            self.state = "failed"
            raise MuxError(f"invalid lockdownd plist ({type(error).__name__}, payload omitted)") from None
        if not isinstance(reply, dict):
            self._fail("unexpected lockdownd plist type")
        return reply

    def close_stream(self):
        if self._tls is not None:
            self._tls.close()
            self._tls = None
        if self.state == "connected":
            self._tcp(RST)
            self.state = "closed"


class DirectMux:
    """One diagnostic connection over validated usbmux slots 0/1.

    USB is ordered/reliable. Unexpected forward TCP sequence gaps fail instead
    of guessing or replaying. Duplicate/overlap data is handled without redelivery.
    All USB errors are terminal and uncertain writes are never retried.
    """
    def __init__(self, session: UsbSession, *, timeout_ms=3000):
        if not 10 <= timeout_ms <= 30000:
            raise MuxError("invalid diagnostic transport limits")
        self.session = session
        self.timeout_ms = timeout_ms
        sizes = session.pipe_sizes()
        if not sizes[0] or not sizes[1]:
            raise MuxError("usbmux pipes are not configured")
        self.packet_size = sizes[1]
        self.decoder = Decoder()
        self.version = 1
        self.major = None
        self.tx_sequence = 0
        self.rx_sequence = 0xffff
        self.state = "new"
        self.source_port = 49153
        self.destination_port = 62078
        self.control_packets = 0
        self._next_ephemeral = 49154
        self._streams = {}
        self._primary = MuxStream(self, self.source_port, self.destination_port)
        self._streams[(self.source_port, self.destination_port)] = self._primary

    @property
    def tx_next(self):
        return self._primary.tx_next

    @tx_next.setter
    def tx_next(self, value):
        self._primary.tx_next = value

    @property
    def tx_acked(self):
        return self._primary.tx_acked

    @tx_acked.setter
    def tx_acked(self, value):
        self._primary.tx_acked = value

    @property
    def rx_next(self):
        return self._primary.rx_next

    @rx_next.setter
    def rx_next(self, value):
        self._primary.rx_next = value

    @property
    def peer_window(self):
        return self._primary.peer_window

    @peer_window.setter
    def peer_window(self, value):
        self._primary.peer_window = value

    @property
    def received(self):
        return self._primary.received

    @property
    def eof(self):
        return self._primary.eof

    @property
    def _tls(self):
        return self._primary._tls

    def _fail(self, message):
        self.state = "failed"
        raise MuxError(message)

    def _send(self, protocol, payload):
        if self.state in ("failed", "closed"):
            raise MuxError("mux session needs transport reset")
        packet = encode_packet(protocol, payload, self.version, self.tx_sequence, self.rx_sequence)
        try:
            self.session.write(1, packet, self.timeout_ms)
            if len(packet) % self.packet_size == 0:
                self.session.write(1, b"", self.timeout_ms)
        except Exception:
            self.state = "failed"
            raise
        if self.version == 2:
            self.tx_sequence = (self.tx_sequence + 1) & 65535

    def _packet(self, deadline):
        for _ in range(256):
            if time.monotonic() >= deadline:
                self._fail("mux operation deadline exceeded")
            try:
                packet = self.decoder.pop(self.version)
            except MuxError:
                self.state = "failed"
                raise
            if packet is None:
                remaining = max(10, min(self.timeout_ms, int((deadline - time.monotonic()) * 1000)))
                try:
                    data, _ = self.session.read(0, 16384, remaining)
                    self.decoder.add(data)
                except Exception:
                    self.state = "failed"
                    raise
                continue
            if self.version == 2:
                # Mirror the public reference host's received rx_seq field; do
                # not infer unverified packet-level ACK semantics from its name.
                self.rx_sequence = packet.rx_sequence
            if packet.protocol == CONTROL:
                self.control_packets += 1
                if not packet.payload or packet.payload[0] == 3:
                    self._fail("mux device control error (payload omitted)")
                continue
            return packet
        self._fail("mux packet budget exceeded")

    def negotiate(self):
        if self.state != "new":
            self._fail("mux negotiation cannot be repeated")
        self.state = "negotiating"
        self._send(VERSION, struct.pack("!III", 2, 0, 0))
        packet = self._packet(time.monotonic() + self.timeout_ms / 1000)
        if packet.protocol != VERSION or len(packet.payload) < 12:
            self._fail("invalid mux version response")
        major, _, _ = struct.unpack_from("!III", packet.payload)
        if major not in (1, 2):
            self._fail("unsupported device mux version")
        self.version = self.major = major
        if major == 2:
            self.tx_sequence = 0; self.rx_sequence = 0xffff
            self._send(SETUP, b"\x07")
        self.state = "ready"

    def _tcp(self, flags, payload=b""):
        self._primary._tcp(flags, payload)

    def _next_segment_for(self, source_port, destination_port, deadline):
        for _ in range(256):
            segment = self._segment_any(deadline)
            key = (segment.destination, segment.source)
            if key == (source_port, destination_port):
                return segment
            other = self._streams.get(key)
            if other is not None and other.state == "connected":
                other._handle_segment(segment)
                continue
            self._fail("unexpected mux TCP ports")
        self._fail("mux packet budget exceeded")

    def connect_lockdown(self):
        if self.state != "ready":
            self._fail("mux version must be negotiated before connect")
        self.state = "connecting"
        self._primary.connect()
        self.state = "connected"

    def connect_port(self, destination_port, source_port=None):
        if self.state not in ("ready", "connected"):
            self._fail("mux version must be negotiated before connect")
        if not 1 <= destination_port <= 65535:
            self._fail("invalid mux destination port")
        if source_port is None:
            source_port = self._next_ephemeral
            self._next_ephemeral += 1
        stream = MuxStream(self, source_port, destination_port)
        self._streams[(source_port, destination_port)] = stream
        stream.connect()
        self.state = "connected"
        return stream

    def _segment_any(self, deadline):
        packet = self._packet(deadline)
        if packet.protocol != TCP:
            self._fail("unexpected mux protocol during stream")
        try:
            return decode_segment(packet.payload)
        except MuxError:
            self.state = "failed"
            raise

    def _segment(self, deadline):
        segment = self._segment_any(deadline)
        if (segment.source, segment.destination) != (self.destination_port, self.source_port):
            self._fail("unexpected mux TCP ports")
        if segment.flags & RST:
            self._fail("lockdownd connection reset (reason omitted)")
        return segment

    def _pump(self, deadline):
        self._primary._pump(deadline)

    def write(self, data):
        self._primary.write(data)

    def read_exact(self, size):
        return self._primary.read_exact(size)

    def read_some(self, deadline=None):
        return self._primary.read_some(deadline)

    def enable_ssl_session(self, host_cert_pem, host_key_pem):
        self._primary.enable_ssl_session(host_cert_pem, host_key_pem)

    def _app_write(self, data):
        if self._tls is not None:
            self._tls.write(data)
        else:
            self.write(data)

    def _app_read_exact(self, size):
        if self._tls is not None:
            return self._tls.read_exact(size, time.monotonic() + self.timeout_ms / 1000)
        return self.read_exact(size)

    def plist_roundtrip(self, request_dict):
        body = plistlib.dumps(request_dict)
        self._app_write(struct.pack("!I", len(body)) + body)
        size = struct.unpack("!I", self._app_read_exact(4))[0]
        if not 0 < size <= 65536:
            self._fail("lockdownd reply exceeds diagnostic limit")
        payload = self._app_read_exact(size)
        try:
            reply = plistlib.loads(payload)
        except Exception as error:
            self.state = "failed"
            raise MuxError(f"invalid lockdownd plist ({type(error).__name__}, payload omitted)") from None
        if not isinstance(reply, dict):
            self._fail("unexpected lockdownd plist type")
        return reply

    def query_type(self):
        reply = self.plist_roundtrip({"Label": "opensidecar-probe", "Request": "QueryType"})
        if reply.get("Request") != "QueryType" or reply.get("Type") != "com.apple.mobile.lockdown" or "Error" in reply:
            self._fail("unexpected lockdownd QueryType response")
        return {"mux_version": self.major, "lockdown_type_verified": True,
                "native_session_verified": False}

    def close_stream(self):
        for key, stream in list(self._streams.items()):
            if key != (self.source_port, self.destination_port):
                stream.close_stream()
        self._primary.close_stream()
        if self.state == "connected":
            self.state = "closed"


class _InMemorySslStream:
    """Client TLS wrapper over DirectMux using Python's bundled OpenSSL DLLs in memory."""

    _BIO_CTRL_PENDING = 10
    _SSL_ERROR_WANT_READ = 2

    def __init__(self, mux, host_cert_pem, host_key_pem):
        import _ssl
        # Use the same library pair as this interpreter. Python on Windows
        # ARM64 ships OpenSSL 3. Never search PATH for a credentials library.
        if os.name == "nt":
            import sysconfig
            dll_dir = os.path.dirname(_ssl.__file__)
            suffix = {3: "3", 1: "1_1"}.get(_ssl.OPENSSL_VERSION_INFO[0])
            if suffix is None:
                raise MuxError("unsupported Python OpenSSL version")
            if sysconfig.get_platform() == "win-arm64":
                suffix += "-arm64"
            self._crypto = ctypes.CDLL(os.path.join(dll_dir, f"libcrypto-{suffix}.dll"))
            self._ssl = ctypes.CDLL(os.path.join(dll_dir, f"libssl-{suffix}.dll"))
        else:
            # Resolve the linked libraries through the loaded extension in
            # offline tests on macOS and Linux.
            self._crypto = self._ssl = ctypes.CDLL(_ssl.__file__)
        self._setup_prototypes()
        self.mux = mux
        self.ctx = None
        self.ssl = None
        self.rbio = None
        self.wbio = None
        try:
            self.ctx = self._ssl.SSL_CTX_new(self._ssl.TLS_client_method())
            if not self.ctx:
                raise MuxError("failed to initialize OpenSSL context")
            self._ssl.SSL_CTX_set_security_level(self.ctx, 0)
            self._ssl.SSL_CTX_set_verify(self.ctx, 0, None)
            self._load_pem_credentials(host_cert_pem, host_key_pem)
            self.ssl = self._ssl.SSL_new(self.ctx)
            if not self.ssl:
                raise MuxError("failed to allocate OpenSSL session")
            self.rbio = self._crypto.BIO_new(self._crypto.BIO_s_mem())
            self.wbio = self._crypto.BIO_new(self._crypto.BIO_s_mem())
            if not self.rbio or not self.wbio:
                raise MuxError("failed to allocate OpenSSL memory BIOs")
            self._ssl.SSL_set_bio(self.ssl, self.rbio, self.wbio)
            self._ssl.SSL_set_connect_state(self.ssl)
        except Exception:
            self.close()
            raise

    def _setup_prototypes(self):
        c, s = self._crypto, self._ssl
        vp = ctypes.c_void_p
        c.BIO_s_mem.restype = vp
        c.BIO_new.argtypes = [vp]; c.BIO_new.restype = vp
        c.BIO_new_mem_buf.argtypes = [ctypes.c_char_p, ctypes.c_int]; c.BIO_new_mem_buf.restype = vp
        c.BIO_free.argtypes = [vp]; c.BIO_free.restype = ctypes.c_int
        c.BIO_ctrl.argtypes = [vp, ctypes.c_int, ctypes.c_long, vp]; c.BIO_ctrl.restype = ctypes.c_long
        c.BIO_read.argtypes = [vp, ctypes.c_char_p, ctypes.c_int]; c.BIO_read.restype = ctypes.c_int
        c.BIO_write.argtypes = [vp, ctypes.c_char_p, ctypes.c_int]; c.BIO_write.restype = ctypes.c_int
        c.PEM_read_bio_X509.argtypes = [vp, vp, vp, vp]; c.PEM_read_bio_X509.restype = vp
        c.PEM_read_bio_PrivateKey.argtypes = [vp, vp, vp, vp]; c.PEM_read_bio_PrivateKey.restype = vp
        c.X509_free.argtypes = [vp]
        c.EVP_PKEY_free.argtypes = [vp]
        s.TLS_client_method.restype = vp
        s.SSL_CTX_new.argtypes = [vp]; s.SSL_CTX_new.restype = vp
        s.SSL_CTX_free.argtypes = [vp]
        s.SSL_CTX_set_security_level.argtypes = [vp, ctypes.c_int]
        s.SSL_CTX_set_verify.argtypes = [vp, ctypes.c_int, vp]
        s.SSL_CTX_use_certificate.argtypes = [vp, vp]; s.SSL_CTX_use_certificate.restype = ctypes.c_int
        s.SSL_CTX_use_PrivateKey.argtypes = [vp, vp]; s.SSL_CTX_use_PrivateKey.restype = ctypes.c_int
        s.SSL_new.argtypes = [vp]; s.SSL_new.restype = vp
        s.SSL_free.argtypes = [vp]
        s.SSL_set_bio.argtypes = [vp, vp, vp]
        s.SSL_set_connect_state.argtypes = [vp]
        s.SSL_connect.argtypes = [vp]; s.SSL_connect.restype = ctypes.c_int
        s.SSL_get_error.argtypes = [vp, ctypes.c_int]; s.SSL_get_error.restype = ctypes.c_int
        s.SSL_write.argtypes = [vp, ctypes.c_char_p, ctypes.c_int]; s.SSL_write.restype = ctypes.c_int
        s.SSL_read.argtypes = [vp, ctypes.c_char_p, ctypes.c_int]; s.SSL_read.restype = ctypes.c_int

    def _load_pem_credentials(self, cert_pem, key_pem):
        c, s = self._crypto, self._ssl
        cert_bio = key_bio = x509 = pkey = None
        try:
            cert_bio = c.BIO_new_mem_buf(cert_pem, len(cert_pem))
            x509 = c.PEM_read_bio_X509(cert_bio, None, None, None)
            if not x509 or s.SSL_CTX_use_certificate(self.ctx, x509) != 1:
                raise MuxError("failed to load Lockdown host certificate in memory")
            key_bio = c.BIO_new_mem_buf(key_pem, len(key_pem))
            pkey = c.PEM_read_bio_PrivateKey(key_bio, None, None, None)
            if not pkey or s.SSL_CTX_use_PrivateKey(self.ctx, pkey) != 1:
                raise MuxError("failed to load Lockdown host key in memory")
        finally:
            if x509: c.X509_free(x509)
            if pkey: c.EVP_PKEY_free(pkey)
            if cert_bio: c.BIO_free(cert_bio)
            if key_bio: c.BIO_free(key_bio)

    def _flush_wbio(self):
        while True:
            pending = self._crypto.BIO_ctrl(self.wbio, self._BIO_CTRL_PENDING, 0, None)
            if pending <= 0:
                break
            buf = ctypes.create_string_buffer(pending)
            n = self._crypto.BIO_read(self.wbio, buf, pending)
            if n <= 0:
                break
            self.mux.write(buf.raw[:n])

    def _feed_rbio(self, deadline):
        chunk = self.mux.read_some(deadline)
        if not chunk:
            raise MuxError("peer closed during Lockdown TLS")
        wrote = self._crypto.BIO_write(self.rbio, chunk, len(chunk))
        if wrote != len(chunk):
            raise MuxError("OpenSSL rbio write mismatch")

    def handshake(self, deadline):
        while True:
            if time.monotonic() >= deadline:
                raise MuxError("Lockdown TLS handshake deadline exceeded")
            ret = self._ssl.SSL_connect(self.ssl)
            self._flush_wbio()
            if ret == 1:
                return
            err = self._ssl.SSL_get_error(self.ssl, ret)
            if err == self._SSL_ERROR_WANT_READ:
                self._feed_rbio(deadline)
                continue
            raise MuxError(f"Lockdown TLS handshake failed (ssl_error={err})")

    def write(self, data):
        pos = 0
        while pos < len(data):
            n = self._ssl.SSL_write(self.ssl, data[pos:], len(data) - pos)
            self._flush_wbio()
            if n <= 0:
                err = self._ssl.SSL_get_error(self.ssl, n)
                raise MuxError(f"Lockdown TLS write failed (ssl_error={err})")
            pos += n

    def read_exact(self, size, deadline):
        out = bytearray()
        while len(out) < size:
            if time.monotonic() >= deadline:
                raise MuxError("Lockdown TLS read deadline exceeded")
            need = size - len(out)
            buf = ctypes.create_string_buffer(need)
            n = self._ssl.SSL_read(self.ssl, buf, need)
            if n > 0:
                out.extend(buf.raw[:n])
                continue
            err = self._ssl.SSL_get_error(self.ssl, n)
            if err == self._SSL_ERROR_WANT_READ:
                self._feed_rbio(deadline)
                continue
            raise MuxError(f"Lockdown TLS read failed (ssl_error={err})")
        return bytes(out)

    def close(self):
        if getattr(self, "ssl", None):
            self._ssl.SSL_free(self.ssl)
            self.ssl = None
            self.rbio = self.wbio = None
        if getattr(self, "ctx", None):
            self._ssl.SSL_CTX_free(self.ctx)
            self.ctx = None
