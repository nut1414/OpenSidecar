"""Local sockets and synthetic identities only; no iPad or external listener."""
import socket
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric import ed25519

from companion_auth import AuthError, PairVerifyClient
from companion_verify_server import PairVerifyServer
from companion_verify_socket import verify_accepted_socket
from opack_inspect import decode, encode
from rapport_framing import encode_header
from rapport_stream import RapportStreamState


class VerifySocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # On Windows, socket.socketpair() falls back to a loopback TCP listener.
        # In restricted runners that local bind is denied, and the fallback can
        # block in accept() instead of reporting the denial. Probe the exact
        # local capability first so the socket-specific tests skip cleanly;
        # they still run unchanged where loopback sockets are available.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.settimeout(1)
            client.settimeout(1)
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            client.connect(listener.getsockname())
            accepted, _ = listener.accept()
            accepted.close()
        except OSError as error:
            code = getattr(error, 'winerror', None) or error.errno
            raise unittest.SkipTest(f'loopback sockets unavailable ({code})')
        finally:
            client.close()
            listener.close()

    def setUp(self):
        client_key = ed25519.Ed25519PrivateKey.generate()
        server_key = ed25519.Ed25519PrivateKey.generate()
        self.client = PairVerifyClient(b'client', b'server',
            server_key.public_key().public_bytes_raw(), client_key.sign, auth_type=8)
        self.verifier = PairVerifyServer(b'server', b'client',
            client_key.public_key().public_bytes_raw(), server_key.sign, auth_type=8)
        self.local, self.peer = socket.socketpair()
        self.addCleanup(self.local.close)
        self.addCleanup(self.peer.close)
        self.peer.settimeout(2)

    def recv_message(self):
        def exact(n):
            result = b''
            while len(result) < n:
                chunk = self.peer.recv(n - len(result))
                if not chunk:
                    raise AssertionError('Unexpected peer close')
                result += chunk
            return result
        header = exact(4)
        self.assertEqual(header[0], 6)
        return decode(exact(int.from_bytes(header[1:], 'big')))

    def test_fragmented_handshake_echoes_transactions_and_preserves_application_bytes(self):
        self.local.settimeout(7)
        results, errors = [], []
        def server():
            try:
                results.append(verify_accepted_socket(self.local, self.verifier, timeout=2))
            except Exception as error:
                errors.append(error)
        worker = threading.Thread(target=server)
        worker.start()
        try:
            m1 = self.client.start()
            m1['_x'] = 37
            payload = encode(m1)
            for byte in encode_header(5, len(payload)) + payload:
                self.peer.sendall(bytes([byte]))
            m2 = self.recv_message()
            self.assertEqual(m2['_x'], 37)
            m3 = self.client.receive_m2(m2)
            m3['_x'] = 0
            payload = encode(m3)
            self.peer.sendall(encode_header(6, len(payload)) + payload)
            m4 = self.recv_message()
            self.assertEqual(m4['_x'], 0)
            send, receive = self.client.finish(m4)
            client_stream = RapportStreamState.from_keys(send, receive)
            application = client_stream.encrypt_frame(8, b'authenticated request')
            self.peer.sendall(application)
        finally:
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(self.local.gettimeout(), 7)
        received = b''
        while len(received) < len(application):
            received += self.local.recv(len(application) - len(received))
        self.assertEqual(results[0].decrypt_frame(received), (8, b'authenticated request'))
        self.assertEqual(self.verifier.state, 'companion_verified')

    def test_wrong_frame_tag_or_oversized_body_closes_without_authentication(self):
        for header in (encode_header(6, 1), encode_header(5, 8193)):
            local, peer = socket.socketpair()
            with local, peer:
                key = ed25519.Ed25519PrivateKey.generate()
                verifier = PairVerifyServer(b'server', b'client',
                    key.public_key().public_bytes_raw(), key.sign, auth_type=8)
                peer.sendall(header)
                with self.assertRaises(AuthError):
                    verify_accepted_socket(local, verifier, timeout=0.2)
                self.assertEqual(verifier.state, 'failed')
                self.assertEqual(local.fileno(), -1)

    def test_missing_transaction_is_rejected(self):
        payload = encode(self.client.start())
        self.peer.sendall(encode_header(5, len(payload)) + payload)
        with self.assertRaises(AuthError):
            verify_accepted_socket(self.local, self.verifier, timeout=0.2)
        self.assertEqual(self.verifier.state, 'failed')

    def test_incomplete_header_obeys_deadline(self):
        self.peer.sendall(b'\x05')
        with self.assertRaises(AuthError):
            verify_accepted_socket(self.local, self.verifier, timeout=0.02)
        self.assertEqual(self.local.fileno(), -1)
        self.assertEqual(self.verifier.state, 'failed')


if __name__ == '__main__':
    unittest.main()
