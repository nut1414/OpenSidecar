"""Verify one caller-accepted TCP socket against an enrolled Companion identity.

No listening socket, advertisement, identity provisioning, or Sidecar service
is created. Frame types follow the existing Companion client adapter. Native
iPad acceptance is untested. The caller must select the endpoint and identity.
"""
import math
import socket
import time

from companion_auth import AuthError
from companion_verify_server import PairVerifyServer
from opack_inspect import decode, encode
from rapport_framing import decode_header, encode_header
from rapport_stream import RapportStreamState


MAX_VERIFY_BODY = 8192


def verify_accepted_socket(connection, verifier, *, timeout=10):
    """Return an established server-direction RapportStreamState.

    The socket stays open on success, retaining its previous timeout. Reads
    consume exactly the two verification frames, preserving application bytes.
    Failure aborts verification and closes the socket; it cannot be reused.
    One overall deadline covers fragmented reads and both response writes.
    """
    if not isinstance(connection, socket.socket):
        raise TypeError('An accepted socket is required')
    if not isinstance(verifier, PairVerifyServer) or verifier.state != 'new':
        raise ValueError('A fresh enrolled-identity verifier is required')
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 300:
        raise ValueError('Invalid verification deadline')
    previous_timeout = connection.gettimeout()
    deadline = time.monotonic() + timeout

    def set_remaining_timeout():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Verification deadline expired')
        connection.settimeout(remaining)

    def receive_exact(length):
        data = bytearray()
        while len(data) < length:
            set_remaining_timeout()
            chunk = connection.recv(length - len(data))
            if not chunk:
                raise AuthError('Peer closed verification stream')
            data.extend(chunk)
        return bytes(data)

    def exchange(expected_tag, handler):
        tag, length = decode_header(receive_exact(4))
        if tag != expected_tag or not 1 <= length <= MAX_VERIFY_BODY:
            raise AuthError('Invalid verification frame')
        message = decode(receive_exact(length))
        if (not isinstance(message, dict) or type(message.get('_x')) is not int or
                not 0 <= message['_x'] <= 0xFFFFFFFF):
            raise AuthError('Invalid verification transaction')
        response = handler(message)
        response['_x'] = message['_x']
        payload = encode(response)
        set_remaining_timeout()
        connection.sendall(encode_header(6, len(payload)) + payload)

    try:
        exchange(5, verifier.receive_m1)
        exchange(6, verifier.receive_m3)
        # sendall completed for M4 before stream keys become available.
        outgoing, incoming = verifier.finish_after_m4_write()
        stream = RapportStreamState.from_keys(outgoing, incoming)
        connection.settimeout(previous_timeout)
        return stream
    except Exception:
        verifier.cancel()
        connection.close()
        raise AuthError('Accepted-socket verification failed') from None
