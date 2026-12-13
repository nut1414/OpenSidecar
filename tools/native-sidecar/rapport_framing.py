"""Bounded primitives for iPadOS 18 Rapport framing.

The incremental decoder handles TCP fragmentation/coalescing only. It does
not assign semantics to frame tags, decrypt, or send data.
"""

from __future__ import annotations


HEADER_SIZE = 4
MAX_FRAME_LENGTH = (1 << 24) - 1


def encode_header(tag: int, length: int) -> bytes:
    """Encode one tag byte and a 24-bit big-endian length."""
    if isinstance(tag, bool) or not isinstance(tag, int) or not 0 <= tag <= 0xFF:
        raise ValueError("tag must be an integer from 0 through 255")
    if (
        isinstance(length, bool)
        or not isinstance(length, int)
        or not 0 <= length <= MAX_FRAME_LENGTH
    ):
        raise ValueError("length must fit in an unsigned 24-bit integer")
    return bytes((tag, length >> 16, (length >> 8) & 0xFF, length & 0xFF))


def decode_header(header: bytes | bytearray | memoryview) -> tuple[int, int]:
    """Decode exactly four header bytes as ``(tag, length)``."""
    if not isinstance(header, (bytes, bytearray, memoryview)):
        raise TypeError("header must be bytes-like")
    raw = bytes(header)
    if len(raw) != HEADER_SIZE:
        raise ValueError("Rapport frame header must be exactly four bytes")
    return raw[0], int.from_bytes(raw[1:], "big")


class RapportFrameDecoder:
    """Split an arbitrary TCP byte stream into complete Rapport frames.

    ``max_frame_length`` bounds the body advertised by the peer before the
    decoder waits for it. A malformed/oversized frame clears buffered bytes
    and raises; callers should close that connection instead of attempting
    to resynchronize encrypted protocol state.
    """

    def __init__(self, max_frame_length: int = MAX_FRAME_LENGTH) -> None:
        if (
            isinstance(max_frame_length, bool)
            or not isinstance(max_frame_length, int)
            or not 0 <= max_frame_length <= MAX_FRAME_LENGTH
        ):
            raise ValueError("max_frame_length must fit in an unsigned 24-bit integer")
        self._max_frame_length = max_frame_length
        self._buffer = bytearray()

    @property
    def pending_bytes(self) -> int:
        """Number of bytes buffered for an incomplete header or frame."""
        return len(self._buffer)

    def feed(self, data: bytes | bytearray | memoryview) -> list[bytes]:
        """Append one TCP read and return every complete frame in order."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        self._buffer.extend(data)
        frames: list[bytes] = []
        offset = 0
        while len(self._buffer) - offset >= HEADER_SIZE:
            _, body_length = decode_header(self._buffer[offset:offset + HEADER_SIZE])
            if body_length > self._max_frame_length:
                self._buffer.clear()
                raise ValueError("Rapport frame body exceeds configured limit")
            frame_end = offset + HEADER_SIZE + body_length
            if frame_end > len(self._buffer):
                break
            frames.append(bytes(self._buffer[offset:frame_end]))
            offset = frame_end
        if offset:
            del self._buffer[:offset]
        return frames
