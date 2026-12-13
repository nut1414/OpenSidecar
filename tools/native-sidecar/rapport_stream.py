"""Observed iPadOS 18 CUPairingStream encrypted-data boundaries.

The AEAD primitive and per-stream nonce behavior are implemented, but key
derivation/session setup and network transport remain separate prerequisites.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from rapport_framing import HEADER_SIZE, decode_header, encode_header


NONCE_SIZE = 12
MAX_NONCE = (1 << (8 * NONCE_SIZE)) - 1
AUTH_TAG_SIZE = 16
ENCRYPTED_STREAM_TAGS = frozenset((0x08, 0x0C))
STREAM_PSK_SALT = b"Salt"
STREAM_PSK_INFO = b"Info"
AVC_APP_STREAM_TYPE_FALLBACK = 1
AVC_APP_STREAM_TYPE_LOW_LATENCY = 3


def avc_video_stream_parameters(low_latency_value: int | None) -> tuple[int, int]:
    """Return the verified 22H352 AVCVideoStream (stream type, flags) pair.

    ContinuityDisplay uses a sentinel value of 2 when ``lowLatency`` is absent.
    It returns app-layer values (3, 2) when that value is 2 or bit 0 is set;
    otherwise it returns (1, 0). These pass through Relay and are distinct
    from internal RPStreamSession transport enum values. This selects
    parameters only; it does not start or authorize a Sidecar stream.
    """
    if low_latency_value is None:
        value = 2
    elif isinstance(low_latency_value, bool) or not isinstance(low_latency_value, int):
        raise TypeError("low_latency_value must be an integer byte or None")
    else:
        value = low_latency_value
    if not 0 <= value <= 0xFF:
        raise ValueError("low_latency_value must fit in one byte")
    if value == 2 or value & 1:
        return AVC_APP_STREAM_TYPE_LOW_LATENCY, 2
    return AVC_APP_STREAM_TYPE_FALLBACK, 0


def generate_rapport_stream_curve_keypair() -> tuple[bytes, bytes]:
    """Generate the native 32-byte ephemeral X25519 (private, public) pair.

    The public half is sent in the Rapport ``_streamKey`` field. Keep the
    private half only for this stream session; it is not a pairing identity.
    """
    private_key = x25519.X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
    public_bytes = private_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return private_bytes, public_bytes


class Aead(Protocol):
    """Minimal adapter expected from a verified AEAD implementation."""

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        """Return ciphertext followed by its authentication tag."""

    def decrypt(self, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        """Authenticate and return plaintext, raising on failure."""


class ChaCha20Poly1305Aead:
    """iPadOS 18 Rapport AEAD primitive confirmed for CUPairingStream."""

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes):
            raise TypeError("key must be bytes")
        self._aead = ChaCha20Poly1305(key)

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        return self._aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        return self._aead.decrypt(nonce, ciphertext_and_tag, aad)


def rapport_stream_key_labels(stream_name: str, is_client: bool) -> tuple[str, str]:
    """Return the observed (send, receive) HKDF info labels for this role."""
    if not isinstance(stream_name, str):
        raise TypeError("stream_name must be a string")
    if not stream_name:
        raise ValueError("stream_name must not be empty")
    if not isinstance(is_client, bool):
        raise TypeError("is_client must be a bool")
    client_label = f"ClientEncrypt-{stream_name}"
    server_label = f"ServerEncrypt-{stream_name}"
    return (client_label, server_label) if is_client else (server_label, client_label)


def derive_rapport_stream_psk(local_private_key: bytes, peer_public_key: bytes) -> bytes:
    """Derive the native stream PSK from its ephemeral X25519 key exchange.

    The recovered RPStreamSession path computes X25519(local private,
    remote public), then runs the 32-byte result through HKDF-SHA-512 with
    literal ``Salt`` and ``Info`` values. This is stream key agreement; it
    does not establish Companion identity or Sidecar authorization.
    """
    if not isinstance(local_private_key, bytes):
        raise TypeError("local X25519 private key must be bytes")
    if len(local_private_key) != 32:
        raise ValueError("local X25519 private key must be exactly 32 bytes")
    if not isinstance(peer_public_key, bytes):
        raise TypeError("peer X25519 public key must be bytes")
    if len(peer_public_key) != 32:
        raise ValueError("peer X25519 public key must be exactly 32 bytes")
    shared_secret = x25519.X25519PrivateKey.from_private_bytes(local_private_key).exchange(
        x25519.X25519PublicKey.from_public_bytes(peer_public_key)
    )
    return HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=STREAM_PSK_SALT,
        info=STREAM_PSK_INFO,
    ).derive(shared_secret)


def derive_rapport_stream_keys(
    psk_data: bytes, stream_name: str, is_client: bool
) -> tuple[bytes, bytes]:
    """Derive the native 32-byte (send, receive) keys with HKDF-SHA-512.

    The recovered CUPairingStream call uses the PSK as IKM, no salt, the
    role-specific UTF-8 label as HKDF info, and requests 32 bytes per direction.
    """
    if not isinstance(psk_data, bytes):
        raise TypeError("psk_data must be bytes")
    if len(psk_data) <= 31:
        raise ValueError("CUPairingStream PSK data must be longer than 31 bytes")
    labels = rapport_stream_key_labels(stream_name, is_client)
    return tuple(
        HKDF(
            algorithm=hashes.SHA512(),
            length=32,
            salt=None,
            info=label.encode("utf-8"),
        ).derive(psk_data)
        for label in labels
    )


def increment_nonce(nonce: bytes | bytearray | memoryview) -> bytes:
    """Increment a 96-bit little-endian counter, with carry toward byte 11."""
    if not isinstance(nonce, (bytes, bytearray, memoryview)):
        raise TypeError("nonce must be bytes-like")
    raw = bytes(nonce)
    if len(raw) != NONCE_SIZE:
        raise ValueError("CUPairingStream nonce must be exactly 12 bytes")
    value = (int.from_bytes(raw, "little") + 1) & MAX_NONCE
    return value.to_bytes(NONCE_SIZE, "little")


@dataclass
class RapportStreamState:
    """Independent directional nonce and AEAD state for one stream.

    Native ``CUPairingStream`` starts with zero-filled nonce arrays and a
    16-byte tag length. The send and receive keys are distinct.
    """

    encrypt_aead: Aead
    decrypt_aead: Aead
    encrypt_nonce: bytes = bytes(NONCE_SIZE)
    decrypt_nonce: bytes = bytes(NONCE_SIZE)
    auth_tag_length: int = AUTH_TAG_SIZE

    def __post_init__(self) -> None:
        self.encrypt_nonce = self._validate_nonce(self.encrypt_nonce)
        self.decrypt_nonce = self._validate_nonce(self.decrypt_nonce)
        if (
            isinstance(self.auth_tag_length, bool)
            or not isinstance(self.auth_tag_length, int)
            or self.auth_tag_length <= 0
        ):
            raise ValueError("auth_tag_length must be a positive integer")

    @staticmethod
    def _validate_nonce(nonce: bytes | bytearray | memoryview) -> bytes:
        if not isinstance(nonce, (bytes, bytearray, memoryview)):
            raise TypeError("nonce must be bytes-like")
        raw = bytes(nonce)
        if len(raw) != NONCE_SIZE:
            raise ValueError("CUPairingStream nonce must be exactly 12 bytes")
        return raw

    @classmethod
    def from_psk(cls, psk_data: bytes, stream_name: str, is_client: bool) -> "RapportStreamState":
        """Build directional ChaCha contexts from an already-authorized PSK."""
        send_key, receive_key = derive_rapport_stream_keys(psk_data, stream_name, is_client)
        return cls.from_keys(send_key, receive_key)

    @classmethod
    def from_keys(cls, send_key: bytes, receive_key: bytes) -> "RapportStreamState":
        """Build state from verified direction-specific stream keys.

        This accepts already-derived stream keys; it does not authenticate or
        provision a peer identity, Pair-Verify trust, or a stream PSK itself.
        """
        return cls(ChaCha20Poly1305Aead(send_key), ChaCha20Poly1305Aead(receive_key))

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt one value and advance the send counter after the call."""
        self._validate_payload(plaintext, "plaintext")
        self._validate_payload(aad, "aad")
        nonce = self.encrypt_nonce
        try:
            output = self.encrypt_aead.encrypt(nonce, bytes(plaintext), bytes(aad))
        finally:
            # Native CUPairingStream advances after the AEAD call, including
            # when the function reports failure.
            self.encrypt_nonce = increment_nonce(nonce)
        if not isinstance(output, bytes):
            raise TypeError("AEAD encrypt must return bytes")
        if len(output) < self.auth_tag_length:
            raise ValueError("AEAD output is shorter than the configured tag")
        return output

    def encrypt_frame(self, tag: int, plaintext: bytes) -> bytes:
        """Encrypt one native 0x08/0x0c stream frame with its header as AAD."""
        self._validate_payload(plaintext, "plaintext")
        if tag not in ENCRYPTED_STREAM_TAGS:
            raise ValueError("encrypted stream tag must be 0x08 or 0x0c")
        encrypted_length = len(plaintext) + self.auth_tag_length
        header = encode_header(tag, encrypted_length)
        encrypted = self.encrypt(plaintext, aad=header)
        if len(encrypted) != encrypted_length:
            raise ValueError("AEAD output length does not match the Rapport header")
        return header + encrypted

    def decrypt_frame(self, frame: bytes) -> tuple[int, bytes]:
        """Authenticate one complete encrypted stream frame and return tag/body."""
        self._validate_payload(frame, "frame")
        if len(frame) < HEADER_SIZE:
            raise ValueError("Rapport frame is shorter than its header")
        header = frame[:HEADER_SIZE]
        tag, encrypted_length = decode_header(header)
        if tag not in ENCRYPTED_STREAM_TAGS:
            raise ValueError("encrypted stream tag must be 0x08 or 0x0c")
        encrypted = frame[HEADER_SIZE:]
        if len(encrypted) != encrypted_length:
            raise ValueError("Rapport header length does not match frame body")
        if encrypted_length < self.auth_tag_length:
            raise ValueError("Rapport encrypted body is shorter than its tag")
        return tag, self.decrypt(encrypted, aad=header)

    def decrypt(self, ciphertext_and_tag: bytes, aad: bytes = b"") -> bytes:
        """Authenticate one value and advance the receive counter after call."""
        self._validate_payload(ciphertext_and_tag, "ciphertext_and_tag")
        self._validate_payload(aad, "aad")
        if len(ciphertext_and_tag) < self.auth_tag_length:
            raise ValueError("ciphertext is shorter than the configured tag")
        nonce = self.decrypt_nonce
        try:
            output = self.decrypt_aead.decrypt(nonce, bytes(ciphertext_and_tag), bytes(aad))
        finally:
            self.decrypt_nonce = increment_nonce(nonce)
        if not isinstance(output, bytes):
            raise TypeError("AEAD decrypt must return bytes")
        return output

    @staticmethod
    def _validate_payload(value: bytes, name: str) -> None:
        if not isinstance(value, bytes):
            raise TypeError(f"{name} must be bytes")
