"""Static-research model of the iPadOS 18 Sidecar suite-5 media transform.

This module implements the recovered key derivation, SRTP/SRTCP AES-CM packet
transforms, and their AES-CTR primitive. RTP callers supply the clear-prefix
length and packet index; SRTCP follows the inspected Apple 8-byte clear prefix
and 4-byte index trailer.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


MEDIA_KEY_SIZE = 32
MASTER_SALT_SIZE = 14
MEDIA_KEY_CONTEXT_SIZE = MEDIA_KEY_SIZE + MASTER_SALT_SIZE
BLOCK_SIZE = 16
SUITE5_ENCRYPTION_LABEL = 3
SUITE5_SALT_LABEL = 2


def _derive_label(
    master_key: bytes, master_salt: bytes, label: int, output_size: int
) -> bytes:
    """Derive one key-id value with the recovered AES-ECB block construction."""
    block_count = (output_size + BLOCK_SIZE - 1) // BLOCK_SIZE
    counter_blocks = bytearray(block_count * BLOCK_SIZE)
    for block_index in range(block_count):
        start = block_index * BLOCK_SIZE
        counter_blocks[start : start + MASTER_SALT_SIZE] = master_salt
        counter_blocks[start + 7] ^= label
        # Byte 14 is zero in the initialised buffer; byte 15 is the block index.
        counter_blocks[start + 15] = block_index

    encryptor = Cipher(algorithms.AES(master_key), modes.ECB()).encryptor()
    derived = encryptor.update(bytes(counter_blocks)) + encryptor.finalize()
    return derived[:output_size]


def derive_suite5_session_material(media_key_context: bytes) -> tuple[bytes, bytes]:
    """Return (session encryption key, session salt) from the 46-byte context.

    The exact-build VCMediaStreamTransport setup path supplies a 32-byte
    master key followed by a 14-byte master salt. Suite 5 requests label 3 for
    32 key bytes and label 2 for 14 salt bytes. Its verified KDF branch is
    AES-ECB; suite 5 names an AUTH_NONE transform, so no auth key is derived.
    This is static-binary evidence and has not yet been compared with a live
    Apple SRTP session.
    """
    if not isinstance(media_key_context, bytes):
        raise TypeError("media_key_context must be bytes")
    if len(media_key_context) != MEDIA_KEY_CONTEXT_SIZE:
        raise ValueError("suite-5 media key context must be exactly 46 bytes")

    master_key = media_key_context[:MEDIA_KEY_SIZE]
    master_salt = media_key_context[MEDIA_KEY_SIZE:]
    session_key = _derive_label(
        master_key, master_salt, SUITE5_ENCRYPTION_LABEL, MEDIA_KEY_SIZE
    )
    session_salt = _derive_label(
        master_key, master_salt, SUITE5_SALT_LABEL, MASTER_SALT_SIZE
    )
    return session_key, session_salt


def build_srtp_counter_block(
    session_salt: bytes, ssrc: int, packet_index: int
) -> bytes:
    """Build the 16-byte AES-CM packet counter from SRTP fields.

    RFC 3711 places SSRC and the 48-bit packet index in the middle ten bytes
    of the counter, with four zero bytes at the beginning and two at the end,
    then XORs that value with the 14-byte session salt shifted left by 16 bits.
    For RTP, pass ``(rollover_counter << 16) | sequence_number``; for SRTCP,
    pass its 31-bit index. Apple’s inspected code shows a context word mixed
    into the SSRC-sized position, an index-shaped value, and a zeroed final
    16 bits. Mapping those context fields remains a static inference pending a
    live packet.
    """
    if not isinstance(session_salt, bytes):
        raise TypeError("session_salt must be bytes")
    if len(session_salt) != MASTER_SALT_SIZE:
        raise ValueError("session salt must be exactly 14 bytes")
    for name, value, maximum in (
        ("ssrc", ssrc, 0xFFFFFFFF),
        ("packet_index", packet_index, 0xFFFFFFFFFFFF),
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"{name} must be an integer")
        if not 0 <= value <= maximum:
            raise ValueError(f"{name} is out of range")

    mask = (
        bytes(4)
        + ssrc.to_bytes(4, "big")
        + packet_index.to_bytes(6, "big")
        + bytes(2)
    )
    return bytes(a ^ b for a, b in zip(session_salt + bytes(2), mask))


def aes256_ctr_crypt(key: bytes, counter_block: bytes, data: bytes) -> bytes:
    """Encrypt/decrypt bytes using AES-256 CTR and a big-endian 128-bit counter.

    The caller supplies the full packet counter block, optionally produced by
    ``build_srtp_counter_block``. AUTH_NONE means this adds no authentication
    tag.
    """
    if not isinstance(key, bytes):
        raise TypeError("key must be bytes")
    if len(key) != MEDIA_KEY_SIZE:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    if not isinstance(counter_block, bytes):
        raise TypeError("counter_block must be bytes")
    if len(counter_block) != BLOCK_SIZE:
        raise ValueError("counter_block must be exactly 16 bytes")
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    transform = Cipher(algorithms.AES(key), modes.CTR(counter_block)).encryptor()
    return transform.update(data) + transform.finalize()


def transform_rtp_packet(
    key: bytes,
    session_salt: bytes,
    ssrc: int,
    packet_index: int,
    packet: bytes,
    clear_prefix_length: int,
) -> bytes:
    """Encrypt or decrypt an RTP packet suffix in place-of-copy.

    AES-CTR is symmetric. The caller supplies the header/payload boundary
    selected by the native media packetizer, since RTP CSRC and extension
    lengths make it packet-specific. The prefix is returned unchanged.
    """
    if not isinstance(packet, bytes):
        raise TypeError("packet must be bytes")
    if not isinstance(clear_prefix_length, int) or isinstance(
        clear_prefix_length, bool
    ):
        raise TypeError("clear_prefix_length must be an integer")
    if not 12 <= clear_prefix_length <= len(packet):
        raise ValueError("RTP clear prefix must be within the packet and at least 12 bytes")
    counter = build_srtp_counter_block(session_salt, ssrc, packet_index)
    encrypted = aes256_ctr_crypt(key, counter, packet[clear_prefix_length:])
    return packet[:clear_prefix_length] + encrypted


def encrypt_srtcp_packet(
    key: bytes, session_salt: bytes, packet_index: int, packet: bytes
) -> bytes:
    """Encrypt RTCP bytes after the clear 8-byte prefix and append its index.

    The first RTCP header's SSRC supplies the counter SSRC, as specified by
    RFC 3711 and observed in Apple's `_SRTCPEncrypt` call boundary. This suite
    has no authentication tag.
    """
    if not isinstance(packet, bytes):
        raise TypeError("packet must be bytes")
    if len(packet) < 8:
        raise ValueError("RTCP packet must contain its 8-byte clear prefix")
    if not isinstance(packet_index, int) or isinstance(packet_index, bool):
        raise TypeError("packet_index must be an integer")
    if not 0 <= packet_index <= 0x7FFFFFFE:
        raise ValueError("SRTCP packet index must be in range 0..0x7ffffffe")

    ssrc = int.from_bytes(packet[4:8], "big")
    counter = build_srtp_counter_block(session_salt, ssrc, packet_index)
    encrypted = aes256_ctr_crypt(key, counter, packet[8:])
    index_word = (packet_index | 0x80000000).to_bytes(4, "big")
    return packet[:8] + encrypted + index_word


def decrypt_srtcp_packet(
    key: bytes, session_salt: bytes, packet: bytes
) -> tuple[bytes, int, bool]:
    """Return (RTCP packet without trailer, index, encrypted-bit) from SRTCP."""
    if not isinstance(packet, bytes):
        raise TypeError("packet must be bytes")
    if len(packet) < 12:
        raise ValueError("SRTCP packet must contain an 8-byte prefix and 4-byte index")

    index_word = int.from_bytes(packet[-4:], "big")
    encrypted_bit = bool(index_word & 0x80000000)
    packet_index = index_word & 0x7FFFFFFF
    body = packet[8:-4]
    if not encrypted_bit:
        return packet[:8] + body, packet_index, False

    ssrc = int.from_bytes(packet[4:8], "big")
    counter = build_srtp_counter_block(session_salt, ssrc, packet_index)
    clear = aes256_ctr_crypt(key, counter, body)
    return packet[:8] + clear, packet_index, True
