"""Bounded CDC-NCM Ethernet NTB codec; no USB access or Sidecar admission.

Independent implementation from USB-IF NCM 1.0 sections 3.3 and 6.2.1.
One decode call consumes exactly one NTB. A transport must assemble explicit
lengths and supply real USB short-packet evidence for zero-length headers.
Limits are local resource policy, not claims about device capabilities.
"""
from dataclasses import dataclass
import struct
import zlib

MAX_BLOCK = 1024 * 1024
MAX_FRAMES = 256
MAX_TABLES = 32


class NcmError(ValueError):
    pass


@dataclass(frozen=True)
class Limits:
    max_size: int
    divisor: int
    remainder: int
    alignment: int
    max_datagrams: int = 0  # Device zero means unlimited; local cap still applies.

    def __post_init__(self):
        if not 32 <= self.max_size <= 0xffffffff:
            raise NcmError("invalid NTB maximum")
        if not 1 <= self.divisor <= 65535 or not 0 <= self.remainder < self.divisor:
            raise NcmError("invalid payload alignment")
        if not 4 <= self.alignment <= 65535 or self.alignment & (self.alignment - 1):
            raise NcmError("invalid NDP alignment")
        if not 0 <= self.max_datagrams <= 65535:
            raise NcmError("invalid datagram count")

    @property
    def size_cap(self):
        return min(self.max_size, MAX_BLOCK)

    @property
    def frame_cap(self):
        return min(self.max_datagrams or MAX_FRAMES, MAX_FRAMES)


@dataclass(frozen=True)
class Parameters:
    formats: int
    incoming: Limits  # Device -> host
    outgoing: Limits  # Host -> device

    @classmethod
    def parse(cls, data: bytes):
        if len(data) != 28:
            raise NcmError("GET_NTB_PARAMETERS must contain 28 bytes")
        length, formats, imax, idiv, irem, ialign, _, omax, odiv, orem, oalign, count = \
            struct.unpack("<HHIHHHHIHHHH", data)
        if length != 28 or not formats & 1:
            raise NcmError("missing mandatory NTB16 format or invalid parameter length")
        # Reserved flags and word are ignored as required by the specification.
        return cls(formats & 3, Limits(imax, idiv, irem, ialign),
                   Limits(omax, odiv, orem, oalign, count))

    def require_format(self, bits: int):
        if bits not in (16, 32) or not self.formats & (1 if bits == 16 else 2):
            raise NcmError("NTB format was not advertised")


@dataclass(frozen=True)
class Block:
    bits: int
    sequence: int
    frames: tuple[bytes, ...]  # CRC removed; Ethernet padding is retained.


def _layout(bits):
    if bits == 16:
        return 12, 8, 4, "<4sHHHH", "<HH", b"NCMH", b"NCM"
    if bits == 32:
        return 16, 16, 8, "<4sHHII", "<II", b"ncmh", b"ncm"
    raise NcmError("invalid NTB format")


def _check_frame_limit(max_frame):
    if not 14 <= max_frame <= 65535:
        raise NcmError("invalid negotiated Ethernet maximum")


def encode(frames, parameters: Parameters, *, bits=16, sequence=0,
           crc=False, max_frame=1514) -> bytes:
    """Encode host OUT traffic using device OUT limits and explicit length."""
    parameters.require_format(bits)
    _check_frame_limit(max_frame)
    if not 0 <= sequence <= 65535:
        raise NcmError("invalid sequence")
    limits = parameters.outgoing
    header, table_header, entry_size, nth, entry, signature, prefix = _layout(bits)
    table_offset = header + (-header % limits.alignment)
    # Collect at most the local limit, even if passed an unbounded iterator.
    prepared = []
    for frame in frames:
        if len(prepared) >= limits.frame_cap:
            raise NcmError("too many datagrams")
        if not isinstance(frame, bytes) or not 14 <= len(frame) <= max_frame:
            raise NcmError("invalid Ethernet frame")
        if crc:
            frame = frame.ljust(60, b"\0")
            if len(frame) > max_frame:
                raise NcmError("CRC padding exceeds Ethernet maximum")
            frame += struct.pack("<I", zlib.crc32(frame))
        prepared.append(frame)
    if not prepared:
        raise NcmError("empty NTB")
    table_length = table_header + entry_size * (len(prepared) + 1)
    end = table_offset + table_length
    entries = []
    size_cap = min(limits.size_cap, 65535 if bits == 16 else MAX_BLOCK)
    for frame in prepared:
        # Align payload after the 14-byte Ethernet header, not frame start.
        start = end + ((limits.remainder - end - 14) % limits.divisor)
        end = start + len(frame)
        if end > size_cap:
            raise NcmError("NTB exceeds negotiated or local size limit")
        entries.append((start, len(frame)))
    output = bytearray(end)
    struct.pack_into(nth, output, 0, signature, header, sequence, end, table_offset)
    if bits == 16:
        struct.pack_into("<4sHH", output, table_offset, prefix + (b"1" if crc else b"0"), table_length, 0)
    else:
        struct.pack_into("<4sHHII", output, table_offset, prefix + (b"1" if crc else b"0"), table_length, 0, 0, 0)
    for index, ((start, length), frame) in enumerate(zip(entries, prepared)):
        struct.pack_into(entry, output, table_offset + table_header + index * entry_size, start, length)
        output[start:start + length] = frame
    return bytes(output)


def decode(data: bytes, parameters: Parameters, *, bits=16, crc=False,
           max_frame=1514, short_packet=False) -> Block:
    """Decode one device IN NTB atomically. short_packet is transport evidence.

    This bounded profile rejects overlapping regions, incomplete terminators,
    and data after a terminator, rather than returning partial frames.
    Reserved NDP32 fields are ignored; chained tables are supported.
    """
    parameters.require_format(bits)
    _check_frame_limit(max_frame)
    limits = parameters.incoming
    header, table_header, entry_size, nth, entry, signature, prefix = _layout(bits)
    if not isinstance(data, bytes) or not header <= len(data) <= limits.size_cap:
        raise NcmError("NTB size out of bounds")
    sig, hlen, sequence, length, table = struct.unpack_from(nth, data)
    if sig != signature or hlen != header:
        raise NcmError("invalid NTH")
    if length == 0:
        if not short_packet or len(data) >= limits.max_size:
            raise NcmError("zero length needs a short USB transfer below device maximum")
    elif length != len(data):
        raise NcmError("NTB length differs from assembled block")
    regions = [(0, header)]
    visited = set()
    datagrams = []
    expected_signature = prefix + (b"1" if crc else b"0")
    while table:
        if table in visited or len(visited) >= MAX_TABLES:
            raise NcmError("NDP cycle or table limit")
        visited.add(table)
        if table < header or table % limits.alignment or table + table_header > len(data):
            raise NcmError("NDP offset out of bounds or misaligned")
        if bits == 16:
            sig, tlen, next_table = struct.unpack_from("<4sHH", data, table)
        else:
            sig, tlen, _, next_table, _ = struct.unpack_from("<4sHHII", data, table)
        if (sig != expected_signature or tlen < table_header + 2 * entry_size or
                tlen % entry_size or table + tlen > len(data)):
            raise NcmError("invalid NDP")
        regions.append((table, table + tlen))
        terminated = False
        for position in range(table + table_header, table + tlen, entry_size):
            start, size = struct.unpack_from(entry, data, position)
            if start == 0 or size == 0:
                if start != 0 or size != 0:
                    raise NcmError("incomplete NDP terminator")
                terminated = True
                continue
            if terminated:
                raise NcmError("datagram after terminator")
            if len(datagrams) >= limits.frame_cap:
                raise NcmError("too many datagrams")
            if (start < header or start + size > len(data) or
                    (start + 14) % limits.divisor != limits.remainder or
                    not (64 if crc else 14) <= size <= max_frame + (4 if crc else 0)):
                raise NcmError("invalid datagram bounds or alignment")
            regions.append((start, start + size))
            datagrams.append((start, size))
        if not terminated:
            raise NcmError("missing NDP terminator")
        table = next_table
    if not visited or not datagrams:
        raise NcmError("empty NTB")
    regions.sort()
    if any(a[1] > b[0] for a, b in zip(regions, regions[1:])):
        raise NcmError("overlapping NTB regions")
    frames = []
    for start, size in datagrams:
        frame = data[start:start + size]
        if crc:
            payload, checksum = frame[:-4], frame[-4:]
            if struct.unpack("<I", checksum)[0] != zlib.crc32(payload):
                raise NcmError("Ethernet CRC mismatch")
            frame = payload
        frames.append(frame)
    return Block(bits, sequence, tuple(frames))


class Receiver:
    """Bounded reassembly for bulk chunks, with a terminal error state.

    short_packet must come from actual USB completion metadata. A completed
    application read, file EOF, timeout, or a small buffer is not that evidence.
    Explicit NTBs can span chunks or share a chunk. A zero-length NTB consumes
    through the next proven short packet. Callers must negotiate IN limits to
    this codec's policy cap before enabling the data alternate setting.
    """

    def __init__(self, parameters: Parameters, *, bits=16, crc=False, max_frame=1514):
        parameters.require_format(bits)
        _check_frame_limit(max_frame)
        self.parameters = parameters
        self.bits = bits
        self.crc = crc
        self.max_frame = max_frame
        self._buffer = bytearray()
        self.failed = False

    @property
    def pending_bytes(self):
        return len(self._buffer)

    def feed(self, chunk: bytes, *, short_packet=False) -> tuple[Block, ...]:
        if self.failed:
            raise NcmError("receiver failed; reset the transport before creating another")
        try:
            if not isinstance(chunk, bytes) or len(chunk) > MAX_BLOCK:
                raise NcmError("bulk chunk exceeds local limit")
            cap = self.parameters.incoming.size_cap
            # At most one partial block and one bounded incoming chunk.
            self._buffer.extend(chunk)
            header, _, _, nth, _, sig, _ = _layout(self.bits)
            blocks = []
            while len(self._buffer) >= header:
                signature, hlen, _, length, _ = struct.unpack_from(nth, self._buffer)
                if signature != sig or hlen != header:
                    raise NcmError("invalid NTH during reassembly")
                if length == 0:
                    if len(self._buffer) > cap:
                        raise NcmError("unterminated NTB exceeds limit")
                    if not short_packet:
                        break
                    length = len(self._buffer)
                elif not header <= length <= cap:
                    raise NcmError("NTB length exceeds limit during reassembly")
                if len(self._buffer) < length:
                    break
                blocks.append(decode(bytes(self._buffer[:length]), self.parameters,
                                     bits=self.bits, crc=self.crc, max_frame=self.max_frame,
                                     short_packet=short_packet))
                del self._buffer[:length]
            if len(self._buffer) > cap or (short_packet and self._buffer):
                raise NcmError("truncated NTB at short packet or size limit")
            return tuple(blocks)
        except NcmError:
            self.failed = True
            self._buffer.clear()
            raise
