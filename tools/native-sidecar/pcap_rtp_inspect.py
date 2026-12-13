"""Summarize clear RTP headers in pcap/pcapng without dumping payloads.

This is a metadata-only reconnaissance tool. It does not infer a codec, decrypt
SRTP, or claim that a candidate flow belongs to Sidecar. RTP header fields are
clear in the statically inspected suite-5 path, but that wire profile remains
unverified against a live Apple session.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator


class PcapError(ValueError):
    """Invalid or unsupported pcap input."""


@dataclass(frozen=True)
class UdpDatagram:
    source: str
    destination: str
    source_port: int
    destination_port: int
    payload: bytes


@dataclass
class FlowStats:
    packets: int = 0
    bytes: int = 0
    first_sequence: int | None = None
    last_sequence: int | None = None
    first_timestamp: int | None = None
    last_timestamp: int | None = None
    payload_types: set[int] | None = None
    ssrcs: set[int] | None = None
    duplicates: int = 0
    out_of_order: int = 0
    sequence_gaps: int = 0

    def __post_init__(self) -> None:
        self.payload_types = set()
        self.ssrcs = set()

    def add(self, payload: bytes) -> None:
        self.packets += 1
        self.bytes += len(payload)
        sequence = int.from_bytes(payload[2:4], "big")
        timestamp = int.from_bytes(payload[4:8], "big")
        self.payload_types.add(payload[1] & 0x7F)
        self.ssrcs.add(int.from_bytes(payload[8:12], "big"))
        if self.first_sequence is None:
            self.first_sequence = sequence
            self.first_timestamp = timestamp
        elif self.last_sequence is not None:
            delta = (sequence - self.last_sequence) & 0xFFFF
            if delta == 0:
                self.duplicates += 1
            elif delta < 0x8000:
                self.sequence_gaps += delta - 1
            else:
                self.out_of_order += 1
        self.last_sequence = sequence
        self.last_timestamp = timestamp


@dataclass
class UdpFlowStats:
    packets: int = 0
    payload_bytes: int = 0
    min_payload_length: int | None = None
    max_payload_length: int = 0

    def add(self, payload_length: int) -> None:
        self.packets += 1
        self.payload_bytes += payload_length
        if self.min_payload_length is None or payload_length < self.min_payload_length:
            self.min_payload_length = payload_length
        self.max_payload_length = max(self.max_payload_length, payload_length)


_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_SUPPORTED_LINK_TYPES = {0, 1, 101, 113, 228, 229}
_MAX_BLOCK_LENGTH = 64 * 1024 * 1024
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_PB = 0x00000002  # Obsolete Packet Block, still emitted by some tools.
_PCAPNG_SPB = 0x00000003
_PCAPNG_EPB = 0x00000006


def _read_global_header(stream: BinaryIO) -> tuple[str, int, int]:
    header = stream.read(24)
    if len(header) != 24:
        raise PcapError("truncated pcap global header")
    endian_and_precision = _MAGIC.get(header[:4])
    if endian_and_precision is None:
        raise PcapError("unsupported capture magic (expected classic pcap or pcapng)")
    endian, precision = endian_and_precision
    major, minor, _zone, _sigfigs, snaplen, link_type = struct.unpack(
        endian + "HHiIII", header[4:24]
    )
    if (major, minor) != (2, 4):
        raise PcapError(f"unsupported pcap version {major}.{minor}")
    if snaplen == 0 or snaplen > 64 * 1024 * 1024:
        raise PcapError("unreasonable pcap snap length")
    return endian, link_type, snaplen


def _iter_records(stream: BinaryIO, endian: str, limit: int, snaplen: int) -> Iterator[bytes]:
    record_header = struct.Struct(endian + "IIII")
    for _ in range(limit):
        raw_header = stream.read(record_header.size)
        if not raw_header:
            return
        if len(raw_header) != record_header.size:
            raise PcapError("truncated pcap packet header")
        _seconds, _fraction, captured_length, _original_length = record_header.unpack(raw_header)
        if captured_length > snaplen:
            raise PcapError("captured packet length exceeds pcap snap length")
        packet = stream.read(captured_length)
        if len(packet) != captured_length:
            raise PcapError("truncated pcap packet data")
        yield packet


def _read_exact(stream: BinaryIO, count: int, what: str) -> bytes:
    value = stream.read(count)
    if len(value) != count:
        raise PcapError(f"truncated pcapng {what}")
    return value


def _validate_options(data: bytes, endian: str, what: str) -> None:
    """Validate pcapng option framing while leaving option values unused."""
    offset = 0
    while offset < len(data):
        if len(data) - offset < 4:
            raise PcapError(f"truncated pcapng {what} option header")
        code, length = struct.unpack(endian + "HH", data[offset:offset + 4])
        offset += 4
        if code == 0:
            if length != 0 or offset != len(data):
                raise PcapError(f"invalid pcapng {what} end-of-options marker")
            return
        padded_length = (length + 3) & ~3
        if offset + padded_length > len(data):
            raise PcapError(f"truncated pcapng {what} option value")
        offset += padded_length


def _iter_pcapng_packets(
    stream: BinaryIO, interface_summaries: list[dict[str, int]]
) -> Iterator[tuple[int, bytes]]:
    """Yield (link type, frame) from bounded, validated pcapng packet blocks."""
    interfaces: list[tuple[int, int]] = []  # (link type, snap length), per section.
    endian: str | None = None
    section_index = -1
    blocks_seen = 0
    while True:
        prefix = stream.read(8)
        if not prefix:
            return
        if len(prefix) != 8:
            raise PcapError("truncated pcapng block header")
        raw_type, raw_length = prefix[:4], prefix[4:8]

        # The byte-order magic is at a fixed offset in every Section Header Block.
        if raw_type == b"\x0a\x0d\x0d\x0a":
            bom = _read_exact(stream, 4, "section header")
            if bom == b"\x4d\x3c\x2b\x1a":
                block_endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                block_endian = ">"
            else:
                raise PcapError("invalid pcapng byte-order magic")
            block_length = struct.unpack(block_endian + "I", raw_length)[0]
            if block_length < 28 or block_length > _MAX_BLOCK_LENGTH or block_length % 4:
                raise PcapError("invalid or unreasonable pcapng section block length")
            remainder = _read_exact(stream, block_length - 12, "section header")
            if struct.unpack(block_endian + "I", remainder[-4:])[0] != block_length:
                raise PcapError("pcapng section block length trailer mismatch")
            major, minor = struct.unpack(block_endian + "HH", remainder[:4])
            if major != 1:
                raise PcapError(f"unsupported pcapng version {major}.{minor}")
            section_length = struct.unpack(block_endian + "q", remainder[4:12])[0]
            if section_length < -1:
                raise PcapError("invalid pcapng section length")
            _validate_options(remainder[12:-4], block_endian, "section")
            endian = block_endian
            interfaces = []
            section_index += 1
            blocks_seen += 1
            if blocks_seen > 1_000_000:
                raise PcapError("pcapng block count exceeds safety limit")
            continue

        if endian is None:
            raise PcapError("pcapng must begin with a Section Header Block")
        block_type = struct.unpack(endian + "I", raw_type)[0]
        block_length = struct.unpack(endian + "I", raw_length)[0]
        if block_length < 12 or block_length > _MAX_BLOCK_LENGTH or block_length % 4:
            raise PcapError("invalid or unreasonable pcapng block length")
        body_and_trailer = _read_exact(stream, block_length - 8, "block")
        if struct.unpack(endian + "I", body_and_trailer[-4:])[0] != block_length:
            raise PcapError("pcapng block length trailer mismatch")
        body = body_and_trailer[:-4]
        blocks_seen += 1
        if blocks_seen > 1_000_000:
            raise PcapError("pcapng block count exceeds safety limit")

        if block_type == _PCAPNG_IDB:
            if len(body) < 8:
                raise PcapError("truncated pcapng Interface Description Block")
            link_type = struct.unpack(endian + "H", body[:2])[0]
            snaplen = struct.unpack(endian + "I", body[4:8])[0]
            if snaplen > _MAX_BLOCK_LENGTH:
                raise PcapError("unreasonable pcapng interface snap length")
            _validate_options(body[8:], endian, "interface")
            interfaces.append((link_type, snaplen))
            interface_summaries.append({
                "section": section_index,
                "interface": len(interfaces) - 1,
                "link_type": link_type,
                "snap_length": snaplen,
            })
            continue

        if block_type == _PCAPNG_SPB:
            raise PcapError("Simple Packet Blocks are unsupported; use Enhanced or obsolete Packet Blocks")
        if block_type not in (_PCAPNG_EPB, _PCAPNG_PB):
            # Other non-packet block types are not needed for this analysis.
            # Their framing and trailer were still validated.
            continue
        if len(body) < 20:
            raise PcapError("truncated pcapng packet block")
        if block_type == _PCAPNG_EPB:
            interface_id = struct.unpack(endian + "I", body[:4])[0]
        else:
            interface_id = struct.unpack(endian + "H", body[:2])[0]
        if interface_id >= len(interfaces):
            raise PcapError("pcapng packet references an undefined interface")
        captured_length, original_length = struct.unpack(endian + "II", body[12:20])
        if captured_length > original_length:
            raise PcapError("pcapng captured packet length exceeds original packet length")
        link_type, snaplen = interfaces[interface_id]
        if captured_length > snaplen and snaplen != 0:
            raise PcapError("captured packet length exceeds pcapng interface snap length")
        padded_length = (captured_length + 3) & ~3
        data_offset = 20
        if data_offset + padded_length > len(body):
            raise PcapError("truncated pcapng packet data")
        _validate_options(body[data_offset + padded_length:], endian, "packet")
        yield link_type, body[data_offset:data_offset + captured_length]


def _ethernet_payload(frame: bytes) -> tuple[int, int] | None:
    if len(frame) < 14:
        return None
    ether_type = int.from_bytes(frame[12:14], "big")
    offset = 14
    while ether_type in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return None
        ether_type = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    return ether_type, offset


def _ipv4_udp(packet: bytes) -> UdpDatagram | None:
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    total_length = int.from_bytes(packet[2:4], "big")
    fragment = int.from_bytes(packet[6:8], "big")
    if ihl < 20 or total_length < ihl + 8 or len(packet) < total_length:
        return None
    if packet[9] != 17 or fragment & 0x1FFF:
        return None
    return _udp_datagram(packet, ihl, total_length, packet[12:16], packet[16:20])


def _ipv6_udp(packet: bytes) -> UdpDatagram | None:
    if len(packet) < 40 or packet[0] >> 4 != 6:
        return None
    total_length = 40 + int.from_bytes(packet[4:6], "big")
    if len(packet) < total_length:
        return None
    next_header = packet[6]
    offset = 40
    source, destination = packet[8:24], packet[24:40]
    for _ in range(8):
        if next_header == 17:
            return _udp_datagram(packet, offset, total_length, source, destination)
        if next_header == 44:  # Fragment; skip non-initial fragments.
            if offset + 8 > total_length:
                return None
            fragment_offset = int.from_bytes(packet[offset + 2:offset + 4], "big") >> 3
            if fragment_offset:
                return None
            next_header, offset = packet[offset], offset + 8
            continue
        if next_header in (0, 43, 60):  # Hop-by-hop, routing, destination options.
            if offset + 2 > total_length:
                return None
            next_header, length = packet[offset], (packet[offset + 1] + 1) * 8
        elif next_header == 51:  # Authentication header.
            if offset + 2 > total_length:
                return None
            next_header, length = packet[offset], (packet[offset + 1] + 2) * 4
        else:
            return None
        if length < 8 or offset + length > total_length:
            return None
        offset += length
    return None


def _udp_datagram(
    packet: bytes, offset: int, total_length: int, source: bytes, destination: bytes
) -> UdpDatagram | None:
    if offset + 8 > total_length:
        return None
    source_port, destination_port, udp_length = struct.unpack(">HHH", packet[offset:offset + 6])
    if udp_length < 8 or offset + udp_length > total_length:
        return None
    import ipaddress

    return UdpDatagram(
        str(ipaddress.ip_address(source)),
        str(ipaddress.ip_address(destination)),
        source_port,
        destination_port,
        packet[offset + 8:offset + udp_length],
    )


def _extract_udp(frame: bytes, link_type: int) -> UdpDatagram | None:
    if link_type == 1:  # Ethernet, including 802.1Q tags.
        decoded = _ethernet_payload(frame)
        if decoded is None:
            return None
        ether_type, offset = decoded
        if ether_type == 0x0800:
            return _ipv4_udp(frame[offset:])
        if ether_type == 0x86DD:
            return _ipv6_udp(frame[offset:])
        return None
    if link_type == 101:  # DLT_RAW, IP version identifies the network layer.
        version = frame[0] >> 4 if frame else 0
        return _ipv4_udp(frame) if version == 4 else _ipv6_udp(frame) if version == 6 else None
    if link_type == 228:  # DLT_IPV4
        return _ipv4_udp(frame)
    if link_type == 229:  # DLT_IPV6
        return _ipv6_udp(frame)
    if link_type == 113:  # Linux cooked capture v1.
        if len(frame) < 16:
            return None
        ether_type = int.from_bytes(frame[14:16], "big")
        return _ipv4_udp(frame[16:]) if ether_type == 0x0800 else _ipv6_udp(frame[16:]) if ether_type == 0x86DD else None
    if link_type == 0:  # DLT_NULL loopback, family is host-endian.
        if len(frame) < 5:
            return None
        family_le = int.from_bytes(frame[:4], "little")
        family_be = int.from_bytes(frame[:4], "big")
        payload = frame[4:]
        if family_le in (2, 24, 28, 30):
            return _ipv4_udp(payload) if payload[0] >> 4 == 4 else _ipv6_udp(payload) if payload[0] >> 4 == 6 else None
        if family_be in (2, 24, 28, 30):
            return _ipv4_udp(payload) if payload[0] >> 4 == 4 else _ipv6_udp(payload) if payload[0] >> 4 == 6 else None
    return None


def _rtp_header(payload: bytes) -> tuple[int, int, int, int] | None:
    """Return (payload type, sequence, timestamp, SSRC) for plausible RTP v2."""
    if len(payload) < 12 or payload[0] >> 6 != 2:
        return None
    csrc_count = payload[0] & 0x0F
    header_length = 12 + 4 * csrc_count
    if len(payload) < header_length:
        return None
    if payload[0] & 0x10:
        if len(payload) < header_length + 4:
            return None
        extension_words = int.from_bytes(payload[header_length + 2:header_length + 4], "big")
        header_length += 4 + 4 * extension_words
        if len(payload) < header_length:
            return None
    if payload[0] & 0x20:
        padding = payload[-1]
        if padding == 0 or padding > len(payload) - header_length:
            return None
    return (
        payload[1] & 0x7F,
        int.from_bytes(payload[2:4], "big"),
        int.from_bytes(payload[4:8], "big"),
        int.from_bytes(payload[8:12], "big"),
    )


def inspect_pcap(path: Path, *, max_packets: int = 20_000) -> dict[str, object]:
    if max_packets < 1:
        raise ValueError("max_packets must be positive")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        stream.seek(0)
        magic = stream.read(4)
        stream.seek(0)
        is_pcapng = magic == b"\x0a\x0d\x0d\x0a"
        if is_pcapng:
            interface_summaries: list[dict[str, int]] = []
            packet_iterator = _iter_pcapng_packets(stream, interface_summaries)
            link_type = None
        else:
            endian, link_type, snaplen = _read_global_header(stream)
            interface_summaries = [{
                "section": 0,
                "interface": 0,
                "link_type": link_type,
                "snap_length": snaplen,
            }]
            packet_iterator = ((link_type, frame) for frame in _iter_records(stream, endian, max_packets, snaplen))
        flows: dict[tuple[str, str, int, int, int, int], FlowStats] = {}
        udp_flows: dict[tuple[int, int], UdpFlowStats] = {}
        packets_read = 0
        udp_count = 0
        observed_link_types: set[int] = set()
        packet_limit_reached = False
        for packet_link_type, frame in packet_iterator:
            if packets_read >= max_packets:
                packet_limit_reached = True
                break
            packets_read += 1
            observed_link_types.add(packet_link_type)
            datagram = _extract_udp(frame, packet_link_type)
            if datagram is None:
                continue
            udp_count += 1
            udp_key = (datagram.source_port, datagram.destination_port)
            udp_flows.setdefault(udp_key, UdpFlowStats()).add(len(datagram.payload))
            parsed = _rtp_header(datagram.payload)
            if parsed is None:
                continue
            payload_type, _sequence, _timestamp, ssrc = parsed
            key = (datagram.source, datagram.destination, datagram.source_port,
                   datagram.destination_port, payload_type, ssrc)
            flows.setdefault(key, FlowStats()).add(datagram.payload)
        if not is_pcapng and packets_read == max_packets:
            # Preserve classic pcap's original semantics: determine whether
            # bytes remain without parsing a packet beyond the requested bound.
            packet_limit_reached = bool(stream.read(1))
        elif not packet_limit_reached and packets_read == max_packets:
            # Consume at most one additional packet to distinguish an exact-size
            # capture from a truncated-by-limit scan. Metadata blocks are bounded.
            try:
                next(packet_iterator)
                packet_limit_reached = True
            except StopIteration:
                pass
    flow_summaries = []
    for index, (key, stats) in enumerate(sorted(flows.items()), start=1):
        _src, _dst, src_port, dst_port, _payload, _ssrc = key
        flow_summaries.append({
            "flow": f"flow_{index}",
            "source_port": src_port,
            "destination_port": dst_port,
            "payload_types": sorted(stats.payload_types),
            "ssrcs": [f"0x{value:08x}" for value in sorted(stats.ssrcs)],
            "packets": stats.packets,
            "rtp_bytes": stats.bytes,
            "first_sequence": stats.first_sequence,
            "last_sequence": stats.last_sequence,
            "first_timestamp": stats.first_timestamp,
            "last_timestamp": stats.last_timestamp,
            "sequence_gaps": stats.sequence_gaps,
            "duplicates": stats.duplicates,
            "out_of_order": stats.out_of_order,
        })
    udp_flow_summaries = []
    for index, ((src_port, dst_port), stats) in enumerate(sorted(udp_flows.items()), start=1):
        udp_flow_summaries.append({
            "flow": f"udp_flow_{index}",
            "source_port": src_port,
            "destination_port": dst_port,
            "packets": stats.packets,
            "payload_bytes": stats.payload_bytes,
            "min_payload_length": stats.min_payload_length,
            "max_payload_length": stats.max_payload_length,
        })
    return {
        "pcap_sha256": digest.hexdigest(),
        "capture_format": "pcapng" if is_pcapng else "pcap",
        "link_type": link_type if link_type is not None else (next(iter(observed_link_types)) if len(observed_link_types) == 1 else None),
        "link_types": sorted(observed_link_types),
        "interfaces": interface_summaries,
        "link_type_supported": all(value in _SUPPORTED_LINK_TYPES for value in observed_link_types),
        "packets_read": packets_read,
        "packet_limit_reached": packet_limit_reached,
        "udp_datagrams": udp_count,
        "udp_flow_summaries": udp_flow_summaries,
        "rtp_candidate_flows": flow_summaries,
        "interpretation": "RTP v2 header candidates only; encrypted payload is not decoded and this does not prove Sidecar admission.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path, help="tcpdump pcap or pcapng file")
    parser.add_argument("--max-packets", type=int, default=20_000)
    args = parser.parse_args()
    try:
        print(json.dumps(inspect_pcap(args.pcap, max_packets=args.max_packets), indent=2))
    except (OSError, PcapError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
