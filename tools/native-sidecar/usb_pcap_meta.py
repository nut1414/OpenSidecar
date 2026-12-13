#!/usr/bin/env python3
"""Summarize USB pcap/pcapng traffic without printing packet contents or IDs.

Supports Darwin USB captures (DLT 266) and Linux usbmon captures (DLT 220).
Output contains aggregate transfer shape and safe control-request labels only.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from typing import Iterator

from pcap_rtp_inspect import (
    PcapError,
    _iter_pcapng_packets,
    _iter_records,
    _read_global_header,
)


_MAX_PACKETS = 2_000_000
_DARWIN = 266
_USBMON = 220
_DARWIN_TRANSFER_TYPES = {0: "control", 1: "isochronous", 2: "bulk", 3: "interrupt"}
_DARWIN_REQUESTS = {0: "submit", 1: "complete"}
_USBMON_EVENTS = {ord("S"): "submit", ord("C"): "complete", ord("E"): "error"}
_USBMON_TYPES = {0: "isochronous", 1: "interrupt", 2: "control", 3: "bulk"}
_STANDARD_REQUESTS = {
    (0x00, 5): "set_address",
    (0x00, 9): "set_configuration",
    (0x01, 11): "set_interface",
    (0x80, 6): "get_descriptor_device_or_config",
    (0x81, 6): "get_descriptor_interface_or_endpoint",
    (0x82, 6): "get_descriptor_endpoint",
    (0x80, 8): "get_configuration",
    (0x80, 0): "get_status_device",
    (0x81, 0): "get_status_interface",
    (0x82, 0): "get_status_endpoint",
}


def _control_label(data: bytes, offset: int, length: int) -> str:
    """Return a fixed allow-listed label; never return raw setup values."""
    if length < 8 or len(data) < offset + 8:
        return "control_setup_unavailable"
    request_type, request = data[offset], data[offset + 1]
    direction = "in" if request_type & 0x80 else "out"
    recipient = request_type & 0x1F
    if request_type & 0x60:
        return f"class_or_vendor_{direction}"
    # Include recipient in the lookup so arbitrary control values are not
    # surfaced. Unknown standard requests collapse to one fixed label.
    key = (request_type & 0x9F, request)
    if recipient not in (0, 1, 2):
        return "standard_other"
    return _STANDARD_REQUESTS.get(key, "standard_other")


def _darwin(frame: bytes) -> tuple[str, str, str, int, str] | None:
    # Darwin USB header is 32 bytes, with an explicit header-length byte at 2.
    if len(frame) < 32:
        return None
    header_length = frame[2]
    request = frame[3]
    if header_length < 32 or header_length > len(frame) or request not in _DARWIN_REQUESTS:
        return None
    # Wireshark maps the full Darwin byte through enum values 0..3; it is not
    # a bitfield. Other values collapse to a fixed unknown label.
    transfer = _DARWIN_TRANSFER_TYPES.get(frame[31], "unknown")
    endpoint = frame[30]
    direction = "in" if endpoint & 0x80 else "out"
    io_length = int.from_bytes(frame[4:8], "little")
    setup = "not_control"
    if transfer == "control" and request == 0:
        setup = _control_label(frame, header_length, len(frame) - header_length)
    return (_DARWIN_REQUESTS[request], transfer, direction, io_length, setup)


def _usbmon(frame: bytes) -> tuple[str, str, str, int, str] | None:
    # DLT_USB_LINUX_MMAPPED is the 64-byte extended usbmon header.
    if len(frame) < 64:
        return None
    event = _USBMON_EVENTS.get(frame[8])
    transfer = _USBMON_TYPES.get(frame[9])
    if event is None or transfer is None:
        return None
    endpoint = frame[10]
    direction = "in" if endpoint & 0x80 else "out"
    transfer_length = int.from_bytes(frame[32:36], "little")
    setup = "not_control"
    if transfer == "control":
        # Setup bytes are part of the fixed usbmon header. Summarize only a
        # fixed request label and discard all selector/index/length values.
        setup = _control_label(frame, 40, 8) if frame[14] == 0 else "control_setup_unavailable"
    return (event, transfer, direction, transfer_length, setup)


def _frames(path: Path, max_packets: int) -> Iterator[tuple[int, bytes]]:
    with path.open("rb") as stream:
        magic = stream.read(4)
        stream.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            interfaces: list[dict[str, int]] = []
            yield from _iter_pcapng_packets(stream, interfaces)
            return
        endian, link_type, snaplen = _read_global_header(stream)
        for frame in _iter_records(stream, endian, max_packets, snaplen):
            yield link_type, frame


def inspect(path: Path, max_packets: int = 200_000) -> dict[str, object]:
    if max_packets < 1 or max_packets > _MAX_PACKETS:
        raise ValueError(f"max_packets must be between 1 and {_MAX_PACKETS}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    counts: Counter[tuple[str, str, str, str]] = Counter()
    lengths: Counter[tuple[str, str, str]] = Counter()
    statuses: Counter[str] = Counter()
    control_request_classes: Counter[str] = Counter()
    link_types: Counter[str] = Counter()
    packets_read = malformed = 0
    iterator = iter(_frames(path, max_packets + 1))
    packet_limit_reached = False
    for _ in range(max_packets):
        try:
            link_type, frame = next(iterator)
        except StopIteration:
            break
        packets_read += 1
        link_types[str(link_type)] += 1
        parsed = _darwin(frame) if link_type == _DARWIN else _usbmon(frame) if link_type == _USBMON else None
        if parsed is None:
            malformed += 1
            continue
        event, transfer, direction, transfer_length, setup = parsed
        counts[(str(link_type), event, transfer, direction)] += 1
        lengths[(event, transfer, direction)] += transfer_length
        if transfer == "control":
            control_request_classes[setup] += 1
        # Completion status fields are platform-specific.
        status_bytes = frame[8:12] if link_type == _DARWIN else frame[28:32]
        status = int.from_bytes(status_bytes, "little", signed=True)
        if event != "submit":
            statuses[f"{'success' if status == 0 else 'nonzero'}:{transfer}"] += 1
    else:
        # One bounded lookahead distinguishes a complete exact-size file from
        # a capture truncated by --max-packets.
        try:
            next(iterator)
            packet_limit_reached = True
        except StopIteration:
            pass
    return {
        "schema": "usb_pcap_metadata_summary_v1",
        "pcap_sha256": digest.hexdigest(),
        "capture_format": "pcapng" if _is_pcapng(path) else "pcap",
        "link_type_packet_counts": dict(sorted(link_types.items())),
        "packets_read": packets_read,
        "packet_limit_reached": packet_limit_reached,
        "malformed_or_unsupported_packets": malformed,
        "transfer_event_counts": [
            {"link_type": int(link), "event": event, "transfer": transfer,
             "direction": direction, "packets": count}
            for (link, event, transfer, direction), count in sorted(counts.items())
        ],
        "completion_status_counts": dict(sorted(statuses.items())),
        "control_request_class_counts": dict(sorted(control_request_classes.items())),
        "reported_event_transfer_bytes": [
            {"event": event, "transfer": transfer, "direction": direction,
             "bytes": count}
            for (event, transfer, direction), count in sorted(lengths.items())
        ],
        "privacy": "No packet bytes, device addresses, endpoint numbers, bus/location, IO IDs, setup values, or USB payloads are emitted.",
    }


def _is_pcapng(path: Path) -> bool:
    with path.open("rb") as stream:
        return stream.read(4) == b"\x0a\x0d\x0d\x0a"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--max-packets", type=int, default=200_000)
    args = parser.parse_args()
    try:
        print(json.dumps(inspect(args.capture, args.max_packets), indent=2))
    except (OSError, PcapError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
