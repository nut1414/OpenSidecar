"""Bounded IPv4 multicast mDNS probe for Windows Wi-Fi/LAN visibility of RDLink.

Reuses DNS-SD parsing from sidecar_usb_activation_capture and emits only counts
and RDLink service ports (no hostnames, TXT values, IP addresses, or IDs).
"""
import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import select
import socket
import struct
import time


def _load_common():
    source = Path(__file__).resolve().parents[1] / "macos-lab" / "sidecar_usb_activation_capture.py"
    spec = importlib.util.spec_from_file_location("sidecar_dns_metadata", source)
    common = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(common)
    return common


def rdlink_ports(records):
    return sorted({
        value[0] for owner, kind, value in records
        if kind == 33 and owner.lower().endswith("._rdlink._tcp.local.")
        and 0 < value[0] <= 65535
    })


def make_qu_query(qm_query):
    """Set the mDNS QU (unicast-response) bit 0x8000 on all QCLASS fields."""
    if len(qm_query) < 12:
        raise ValueError("short DNS query")
    qdcount = struct.unpack_from("!H", qm_query, 4)[0]
    buf = bytearray(qm_query)
    offset = 12
    for _ in range(qdcount):
        while offset < len(buf):
            length = buf[offset]
            offset += 1
            if length == 0:
                break
            if length >= 0xC0 or offset + length > len(buf):
                raise ValueError("unexpected DNS label in query")
            offset += length
        if offset + 4 > len(buf):
            raise ValueError("truncated DNS question")
        qclass = struct.unpack_from("!H", buf, offset + 2)[0]
        struct.pack_into("!H", buf, offset + 2, qclass | 0x8000)
        offset += 4
    return bytes(buf)


def _local_ipv4_addresses():
    addrs = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip_str = info[4][0]
            addr = ipaddress.IPv4Address(ip_str)
            if not addr.is_loopback and not addr.is_link_local and not addr.is_multicast:
                if ip_str not in addrs:
                    addrs.append(ip_str)
    except OSError:
        pass
    return addrs or ["0.0.0.0"]


def parse_mdns_response(common, data):
    """Parse an mDNS response accepting RFC 6762 ident=0 or echoed ident=0x5343.

    Returns None for non-response mDNS packets (queries, QR=0).
    """
    if len(data) < 12:
        raise ValueError("short_dns")
    ident, flags, *_ = struct.unpack_from("!6H", data)
    if not (flags & 0x8000):
        return None
    if ident not in (0, 0x5343) or (flags & 0x7A0F):
        raise ValueError("unexpected_dns_header")
    patched = struct.pack("!H", 0x5343) + data[2:] if ident == 0 else data
    return common.parse_response(patched)


def collect(seconds):
    common = _load_common()
    qm_query = common.make_query()
    qu_query = make_qu_query(qm_query)
    group = ("224.0.0.251", 5353)
    counts = {service: 0 for service in common.SERVICES}
    ports = set()
    queries = responses = invalid = 0

    sockets = []
    try:
        mcast = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        mcast.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        mcast.bind(("0.0.0.0", 5353))
        mcast.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        for iface_ip in _local_ipv4_addresses():
            try:
                mreq = socket.inet_aton("224.0.0.251") + socket.inet_aton(iface_ip)
                mcast.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass
        sockets.append(mcast)
    except OSError:
        pass

    ucast = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    ucast.bind(("0.0.0.0", 0))
    ucast.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    sockets.append(ucast)

    for sock in sockets:
        sock.setblocking(False)

    local_ifaces = _local_ipv4_addresses()
    try:
        deadline = time.monotonic() + seconds
        next_query = 0.0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if now >= next_query:
                for iface_ip in local_ifaces:
                    try:
                        if iface_ip != "0.0.0.0":
                            ucast.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface_ip))
                        ucast.sendto(qu_query, group)
                        queries += 1
                    except OSError:
                        pass
                if len(sockets) > 1:
                    try:
                        sockets[0].sendto(qm_query, group)
                        queries += 1
                    except OSError:
                        pass
                next_query = now + 1.0
            readable, _, _ = select.select(sockets, [], [], min(0.2, max(0.0, deadline - now)))
            for sock in readable:
                try:
                    data, _ = sock.recvfrom(65535)
                except OSError:
                    continue
                try:
                    records = parse_mdns_response(common, data)
                except (ValueError, UnicodeError):
                    invalid += 1
                    continue
                if records is None:
                    continue
                responses += 1
                ports.update(rdlink_ports(records))
                for service, values in common.service_counts(records).items():
                    if values["ptr"] or values["srv"]:
                        counts[service] += 1
    finally:
        for sock in sockets:
            sock.close()

    return {
        "event": "wifi_mdns_probe",
        "queries": queries,
        "responses": responses,
        "invalid_responses": invalid,
        "rdlink_candidates": len(ports),
        "rdlink_ports": sorted(ports),
        "service_response_counts": counts,
        "raw_values_saved": False,
    }


def _self_test():
    common = _load_common()
    qm = common.make_query()
    qu = make_qu_query(qm)
    assert len(qm) == len(qu) and qm != qu
    rows = [
        ("peer._rdlink._tcp.local.", 33, (51052, "peer.local.")),
        ("peer._companion-link._tcp.local.", 33, (49152, "peer.local.")),
        ("peer._rdlink._tcp.local.", 33, (0, "peer.local.")),
    ]
    assert rdlink_ports(rows) == [51052]
    fake_resp = struct.pack("!6H", 0, 0x8400, 0, 0, 0, 0)
    assert parse_mdns_response(common, fake_resp) == []
    fake_query = struct.pack("!6H", 0, 0, 0, 0, 0, 0)
    assert parse_mdns_response(common, fake_query) is None
    print(json.dumps({"event": "wifi_mdns_probe_self_test", "ok": True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--seconds", type=int, choices=range(3, 31), default=8)
    args = parser.parse_args()
    if args.self_test:
        _self_test()
        return 0
    print(json.dumps(collect(args.seconds)), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
