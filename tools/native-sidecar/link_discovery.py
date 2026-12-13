"""Passive Ethernet/IP/ND/mDNS evidence from NCM frames, not peer authentication.

Supported UDP/ICMP metadata is checked before service/ND discovery. Fragments and active routing headers are
not reassembled; their transport data is never treated as a service reply.
Observed addresses/advertisements are candidates, never verified reachability.
"""
from collections import Counter
from dataclasses import dataclass
import hashlib
import ipaddress
import re
import struct

from dns_probe import ParseError, parse_dns

SERVICE_OWNER = re.compile(r"^_[a-z0-9][a-z0-9-]{0,62}\._(?:tcp|udp)\.local\.$")


class PacketError(ValueError):
    pass


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return ~value & 0xffff


def _unicast_mac(mac):
    return len(mac) == 6 and mac != b"\0" * 6 and not mac[0] & 1


@dataclass(frozen=True)
class Packet:
    mac: bytes
    kind: str
    source: str | None = None
    destination: str | None = None
    nd_target: str | None = None
    records: tuple = ()


def _udp(payload, pseudo):
    if len(payload) < 8:
        raise PacketError("truncated UDP")
    source, destination, size, check = struct.unpack_from("!HHHH", payload)
    if size < 8 or size != len(payload):
        raise PacketError("invalid UDP length")
    if not check and len(pseudo) == 40:
        raise PacketError("IPv6 UDP checksum is mandatory")
    if check and checksum(pseudo + payload):
        raise PacketError("invalid UDP checksum")
    return source, destination, payload[8:]


def _nd(payload, source, destination, hop):
    if len(payload) < 4:
        raise PacketError("truncated ICMPv6")
    kind, code = payload[:2]
    names = {133: (8, "router_solicitation"), 134: (16, "router_advertisement"),
             135: (24, "neighbor_solicitation"), 136: (24, "neighbor_advertisement")}
    if kind not in names:
        return "icmpv6", None
    minimum, name = names[kind]
    if hop != 255 or code != 0 or len(payload) < minimum:
        raise PacketError("invalid neighbor discovery header")
    if kind == 134 and not source.is_link_local:
        raise PacketError("router advertisement source must be link-local")
    if kind == 136 and source.is_unspecified:
        raise PacketError("neighbor advertisement source is unspecified")
    target = None
    if kind in (135, 136):
        target = ipaddress.IPv6Address(payload[8:24])
        if target.is_multicast or target.is_unspecified:
            raise PacketError("invalid ND target")
        if kind == 136 and destination.is_multicast and payload[4] & 0x40:
            raise PacketError("solicited NA cannot have multicast destination")
        if kind == 135 and source.is_unspecified:
            solicited = ipaddress.IPv6Address(bytes.fromhex("ff0200000000000000000001ff") + target.packed[-3:])
            if destination != solicited:
                raise PacketError("DAD solicitation destination mismatch")
    position = minimum
    while position < len(payload):
        if position + 2 > len(payload) or not payload[position + 1]:
            raise PacketError("zero or truncated ND option")
        option, units = payload[position:position + 2]
        size = units * 8
        if position + size > len(payload):
            raise PacketError("truncated ND option")
        if option in (1, 2):
            if size != 8 or not _unicast_mac(payload[position + 2:position + 8]):
                raise PacketError("invalid Ethernet ND option")
            if option == 1 and source.is_unspecified:
                raise PacketError("unspecified ND source cannot include source address option")
        if option == 3 and (size != 32 or payload[position + 2] > 128):
            raise PacketError("invalid ND prefix option")
        position += size
    return name, str(target) if target else None


def _mdns(payload, source_port, destination_port, hop):
    if 5353 not in (source_port, destination_port) or hop != 255:
        return ()
    try:
        _, response, records = parse_dns(payload)
    except ParseError as error:
        raise PacketError(f"invalid mDNS: {error}") from error
    return tuple(records) if response else ()


def parse_frame(frame: bytes) -> Packet:
    if not isinstance(frame, bytes) or not 14 <= len(frame) <= 65535:
        raise PacketError("invalid Ethernet length")
    mac = frame[6:12]
    if not _unicast_mac(mac):
        raise PacketError("invalid Ethernet source")
    kind = int.from_bytes(frame[12:14], "big")
    offset = 14
    for _ in range(2):
        if kind not in (0x8100, 0x88a8):
            break
        if len(frame) < offset + 4:
            raise PacketError("truncated VLAN tag")
        kind = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    if kind in (0x8100, 0x88a8):
        raise PacketError("VLAN nesting exceeds local limit")
    data = frame[offset:]
    if kind == 0x0806:
        if len(data) < 28 or struct.unpack_from("!HHBB", data) != (1, 0x0800, 6, 4):
            raise PacketError("unsupported or truncated ARP")
        operation = struct.unpack_from("!H", data, 6)[0]
        if operation not in (1, 2) or data[8:14] != mac:
            raise PacketError("invalid ARP operation or sender mapping")
        source, target = ipaddress.IPv4Address(data[14:18]), ipaddress.IPv4Address(data[24:28])
        if source.is_multicast or source.is_loopback or source == ipaddress.IPv4Address("255.255.255.255"):
            raise PacketError("invalid ARP source")
        return Packet(mac, "arp", None if source.is_unspecified else str(source), str(target))
    if kind == 0x0800:
        if len(data) < 20 or data[0] >> 4 != 4:
            raise PacketError("invalid IPv4 header")
        header = (data[0] & 15) * 4
        size = int.from_bytes(data[2:4], "big")
        if not 20 <= header <= size <= len(data) or checksum(data[:header]):
            raise PacketError("invalid IPv4 length or header checksum")
        source, destination = ipaddress.IPv4Address(data[12:16]), ipaddress.IPv4Address(data[16:20])
        if source.is_multicast or source.is_loopback or source == ipaddress.IPv4Address("255.255.255.255"):
            raise PacketError("invalid IPv4 source")
        fragment = int.from_bytes(data[6:8], "big")
        if fragment & 0x8000:
            raise PacketError("reserved IPv4 fragment flag")
        if fragment & 0x3fff:
            return Packet(mac, "ipv4_fragment", str(source), str(destination))
        payload = data[header:size]
        records = ()
        if data[9] == 17:
            pseudo = source.packed + destination.packed + struct.pack("!BBH", 0, 17, len(payload))
            sport, dport, content = _udp(payload, pseudo)
            records = _mdns(content, sport, dport, data[8])
        return Packet(mac, "ipv4", None if source.is_unspecified else str(source), str(destination), records=records)
    if kind != 0x86dd:
        return Packet(mac, f"ether_type_0x{kind:04x}")
    if len(data) < 40 or data[0] >> 4 != 6:
        raise PacketError("invalid IPv6 header")
    size = int.from_bytes(data[4:6], "big")
    if size + 40 > len(data):
        raise PacketError("truncated IPv6 or unsupported jumbogram")
    source, destination = ipaddress.IPv6Address(data[8:24]), ipaddress.IPv6Address(data[24:40])
    if source.is_multicast or source.is_loopback:
        raise PacketError("invalid IPv6 source")
    protocol, hop, cursor = data[6], data[7], 40
    if not size:
        if protocol == 59:
            return Packet(mac, "ipv6_no_next", None if source.is_unspecified else str(source), str(destination))
        raise PacketError("unsupported IPv6 jumbogram or missing payload")
    end = size + 40
    for _ in range(8):
        if protocol not in (0, 43, 60):
            break
        if cursor + 2 > end:
            raise PacketError("truncated IPv6 extension")
        length = (data[cursor + 1] + 1) * 8
        if cursor + length > end:
            raise PacketError("invalid IPv6 extension length")
        if protocol in (0, 60):
            if protocol == 0 and cursor != 40:
                raise PacketError("Hop-by-Hop header must follow the IPv6 header")
            option = cursor + 2
            while option < cursor + length:
                if data[option] == 0:  # Pad1
                    option += 1
                    continue
                if option + 2 > cursor + length or option + 2 + data[option + 1] > cursor + length:
                    raise PacketError("invalid IPv6 option length")
                if data[option] not in (1, 5) and data[option] & 0xc0:
                    return Packet(mac, "ipv6_unsupported_option", str(source), str(destination))
                if data[option] == 5 and data[option + 1] != 2:
                    raise PacketError("invalid IPv6 Router Alert length")
                option += 2 + data[option + 1]
        if protocol == 43 and data[cursor + 3]:
            return Packet(mac, "ipv6_active_routing", str(source), str(destination))
        protocol, cursor = data[cursor], cursor + length
    else:
        if protocol in (0, 43, 60):
            raise PacketError("IPv6 extension count exceeds local limit")
    if protocol == 44:
        # RFC6980 forbids fragmented ND; skip even atomic fragments, no inference.
        if cursor + 8 > end:
            raise PacketError("truncated IPv6 fragment")
        return Packet(mac, "ipv6_fragment", str(source), str(destination))
    payload = data[cursor:end]
    pseudo = source.packed + destination.packed + struct.pack("!I3xB", len(payload), protocol)
    name, target, records = "ipv6", None, ()
    if protocol == 17:
        if source.is_unspecified:
            raise PacketError("unspecified IPv6 UDP source")
        sport, dport, content = _udp(payload, pseudo)
        records = _mdns(content, sport, dport, hop)
    elif protocol == 58:
        if checksum(pseudo + payload):
            raise PacketError("invalid ICMPv6 checksum")
        name, target = _nd(payload, source, destination, hop)
    return Packet(mac, name, None if source.is_unspecified else str(source), str(destination), target, records)


class Discovery:
    """Bounded observations across packets. DNS lifetimes use monotonic time.

    This is a candidate catalog, not a full mDNS resolver/cache. Cache-flush RRsets
    are not interpreted; conflicting endpoints remain separate observations.
    Source identity is untrusted. No packet changes OS routes or neighbor caches.
    """
    def __init__(self):
        self.peers = {}
        self.records = {}
        self.counts = Counter()
        self.rejected = 0
        self.limited = False

    def feed(self, frame, now):
        self.records = {k: v for k, v in self.records.items() if v[1] > now}
        try:
            packet = parse_frame(frame)
        except PacketError:
            self.rejected += 1
            return
        self.counts[packet.kind] += 1
        if packet.mac not in self.peers:
            if len(self.peers) >= 32:
                self.limited = True
                return
            self.peers[packet.mac] = set()
        addresses = self.peers[packet.mac]
        if packet.source and packet.source not in addresses:
            if len(addresses) < 64:
                addresses.add(packet.source)
            else:
                self.limited = True
        # Keep DNS records associated with the observed Ethernet source.
        for record in packet.records:
            key = (packet.mac, record["owner"], record["type"],
                   record.get("target"), record.get("port"), record.get("address"))
            if not record["ttl"]:
                self.records.pop(key, None)
                continue
            if len(self.records) >= 512 and key not in self.records:
                self.limited = True
                continue
            self.records[key] = (record, now + min(record["ttl"], 3600))

    def summary(self, now, *, include_addresses=False):
        candidates = []
        active = [(key[0], record) for key, (record, expiry) in self.records.items() if expiry > now]
        for mac, addresses in sorted(self.peers.items()):
            records = [r for owner, r in active if owner == mac]
            services = []
            instances = {(r["owner"], r["target"]) for r in records
                         if r["type"] == 12 and SERVICE_OWNER.fullmatch(r["owner"])}
            for service, instance in sorted(instances):
                for srv in records:
                    if srv["type"] != 33 or srv["owner"] != instance or not srv["port"]:
                        continue
                    rr_addresses = sorted({r["address"] for r in records
                        if r["type"] in (1, 28) and r["owner"] == srv["target"]})
                    # TXT values can carry pairing secrets. Preserve names only
                    # so protocol discovery can be analyzed without exposing them.
                    txt_keys = sorted({key for r in records
                        if r["type"] == 16 and r["owner"] == instance
                        for key in r.get("txt_keys", ())})
                    services.append({"service": service, "instance_hash": hashlib.sha256(instance.encode()).hexdigest()[:16],
                        "port": srv["port"], "advertised_address_count": len(rr_addresses),
                        "txt_keys": txt_keys,
                        **({"advertised_addresses": rr_addresses} if include_addresses else {})})
            item = {"peer_hash": hashlib.sha256(mac).hexdigest()[:16],
                    "observed_address_count": len(addresses),
                    "ipv6_link_local_count": sum(ipaddress.ip_address(a).version == 6 and ipaddress.ip_address(a).is_link_local for a in addresses),
                    "service_candidates": services, "reachability_verified": False}
            if include_addresses:
                item.update(mac=mac.hex(":"), observed_addresses=sorted(addresses))
            candidates.append(item)
        return {"frame_kinds": dict(sorted(self.counts.items())), "rejected_frames": self.rejected,
                "local_budget_exceeded": self.limited, "peer_candidates": candidates,
                "native_session_verified": False}
