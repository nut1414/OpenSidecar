import ipaddress
import json
import random
import struct
import unittest
from contextlib import redirect_stdout
import io
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from link_discovery import Discovery, PacketError, checksum, parse_frame


MAC = bytes.fromhex("020000000001")
SRC6, DST6 = "fe80::1234", "ff02::fb"


def ethernet(payload, kind=0x86dd):
    return bytes.fromhex("3333000000fb") + MAC + struct.pack("!H", kind) + payload


def ipv6(payload, protocol=17, source=SRC6, destination=DST6, hop=255):
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), protocol, hop,
                       ipaddress.IPv6Address(source).packed, ipaddress.IPv6Address(destination).packed) + payload


def icmp6(payload, source=SRC6, destination=DST6, hop=255):
    src, dst = ipaddress.IPv6Address(source).packed, ipaddress.IPv6Address(destination).packed
    payload = payload[:2] + b"\0\0" + payload[4:]
    check = checksum(src + dst + struct.pack("!I3xB", len(payload), 58) + payload)
    payload = payload[:2] + struct.pack("!H", check) + payload[4:]
    return ethernet(ipv6(payload, 58, source, destination, hop))


def udp6(payload, hop=255, protocol=17, extensions=b""):
    datagram = struct.pack("!HHHH", 5353, 5353, 8 + len(payload), 0) + payload
    pseudo = ipaddress.IPv6Address(SRC6).packed + ipaddress.IPv6Address(DST6).packed + struct.pack("!I3xB", len(datagram), 17)
    check = checksum(pseudo + datagram) or 0xffff
    datagram = datagram[:6] + struct.pack("!H", check) + datagram[8:]
    return ethernet(ipv6(extensions + datagram, protocol, hop=hop))


def name(text):
    return b"".join(bytes([len(label)]) + label.encode() for label in text.rstrip(".").split(".")) + b"\0"


def rr(owner, kind, content, ttl=120):
    return name(owner) + struct.pack("!HHIH", kind, 1, ttl, len(content)) + content


def dns(*records):
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


class DiscoveryTests(unittest.TestCase):
    def test_independent_ipv4_header_vector(self):
        # RFC1071-style checksum exercise plus known complete IPv4 header.
        self.assertEqual(checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220d)
        header = bytes.fromhex("45000073000040004011b5b1c0000201c00002c7")
        self.assertEqual(checksum(header), 0)
        # Fragment prevents transport inference, while header evidence remains.
        header = bytearray(header); header[6:8] = b"\x20\x00"; header[10:12] = b"\0\0"
        header[10:12] = struct.pack("!H", checksum(bytes(header)))
        frame = ethernet(bytes(header) + b"x" * (115 - 20), 0x0800)
        packet = parse_frame(frame)
        self.assertEqual(packet.kind, "ipv4_fragment")
        self.assertEqual(packet.source, "192.0.2.1")
        self.assertFalse(packet.records)

    def test_neighbor_advertisement_validation(self):
        payload = struct.pack("!BBHI", 136, 0, 0, 0x20000000) + ipaddress.IPv6Address(SRC6).packed + b"\x02\x01" + MAC
        packet = parse_frame(icmp6(payload))
        self.assertEqual(packet.kind, "neighbor_advertisement")
        self.assertEqual(packet.nd_target, SRC6)
        with self.assertRaises(PacketError):
            parse_frame(icmp6(payload, hop=64))
        bad = bytearray(icmp6(payload)); bad[-1] ^= 1
        with self.assertRaises(PacketError):
            parse_frame(bytes(bad))
        with self.assertRaises(PacketError):
            parse_frame(icmp6(payload[:4] + b"\x40\0\0\0" + payload[8:]))

    def test_ipv4_udp_optional_checksum_and_ip_options(self):
        content = dns(rr("_rdlink._tcp.local.", 12, name("Example._rdlink._tcp.local.")))
        src = ipaddress.IPv4Address("169.254.1.2").packed
        dst = ipaddress.IPv4Address("224.0.0.251").packed
        udp = struct.pack("!HHHH", 5353, 5353, 8 + len(content), 0) + content
        header = struct.pack("!BBHHHBBH4s4s", 0x46, 0, 24 + len(udp), 0, 0, 255, 17, 0, src, dst) + b"\x01\x01\0\0"
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        self.assertTrue(parse_frame(ethernet(header + udp + b"\0" * 10, 0x0800)).records)
        check = checksum(src + dst + struct.pack("!BBH", 0, 17, len(udp)) + udp) or 0xffff
        udp = udp[:6] + struct.pack("!H", check) + udp[8:]
        self.assertTrue(parse_frame(ethernet(header + udp, 0x0800)).records)
        with self.assertRaises(PacketError):
            parse_frame(ethernet(header + udp[:-1] + bytes([udp[-1] ^ 1]), 0x0800))
        with self.assertRaises(PacketError):
            parse_frame(ethernet(header + udp[:4] + b"\0\x08" + udp[6:], 0x0800))

    def test_catalog_budget_expiry_and_source_separation(self):
        cache = Discovery()
        record = rr("_rdlink._tcp.local.", 12, name("Example._rdlink._tcp.local."), ttl=1)
        first = udp6(dns(record))
        cache.feed(first, 0)
        second = bytearray(first); second[11] = 2
        cache.feed(bytes(second), 0)
        self.assertEqual(len(cache.peers), 2)
        self.assertEqual(len(cache.records), 2)
        for n in range(600):
            cache.feed(udp6(dns(rr(f"Host{n}.local.", 28, ipaddress.IPv6Address(SRC6).packed, ttl=1))), 0)
        self.assertEqual(len(cache.records), 512)
        self.assertTrue(cache.limited)
        cache.feed(udp6(dns(record)), 2)
        self.assertEqual(len(cache.records), 1)  # Expired entries don't block a new observation.

    def test_generic_service_candidates_not_only_rdlink(self):
        cache = Discovery()
        instance = "Example._companion-link._tcp.local."
        cache.feed(udp6(dns(
            rr("_companion-link._tcp.local.", 12, name(instance)),
            rr(instance, 33, struct.pack("!HHH", 0, 0, 43210) + name("host.local.")),
            rr(instance, 16, b"\x11rpPI=secret-value\x0cx-test=other"))), 0)
        candidate = cache.summary(0)["peer_candidates"][0]["service_candidates"][0]
        self.assertEqual(candidate["service"], "_companion-link._tcp.local.")
        self.assertEqual(candidate["port"], 43210)
        self.assertEqual(candidate["txt_keys"], ["rpPI", "x-test"])
        self.assertNotIn("secret-value", json.dumps(cache.summary(0)))
        self.assertNotIn("other", json.dumps(cache.summary(0)))

    def test_router_and_dad_validation(self):
        ra = bytes([134, 0, 0, 0]) + b"\0" * 12
        self.assertEqual(parse_frame(icmp6(ra)).kind, "router_advertisement")
        with self.assertRaises(PacketError):
            parse_frame(icmp6(ra, source="2001:db8::1"))
        target = ipaddress.IPv6Address("fe80::1234").packed
        ns = bytes([135, 0, 0, 0]) + b"\0" * 4 + target
        solicited = "ff02::1:ff00:1234"
        self.assertIsNone(parse_frame(icmp6(ns, source="::", destination=solicited)).source)
        with self.assertRaises(PacketError):
            parse_frame(icmp6(ns, source="::", destination="ff02::1"))
        with self.assertRaises(PacketError):
            parse_frame(icmp6(ns + b"\x01\x01" + MAC, source="::", destination=solicited))
        for option in (b"\x01\0", b"\x01\x02" + b"\0" * 6, b"\x01\x01\xff" + b"\0" * 5):
            with self.assertRaises(PacketError):
                parse_frame(icmp6(ns + option))

    def test_udp6_checksum_extensions_and_no_next(self):
        packet = udp6(dns())
        self.assertEqual(parse_frame(packet).source, SRC6)
        bad = bytearray(packet); bad[60:62] = b"\0\0"
        with self.assertRaises(PacketError):
            parse_frame(bytes(bad))
        bad = bytearray(packet); bad[-1] ^= 1
        with self.assertRaises(PacketError):
            parse_frame(bytes(bad))
        self.assertEqual(parse_frame(udp6(dns(), protocol=0, extensions=b"\x11\0" + b"\0" * 6)).source, SRC6)
        with self.assertRaises(PacketError):
            parse_frame(udp6(dns(), protocol=0, extensions=b"\x11\0\x20\xff" + b"\0" * 4))
        self.assertFalse(parse_frame(udp6(dns(), protocol=0, extensions=b"\x11\0\x40\0" + b"\0" * 4)).records)
        self.assertEqual(parse_frame(ethernet(ipv6(b"", 59))).kind, "ipv6_no_next")
        fragment = ethernet(ipv6(b"\x3a\0" + b"\0" * 6 + b"\0" * 24, 44))
        self.assertEqual(parse_frame(fragment).kind, "ipv6_fragment")
        self.assertFalse(parse_frame(fragment).records)
        with self.assertRaises(PacketError):
            parse_frame(ethernet(ipv6((b"\0\0" + b"\0" * 6) * 9, 0)))

    def test_vlan_and_arp(self):
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + MAC + ipaddress.IPv4Address("169.254.1.2").packed + b"\0" * 6 + b"\0" * 4
        packet = parse_frame(ethernet(b"\0\1\x08\x06" + arp, 0x8100))
        self.assertEqual(packet.source, "169.254.1.2")
        self.assertEqual(packet.kind, "arp")
        with self.assertRaises(PacketError):
            parse_frame(ethernet(arp[:8] + b"\xff" * 6 + arp[14:], 0x0806))
        with self.assertRaises(PacketError):
            parse_frame(ethernet(b"\0\1\x81\0" * 3 + arp, 0x8100))

    def test_split_dns_association_expiry_goodbye_and_redaction(self):
        service, instance, host = "_rdlink._tcp.local.", "PrivateName._rdlink._tcp.local.", "PrivateHost.local."
        ptr = rr(service, 12, name(instance), ttl=10)
        srv = rr(instance, 33, struct.pack("!HHH", 0, 0, 12345) + name(host), ttl=10)
        address = rr(host, 28, ipaddress.IPv6Address(SRC6).packed, ttl=10)
        cache = Discovery()
        cache.feed(udp6(dns(ptr)), 0)
        cache.feed(udp6(dns(srv, address)), 1)
        summary = cache.summary(2)
        candidate = summary["peer_candidates"][0]
        self.assertEqual(candidate["ipv6_link_local_count"], 1)
        self.assertEqual(candidate["service_candidates"][0]["port"], 12345)
        text = json.dumps(summary)
        for secret in (SRC6, MAC.hex(":"), "privatename", "privatehost"):
            self.assertNotIn(secret, text.lower())
        self.assertFalse(summary["native_session_verified"])
        self.assertEqual(cache.summary(11)["peer_candidates"][0]["service_candidates"], [])
        cache.feed(udp6(dns(ptr, srv, address)), 12)
        cache.feed(udp6(dns(rr(instance, 33, struct.pack("!HHH", 0, 0, 12345) + name(host), ttl=0))), 13)
        self.assertEqual(cache.summary(13)["peer_candidates"][0]["service_candidates"], [])
        self.assertIn(SRC6, cache.summary(13, include_addresses=True)["peer_candidates"][0]["observed_addresses"])
        self.assertEqual(parse_frame(udp6(dns(ptr, srv), hop=64)).records, ())

    def test_all_packet_truncations_and_mutations_are_bounded(self):
        packet = udp6(dns(rr("_rdlink._tcp.local.", 12, name("Example._rdlink._tcp.local."))))
        for size in range(14, len(packet)):
            with self.assertRaises(PacketError):
                parse_frame(packet[:size])
        rng = random.Random(4861)
        cache = Discovery()
        for _ in range(2000):
            bad = bytearray(packet)
            bad[rng.randrange(len(bad))] ^= rng.randrange(1, 256)
            cache.feed(bytes(bad), 0)
        self.assertLessEqual(len(cache.peers), 32)
        self.assertLessEqual(len(cache.records), 512)
        self.assertGreater(cache.rejected, 0)

    def test_probe_preserves_discovery_when_later_read_fails(self):
        import ncm_probe
        from native_usb import CONFIGURE, RELEASE, START4, NativeUsbError
        session = MagicMock()
        manager = MagicMock(); manager.__enter__.return_value = session
        link = MagicMock()
        link.bits = 32
        link.parameters.incoming.max_size = 16384
        link.receiver.pending_bytes = 0
        link.read.side_effect = [(SimpleNamespace(frames=(udp6(dns()),)),), NativeUsbError("timeout")]
        output = io.StringIO()
        with patch.object(ncm_probe, "UsbSession", return_value=manager), \
                patch.object(ncm_probe, "NcmLink", return_value=link), \
                patch("sys.argv", ["ncm_probe", "--prepare", "--reads", "2"]), redirect_stdout(output):
            self.assertEqual(ncm_probe.main(), 1)
        self.assertEqual([call.args[0] for call in session.control.call_args_list], [CONFIGURE, START4, RELEASE])
        self.assertIn('"ipv6_link_local_count": 1', output.getvalue())
        self.assertIn('"native_session_verified": false', output.getvalue())
        self.assertNotIn(SRC6, output.getvalue())
        session.write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
