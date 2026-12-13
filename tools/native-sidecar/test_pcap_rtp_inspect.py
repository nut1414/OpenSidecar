import struct
import tempfile
import unittest
from pathlib import Path

from pcap_rtp_inspect import PcapError, inspect_pcap


def _ethernet_ipv4_udp(source_ip, destination_ip, source_port, destination_port, payload):
    import ipaddress

    source = ipaddress.IPv4Address(source_ip).packed
    destination = ipaddress.IPv4Address(destination_ip).packed
    udp = struct.pack(">HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
    total_length = 20 + len(udp)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_length, 1, 0, 64, 17, 0, source, destination)
    return bytes.fromhex("00112233445566778899aabb0800") + ip + udp


def _rtp(sequence, *, timestamp=90000, ssrc=0x11223344, payload_type=96, encrypted=b"opaque"):
    return struct.pack(">BBHII", 0x80, payload_type, sequence, timestamp, ssrc) + encrypted


def _pcap(frames, *, endian="<", link_type=1, snaplen=65535):
    magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
    header = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, snaplen, link_type)
    return header + b"".join(
        struct.pack(endian + "IIII", 10, i, len(frame), len(frame)) + frame
        for i, frame in enumerate(frames)
    )


def _ng_block(endian, block_type, body):
    length = 12 + len(body)
    assert length % 4 == 0
    return struct.pack(endian + "II", block_type, length) + body + struct.pack(endian + "I", length)


def _pcapng(frames_by_interface, *, endian="<", link_types=None, snaplens=None, obsolete=False):
    link_types = link_types or [1] * len(frames_by_interface)
    snaplens = snaplens or [65535] * len(frames_by_interface)
    bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    section_body = bom + struct.pack(endian + "HHq", 1, 0, -1)
    output = bytearray(_ng_block(endian, 0x0A0D0D0A, section_body))
    for link_type, snaplen in zip(link_types, snaplens):
        output += _ng_block(endian, 1, struct.pack(endian + "HHI", link_type, 0, snaplen))
    for interface_id, frames in enumerate(frames_by_interface):
        for frame in frames:
            padded = frame + bytes((-len(frame)) % 4)
            if obsolete:
                body = struct.pack(endian + "HHIIII", interface_id, 0, 0, 0, len(frame), len(frame)) + padded
                output += _ng_block(endian, 2, body)
            else:
                body = struct.pack(endian + "IIIII", interface_id, 0, 0, len(frame), len(frame)) + padded
                output += _ng_block(endian, 6, body)
    return bytes(output)


def _temporary_directory():
    # Keep test fixtures inside the writable repository sandbox on Windows.
    root = Path(__file__).resolve().parents[2] / ".task-tmp"
    root.mkdir(exist_ok=True)
    return tempfile.TemporaryDirectory(dir=root)


class PcapRtpInspectTests(unittest.TestCase):
    def test_summarizes_only_clear_headers_and_tracks_wrap_without_payload_output(self):
        frames = [
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 50000, 50001, _rtp(0xFFFE)),
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 50000, 50001, _rtp(0xFFFF)),
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 50000, 50001, _rtp(0)),
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 50000, 50001, _rtp(2)),
        ]
        with _temporary_directory() as directory:
            path = Path(directory, "media.pcap")
            path.write_bytes(_pcap(frames))
            report = inspect_pcap(path)
        self.assertEqual(report["packets_read"], 4)
        self.assertEqual(report["udp_datagrams"], 4)
        flow, = report["rtp_candidate_flows"]
        self.assertEqual(flow["source_port"], 50000)
        self.assertEqual(flow["destination_port"], 50001)
        self.assertEqual(flow["packets"], 4)
        self.assertEqual(flow["payload_types"], [96])
        self.assertEqual(flow["ssrcs"], ["0x11223344"])
        self.assertEqual(flow["sequence_gaps"], 1)
        self.assertEqual(flow["duplicates"], 0)
        self.assertEqual(flow["out_of_order"], 0)
        self.assertNotIn("192.0.2.1", str(report))
        self.assertNotIn("opaque", str(report))

    def test_respects_packet_limit_and_counts_non_rtp_udp(self):
        frames = [
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 1, 2, b"not RTP"),
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 50000, 50001, _rtp(4)),
        ]
        with _temporary_directory() as directory:
            path = Path(directory, "bounded.pcap")
            path.write_bytes(_pcap(frames))
            report = inspect_pcap(path, max_packets=1)
        self.assertEqual(report["packets_read"], 1)
        self.assertEqual(report["udp_datagrams"], 1)
        self.assertEqual(report["rtp_candidate_flows"], [])
        self.assertTrue(report["packet_limit_reached"])

    def test_summarizes_udp_ports_and_lengths_without_endpoint_addresses_or_payloads(self):
        frames = [
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 5353, 5353, b"first"),
            _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 5353, 5353, b"second-packet"),
            _ethernet_ipv4_udp("192.0.2.2", "192.0.2.1", 5353, 60000, b"reply"),
        ]
        with _temporary_directory() as directory:
            path = Path(directory, "udp-flows.pcap")
            path.write_bytes(_pcap(frames))
            report = inspect_pcap(path)
        first, second = report["udp_flow_summaries"]
        self.assertEqual(first["source_port"], 5353)
        self.assertEqual(first["destination_port"], 5353)
        self.assertEqual(first["packets"], 2)
        self.assertEqual(first["min_payload_length"], 5)
        self.assertEqual(first["max_payload_length"], 13)
        self.assertEqual(second["source_port"], 5353)
        self.assertEqual(second["destination_port"], 60000)
        self.assertEqual(second["packets"], 1)
        serialized = str(report)
        self.assertNotIn("192.0.2.1", serialized)
        self.assertNotIn("192.0.2.2", serialized)
        self.assertNotIn("first", serialized)
        self.assertNotIn("second-packet", serialized)

    def test_reports_unsupported_capture_link_type(self):
        with _temporary_directory() as directory:
            path = Path(directory, "usbmon.pcap")
            path.write_bytes(_pcap([bytes(12)], link_type=220))
            report = inspect_pcap(path)
        self.assertFalse(report["link_type_supported"])
        self.assertEqual(report["packets_read"], 1)
        self.assertEqual(report["udp_datagrams"], 0)
        self.assertFalse(report["packet_limit_reached"])

    def test_rejects_record_larger_than_declared_snap_length(self):
        frame = _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 1, 2, b"x")
        with _temporary_directory() as directory:
            path = Path(directory, "oversized-record.pcap")
            path.write_bytes(_pcap([frame], snaplen=32))
            with self.assertRaisesRegex(PcapError, "snap length"):
                inspect_pcap(path)

    def test_rejects_pcapng_and_truncated_records(self):
        with _temporary_directory() as directory:
            path = Path(directory, "bad.pcap")
            path.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(20))
            with self.assertRaises(PcapError):
                inspect_pcap(path)
            path.write_bytes(_pcap([]) + b"\x01\x02")
            with self.assertRaises(PcapError):
                inspect_pcap(path)

    def test_pcapng_epb_supports_section_endianness_and_per_interface_link_types(self):
        ethernet = _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 50000, 50001, _rtp(7))
        raw_ipv4 = ethernet[14:]
        for endian in ("<", ">"):
            with self.subTest(endian=endian), _temporary_directory() as directory:
                path = Path(directory, "multi-interface.pcapng")
                path.write_bytes(_pcapng([[ethernet], [raw_ipv4]], endian=endian,
                                         link_types=[1, 228], snaplens=[65535, 65535]))
                report = inspect_pcap(path)
            self.assertEqual(report["capture_format"], "pcapng")
            self.assertEqual(report["packets_read"], 2)
            self.assertEqual(report["udp_datagrams"], 2)
            self.assertEqual(report["link_types"], [1, 228])
            self.assertEqual(report["interfaces"], [
                {"section": 0, "interface": 0, "link_type": 1, "snap_length": 65535},
                {"section": 0, "interface": 1, "link_type": 228, "snap_length": 65535},
            ])
            self.assertIsNone(report["link_type"])
            self.assertEqual(report["rtp_candidate_flows"][0]["packets"], 2)
            self.assertNotIn("192.0.2.1", str(report))

    def test_pcapng_obsolete_packet_block_and_packet_limit(self):
        frames = [_ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 1, 2, _rtp(i)) for i in range(3)]
        with _temporary_directory() as directory:
            path = Path(directory, "obsolete.pcapng")
            path.write_bytes(_pcapng([frames], obsolete=True))
            report = inspect_pcap(path, max_packets=2)
        self.assertEqual(report["packets_read"], 2)
        self.assertTrue(report["packet_limit_reached"])
        self.assertEqual(report["rtp_candidate_flows"][0]["packets"], 2)

    def test_pcapng_exact_packet_limit_and_invalid_interface_snaplen(self):
        frame = _ethernet_ipv4_udp("192.0.2.1", "192.0.2.2", 1, 2, _rtp(1))
        with _temporary_directory() as directory:
            path = Path(directory, "exact.pcapng")
            path.write_bytes(_pcapng([[frame]]))
            report = inspect_pcap(path, max_packets=1)
            self.assertFalse(report["packet_limit_reached"])
            path.write_bytes(_pcapng([[frame]], snaplens=[32]))
            with self.assertRaisesRegex(PcapError, "snap length"):
                inspect_pcap(path)
            path.write_bytes(_pcapng([[frame]], snaplens=[0]))
            self.assertEqual(inspect_pcap(path)["udp_datagrams"], 1)

    def test_pcapng_rejects_simple_packet_blocks_and_bad_trailers(self):
        frame = bytes(4)
        capture = bytearray(_pcapng([[frame]]))
        capture[-4:] = struct.pack("<I", 16)
        with _temporary_directory() as directory:
            path = Path(directory, "bad.pcapng")
            path.write_bytes(capture)
            with self.assertRaisesRegex(PcapError, "trailer"):
                inspect_pcap(path)
            section = _ng_block("<", 0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
            interface = _ng_block("<", 1, struct.pack("<HHI", 1, 0, 65535))
            simple_packet = _ng_block("<", 3, struct.pack("<I", len(frame)) + frame)
            path.write_bytes(section + interface + simple_packet)
            with self.assertRaisesRegex(PcapError, "Simple Packet"):
                inspect_pcap(path)
            malformed_interface = _ng_block("<", 1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 1, 4))
            path.write_bytes(section + malformed_interface)
            with self.assertRaisesRegex(PcapError, "option value"):
                inspect_pcap(path)


if __name__ == "__main__":
    unittest.main()
