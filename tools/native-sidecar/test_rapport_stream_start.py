import unittest

from opack_inspect import decode, encode
from rapport_requests import RapportRequestLedger
from rapport_request_wire import encrypt_request_frame
from rapport_response import receive_response
from rapport_stream import RapportStreamState
from rapport_stream_start import (
    RP_CONNECTION_STREAM_TYPE,
    STREAM_START_REQUEST_ID,
    UDP_NWPATH_STREAM_TYPE,
    begin_rpconnection_stream_start,
    begin_udp_nwpath_stream_start,
    parse_udp_nwpath_stream_start_response,
)


class RapportStreamStartTests(unittest.TestCase):
    def setUp(self):
        self.ledger = RapportRequestLedger()
        self.public_key = bytes(range(32))

    def test_builds_rpconnection_internal_type2_stream_start_body_from_explicit_session_values(self):
        pending = begin_rpconnection_stream_start(
            self.ledger,
            stream_id="stream-123",
            local_public_key=self.public_key,
            traffic_flags=0x10203,
        )

        self.assertEqual(pending.request_id, STREAM_START_REQUEST_ID)
        self.assertEqual(
            pending.request,
            {
                "_streamID": "stream-123",
                "_streamKey": self.public_key,
                "_streamType": RP_CONNECTION_STREAM_TYPE,
                "_tf": 0x10203,
            },
        )
        self.assertEqual(pending.options, {})

    def test_includes_service_only_when_native_optional_field_is_present(self):
        pending = begin_rpconnection_stream_start(
            self.ledger,
            stream_id="stream-123",
            local_public_key=self.public_key,
            traffic_flags=0,
            service_type="com.example.display",
        )

        self.assertEqual(pending.request["_streamSrv"], "com.example.display")

    def test_preserves_response_handler_in_pending_entry(self):
        callback = lambda response: response.get("ok")
        pending = begin_rpconnection_stream_start(
            self.ledger,
            stream_id="stream-123",
            local_public_key=self.public_key,
            traffic_flags=0,
            response_handler=callback,
        )

        self.assertIs(pending.response_handler, callback)

    def test_stream_start_encrypts_and_correlates_with_synthetic_peer(self):
        client = RapportStreamState.from_keys(bytes(range(32)), bytes(range(32, 64)))
        peer = RapportStreamState.from_keys(bytes(range(32, 64)), bytes(range(32)))
        pending = begin_rpconnection_stream_start(
            self.ledger,
            stream_id="stream-123",
            local_public_key=self.public_key,
            traffic_flags=3,
        )

        outbound = encrypt_request_frame(
            pending, client, frame_tag=0x08, bt_high_priority=False
        )
        tag, plaintext = peer.decrypt_frame(outbound)
        envelope = decode(plaintext)

        self.assertEqual(tag, 0x08)
        self.assertEqual(envelope["_i"], STREAM_START_REQUEST_ID)
        self.assertEqual(envelope["_c"], pending.request)
        inbound = peer.encrypt_frame(
            0x08,
            encode({"_x": pending.xid, "_i": STREAM_START_REQUEST_ID, "ok": True}),
        )
        response = receive_response(inbound, client, self.ledger)

        self.assertTrue(response.envelope["ok"])
        self.assertIs(response.request, pending)
        self.assertEqual(self.ledger.pending_count, 0)

    def test_rejects_invalid_protocol_values(self):
        base = {
            "stream_id": "stream-123",
            "local_public_key": self.public_key,
            "traffic_flags": 0,
        }
        invalid = (
            ({**base, "stream_id": ""}, ValueError),
            ({**base, "local_public_key": self.public_key[:-1]}, ValueError),
            ({**base, "local_public_key": bytearray(self.public_key)}, TypeError),
            ({**base, "traffic_flags": True}, ValueError),
            ({**base, "traffic_flags": 1 << 32}, ValueError),
            ({**base, "service_type": ""}, ValueError),
        )
        for kwargs, error in invalid:
            with self.subTest(kwargs=kwargs), self.assertRaises(error):
                begin_rpconnection_stream_start(self.ledger, **kwargs)

    def test_builds_type3_nwpath_stream_start_with_native_optional_fields(self):
        pending = begin_udp_nwpath_stream_start(
            self.ledger,
            stream_id="video-123",
            local_port=49152,
            stream_flags=2,
            traffic_flags=0x10203,
            local_address="fe80::1234",
            local_mac_address=bytes.fromhex("001122334455"),
            service_type="com.apple.sidecar.display",
        )

        self.assertEqual(pending.request_id, STREAM_START_REQUEST_ID)
        self.assertEqual(
            pending.request,
            {
                "_streamID": "video-123",
                "_streamPort": 49152,
                "_streamType": UDP_NWPATH_STREAM_TYPE,
                "_streamFlags": 2,
                "_tf": 0x10203,
                "_streamAddr": "fe80::1234",
                "_streamMACAddr": bytes.fromhex("001122334455"),
                "_streamSrv": "com.apple.sidecar.display",
            },
        )
        self.assertEqual(pending.options, {})

    def test_omits_null_endpoint_mac_and_service_fields(self):
        pending = begin_udp_nwpath_stream_start(
            self.ledger,
            stream_id="video-123",
            local_port=49152,
            stream_flags=0,
            traffic_flags=0,
        )

        self.assertEqual(
            pending.request,
            {
                "_streamID": "video-123",
                "_streamPort": 49152,
                "_streamType": UDP_NWPATH_STREAM_TYPE,
                "_streamFlags": 0,
                "_tf": 0,
            },
        )

    def test_type3_nwpath_body_encrypts_with_synthetic_peer(self):
        client = RapportStreamState.from_keys(bytes(range(32)), bytes(range(32, 64)))
        peer = RapportStreamState.from_keys(bytes(range(32, 64)), bytes(range(32)))
        pending = begin_udp_nwpath_stream_start(
            self.ledger,
            stream_id="video-123",
            local_port=49152,
            stream_flags=2,
            traffic_flags=3,
            local_address="192.0.2.2",
            local_mac_address=bytes.fromhex("001122334455"),
        )

        outbound = encrypt_request_frame(
            pending, client, frame_tag=0x08, bt_high_priority=False
        )
        tag, plaintext = peer.decrypt_frame(outbound)
        envelope = decode(plaintext)

        self.assertEqual(tag, 0x08)
        self.assertEqual(envelope["_i"], STREAM_START_REQUEST_ID)
        self.assertEqual(envelope["_c"], pending.request)

    def test_rejects_invalid_nwpath_protocol_values(self):
        base = {
            "stream_id": "video-123",
            "local_port": 49152,
            "stream_flags": 2,
            "traffic_flags": 3,
        }
        invalid = (
            ({**base, "stream_id": ""}, ValueError),
            ({**base, "local_port": 0}, ValueError),
            ({**base, "local_port": 65536}, ValueError),
            ({**base, "local_port": True}, ValueError),
            ({**base, "stream_flags": -1}, ValueError),
            ({**base, "traffic_flags": 1 << 32}, ValueError),
            ({**base, "local_address": ""}, ValueError),
            ({**base, "local_mac_address": bytearray(6)}, TypeError),
        )
        for kwargs, error in invalid:
            with self.subTest(kwargs=kwargs), self.assertRaises(error):
                begin_udp_nwpath_stream_start(self.ledger, **kwargs)

    def test_parses_nwpath_response_and_preserves_complete_opaque_key(self):
        key = bytes(range(40))
        response = parse_udp_nwpath_stream_start_response(
            {
                "_streamAddr": "fe80::abcd",
                "_streamPort": 49152,
                "_streamKey": key,
                "_streamMACAddr": bytes.fromhex("001122334455"),
            }
        )

        self.assertEqual(response.address, "fe80::abcd")
        self.assertEqual(response.port, 49152)
        self.assertEqual(response.stream_key, key)
        self.assertEqual(response.mac_address, bytes.fromhex("001122334455"))

    def test_accepts_absent_optional_response_mac(self):
        response = parse_udp_nwpath_stream_start_response(
            {
                "_streamAddr": "192.0.2.3",
                "_streamPort": 50000,
                "_streamKey": bytes(range(32)),
            }
        )

        self.assertIsNone(response.mac_address)

    def test_rejects_incomplete_or_malformed_nwpath_response(self):
        base = {
            "_streamAddr": "192.0.2.3",
            "_streamPort": 50000,
            "_streamKey": bytes(range(32)),
        }
        invalid = (
            (None, TypeError),
            ({**base, "_streamAddr": ""}, ValueError),
            ({**base, "_streamPort": 0}, ValueError),
            ({**base, "_streamPort": 65536}, ValueError),
            ({**base, "_streamPort": True}, ValueError),
            ({**base, "_streamKey": bytes(31)}, ValueError),
            ({**base, "_streamKey": bytearray(32)}, ValueError),
            ({**base, "_streamMACAddr": bytes(5)}, ValueError),
            ({**base, "_streamMACAddr": bytearray(6)}, ValueError),
        )
        for options, error in invalid:
            with self.subTest(options=options), self.assertRaises(error):
                parse_udp_nwpath_stream_start_response(options)


if __name__ == "__main__":
    unittest.main()
