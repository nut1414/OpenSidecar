import unittest

from opack_inspect import decode, encode
from rapport_requests import MAX_XID, RapportRequestLedger
from rapport_response import receive_response
from rapport_request_wire import (
    MESSAGE_TYPE_REQUEST,
    build_request_envelope,
    encode_request_payload,
    encrypt_request_frame,
)
from rapport_stream import RapportStreamState


class RapportRequestWireTests(unittest.TestCase):
    def setUp(self):
        self.ledger = RapportRequestLedger()
        self.pending = self.ledger.begin(
            "_systemInfo", {"model": "iPad", "status": 1}, options={"local": True}
        )

    def test_builds_recovered_base_fields_and_keeps_options_out_of_body(self):
        envelope = build_request_envelope(self.pending, bt_high_priority=False)

        self.assertEqual(
            envelope,
            {
                "_c": {"model": "iPad", "status": 1},
                "_i": "_systemInfo",
                "_t": MESSAGE_TYPE_REQUEST,
                "_x": self.pending.xid,
                "_btHP": False,
            },
        )
        self.assertNotIn("local", envelope)
        self.assertEqual(self.pending.request, {"model": "iPad", "status": 1})

    def test_opack_payload_round_trips_through_bounded_decoder(self):
        payload = encode_request_payload(self.pending, bt_high_priority=True)

        self.assertEqual(
            decode(payload), build_request_envelope(self.pending, bt_high_priority=True)
        )

    def test_encrypts_with_explicit_frame_tag_and_peer_decrypts(self):
        key_client = bytes(range(32))
        key_server = bytes(range(32, 64))
        client = RapportStreamState.from_keys(key_client, key_server)
        server = RapportStreamState.from_keys(key_server, key_client)

        frame = encrypt_request_frame(
            self.pending, client, frame_tag=0x0C, bt_high_priority=False
        )
        tag, plaintext = server.decrypt_frame(frame)

        self.assertEqual(tag, 0x0C)
        self.assertEqual(
            decode(plaintext), build_request_envelope(self.pending, bt_high_priority=False)
        )

    def test_request_and_correlated_response_round_trip_with_synthetic_peer(self):
        client = RapportStreamState.from_keys(bytes(range(32)), bytes(range(32, 64)))
        peer = RapportStreamState.from_keys(bytes(range(32, 64)), bytes(range(32)))

        outbound = encrypt_request_frame(
            self.pending, client, frame_tag=0x08, bt_high_priority=False
        )
        request_tag, request_plaintext = peer.decrypt_frame(outbound)
        received_request = decode(request_plaintext)

        self.assertEqual(request_tag, 0x08)
        self.assertEqual(received_request["_x"], self.pending.xid)
        self.assertEqual(received_request["_i"], "_systemInfo")

        inbound = peer.encrypt_frame(
            0x08,
            encode({"_x": received_request["_x"], "_i": "_systemInfo", "ok": True}),
        )
        response = receive_response(inbound, client, self.ledger)

        self.assertEqual(response.envelope["ok"], True)
        self.assertIs(response.request, self.pending)
        self.assertEqual(self.ledger.pending_count, 0)

    def test_rejects_invalid_envelope_inputs(self):
        for xid in (0, -1, MAX_XID + 1, True):
            bad = self.pending.__class__(xid, self.pending.request_id, self.pending.request, {})
            with self.subTest(xid=xid), self.assertRaises(ValueError):
                build_request_envelope(bad, bt_high_priority=False)

        with self.assertRaises(TypeError):
            build_request_envelope(self.pending, bt_high_priority=1)
        bad_body = self.pending.__class__(1, "_systemInfo", [], {})
        with self.assertRaises(TypeError):
            build_request_envelope(bad_body, bt_high_priority=False)


if __name__ == "__main__":
    unittest.main()
