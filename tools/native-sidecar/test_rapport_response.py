import unittest

from cryptography.exceptions import InvalidTag

from opack_inspect import DecodeError, encode
from rapport_requests import RapportRequestLedger
from rapport_response import receive_response
from rapport_stream import RapportStreamState


class RapportResponseTests(unittest.TestCase):
    def setUp(self):
        self.client = RapportStreamState.from_keys(bytes(range(32)), bytes(range(32, 64)))
        self.peer = RapportStreamState.from_keys(bytes(range(32, 64)), bytes(range(32)))
        self.ledger = RapportRequestLedger()

    def peer_frame(self, payload, tag=0x08):
        return self.peer.encrypt_frame(tag, payload)

    def test_decrypts_decodes_and_correlates_matching_response(self):
        pending = self.ledger.begin("_systemInfo", {"request": True})
        frame = self.peer_frame(encode({"_x": pending.xid, "_i": "_systemInfo", "ok": True}))

        result = receive_response(frame, self.client, self.ledger)

        self.assertEqual(result.frame_tag, 0x08)
        self.assertEqual(result.envelope["_i"], "_systemInfo")
        self.assertIs(result.request, pending)
        self.assertEqual(self.ledger.pending_count, 0)

    def test_accepts_either_encrypted_frame_tag_without_claiming_its_role(self):
        pending = self.ledger.begin("_systemInfo", {})
        frame = self.peer_frame(encode({"_x": pending.xid}), tag=0x0C)

        result = receive_response(frame, self.client, self.ledger)

        self.assertEqual(result.frame_tag, 0x0C)
        self.assertIs(result.request, pending)

    def test_unknown_xid_is_returned_without_a_callback_target(self):
        self.ledger.begin("_systemInfo", {})
        result = receive_response(self.peer_frame(encode({"_x": 99})), self.client, self.ledger)

        self.assertIsNone(result.request)
        self.assertEqual(self.ledger.pending_count, 1)

    def test_authentication_failure_does_not_consume_request(self):
        pending = self.ledger.begin("_systemInfo", {})
        frame = bytearray(self.peer_frame(encode({"_x": pending.xid})))
        frame[-1] ^= 0x80

        with self.assertRaises(InvalidTag):
            receive_response(bytes(frame), self.client, self.ledger)

        self.assertEqual(self.ledger.pending_count, 1)

    def test_malformed_opack_does_not_consume_request(self):
        pending = self.ledger.begin("_systemInfo", {})
        malformed = encode({"_x": pending.xid}) + b"\x04"

        with self.assertRaisesRegex(DecodeError, "Trailing OPACK bytes"):
            receive_response(self.peer_frame(malformed), self.client, self.ledger)

        self.assertEqual(self.ledger.pending_count, 1)

    def test_non_dictionary_opack_root_does_not_consume_request(self):
        pending = self.ledger.begin("_systemInfo", {})

        with self.assertRaisesRegex(DecodeError, "root must be a dictionary"):
            receive_response(self.peer_frame(encode([pending.xid])), self.client, self.ledger)

        self.assertEqual(self.ledger.pending_count, 1)


if __name__ == "__main__":
    unittest.main()
