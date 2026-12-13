import unittest

from rapport_requests import MAX_XID, RapportRequestLedger


class RapportRequestLedgerTests(unittest.TestCase):
    def test_allocates_nonzero_uint32_and_skips_zero_on_wrap(self):
        ledger = RapportRequestLedger(MAX_XID - 1)

        self.assertEqual(ledger.begin("first", {}).xid, MAX_XID)
        self.assertEqual(ledger.begin("second", {}).xid, 1)

    def test_matches_and_consumes_out_of_order_responses_by_native_x(self):
        ledger = RapportRequestLedger()
        first = ledger.begin("_systemInfo", {"first": True}, options={"q": 1})
        second = ledger.begin("_other", {"second": True})

        self.assertIs(ledger.take_response({"_x": second.xid}), second)
        self.assertIs(ledger.take_response({"_x": first.xid}), first)
        self.assertIsNone(ledger.take_response({"_x": first.xid}))
        self.assertEqual(ledger.pending_count, 0)

    def test_rejects_malformed_or_unknown_response_ids_without_consuming(self):
        ledger = RapportRequestLedger()
        pending = ledger.begin("_systemInfo", {})

        for envelope in (
            None,
            {},
            {"_x": True},
            {"_x": -1},
            {"_x": MAX_XID + 1},
            {"_x": "1"},
            {"_x": pending.xid + 1},
        ):
            with self.subTest(envelope=envelope):
                self.assertIsNone(ledger.take_response(envelope))

        self.assertEqual(ledger.pending_count, 1)
        self.assertIs(ledger.take_response({"_x": pending.xid}), pending)

    def test_does_not_overwrite_on_counter_wrap_collision(self):
        ledger = RapportRequestLedger()
        active_one = ledger.begin("one", {})
        self.assertEqual(active_one.xid, 1)
        # Model a counter restored from state just before wrap without
        # allocating billions of synthetic requests.
        ledger._last_xid = MAX_XID

        with self.assertRaisesRegex(RuntimeError, "wrapped onto"):
            ledger.begin("collision", {})
        self.assertEqual(ledger.pending_count, 1)

    def test_cancel_releases_only_the_requested_entry(self):
        ledger = RapportRequestLedger()
        first = ledger.begin("first", {})
        second = ledger.begin("second", {})

        self.assertIs(ledger.cancel(first.xid), first)
        self.assertIsNone(ledger.cancel(first.xid))
        self.assertEqual(ledger.pending_count, 1)
        self.assertIs(ledger.take_response({"_x": second.xid}), second)

    def test_is_pending_checks_exact_entry_identity_and_liveness(self):
        ledger = RapportRequestLedger()
        request = ledger.begin("_streamStart", {"_streamID": "video"})
        equivalent = type(request)(request.xid, request.request_id, request.request, request.options)

        self.assertTrue(ledger.is_pending(request))
        self.assertFalse(ledger.is_pending(equivalent))
        self.assertIs(ledger.take_response({"_x": request.xid}), request)
        self.assertFalse(ledger.is_pending(request))

    def test_replace_request_preserves_xid_and_response_handler(self):
        ledger = RapportRequestLedger()
        handler = lambda response: response.get("ok")
        request = ledger.begin("_systemInfo", {"name": "host"}, response_handler=handler)
        replacement = ledger.replace_request(request, {"name": "host", "_sigRP": b"sig"})

        self.assertEqual(replacement.xid, request.xid)
        self.assertIs(replacement.response_handler, handler)
        self.assertFalse(ledger.is_pending(request))
        self.assertTrue(ledger.is_pending(replacement))
        self.assertIs(ledger.take_response({"_x": request.xid}), replacement)

    def test_replace_request_rejects_stale_or_foreign_entry(self):
        first = RapportRequestLedger()
        second = RapportRequestLedger()
        request = first.begin("_systemInfo", {})
        with self.assertRaisesRegex(ValueError, "live entry"):
            second.replace_request(request, {"_sigRP": b"sig"})
        first.cancel(request.xid)
        with self.assertRaisesRegex(ValueError, "live entry"):
            first.replace_request(request, {"_sigRP": b"sig"})


if __name__ == "__main__":
    unittest.main()
