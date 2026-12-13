import unittest

from ncm_tcp_probe import ACK, SYN, tcp_frame
from opack_inspect import decode, encode
from rapport_requests import RapportRequestLedger
from rapport_stream import RapportStreamState
from rapport_tcp_session import RapportTcpEndpoint
from test_ipv6_link import COOKIE, HOST, MAC, PEER, PEER_MAC

FIN = 1


class RapportTcpSessionTests(unittest.TestCase):
    def setUp(self):
        self.send_key = bytes(range(32))
        self.receive_key = bytes(range(32, 64))
        self.client_stream = RapportStreamState.from_keys(self.send_key, self.receive_key)
        self.peer_stream = RapportStreamState.from_keys(self.receive_key, self.send_key)
        self.ledger = RapportRequestLedger()
        self.request = self.ledger.begin('_systemInfo', {'request': True})
        self.endpoint = RapportTcpEndpoint(
            peer=str(PEER), port=49164, source_port=49153, sequence=123,
            mac=MAC, address=HOST, cookie=COOKIE,
            ledger=self.ledger, request_entry=self.request,
            stream=self.client_stream, frame_tag=0x08, bt_high_priority=False,
        )
        self.endpoint.phase = 'ready'
        self.endpoint.neighbor_verified = self.endpoint.echo_verified = True
        self.endpoint.peer_mac = PEER_MAC

    def peer_tcp(self, seq, ack, flags, payload=b''):
        return tcp_frame(
            PEER_MAC, MAC, PEER, HOST, 49164, 49153, seq, ack, flags,
            payload=payload,
        )

    @staticmethod
    def tcp_payload(frame):
        body_length = int.from_bytes(frame[18:20], 'big')
        body = frame[54:54 + body_length]
        header_length = (body[12] >> 4) * 4
        return body[13], body[header_length:]

    def connect_and_send(self):
        syn = self.endpoint.feed(b'', 1)[0]
        self.assertEqual(syn[67], SYN)
        self.endpoint.frame_sent(syn)
        synack = self.peer_tcp(99, 124, SYN | ACK)
        request_segment = self.endpoint.feed(synack, 2)[0]
        flags, payload = self.tcp_payload(request_segment)
        self.assertEqual(flags, ACK | 8)
        self.endpoint.frame_sent(request_segment)
        return payload

    def test_request_encrypts_once_and_response_reassembles_before_xid_delivery(self):
        request_frame = self.connect_and_send()
        tag, plaintext = self.peer_stream.decrypt_frame(request_frame)
        self.assertEqual(tag, 0x08)
        envelope = decode(plaintext)
        self.assertEqual(envelope['_x'], self.request.xid)
        self.assertEqual(envelope['_i'], '_systemInfo')
        self.assertFalse(envelope['_btHP'])

        response_frame = self.peer_stream.encrypt_frame(
            0x08, encode({'_x': self.request.xid, '_i': '_systemInfo', 'ok': True})
        )
        expected_ack = 124 + len(request_frame)
        first = self.endpoint.feed(
            self.peer_tcp(100, expected_ack, ACK | 8, response_frame[:2]), 3
        )
        self.assertEqual(len(first), 1)
        self.assertIsNone(self.endpoint.rapport_response)

        rest = self.endpoint.feed(
            self.peer_tcp(102, expected_ack, ACK | 8, response_frame[2:]), 4
        )
        self.assertEqual([self.tcp_payload(frame)[0] for frame in rest], [ACK, 4 | ACK])
        self.assertEqual(self.endpoint.rapport_response.envelope['ok'], True)
        self.assertIs(self.endpoint.rapport_response.request, self.request)
        self.assertEqual(self.ledger.pending_count, 0)
        self.assertEqual(self.endpoint.summary(4)['rapport']['authenticated'], False)
        for frame in rest:
            self.endpoint.frame_sent(frame)
        self.assertTrue(self.endpoint.done)
        self.assertTrue(self.endpoint.reset_sent)

    def test_bad_aead_response_cancels_request_and_closes_without_claiming_auth(self):
        request_frame = self.connect_and_send()
        self.peer_stream.decrypt_frame(request_frame)
        wrong_peer = RapportStreamState.from_keys(bytes(32), bytes([1]) * 32)
        response_frame = wrong_peer.encrypt_frame(
            0x08, encode({'_x': self.request.xid, '_i': '_systemInfo'})
        )
        expected_ack = 124 + len(request_frame)
        outgoing = self.endpoint.feed(
            self.peer_tcp(100, expected_ack, ACK | 8, response_frame), 3
        )
        self.assertEqual(self.endpoint.rapport_error, 'InvalidTag')
        self.assertIsNone(self.endpoint.rapport_response)
        self.assertEqual(self.ledger.pending_count, 0)
        self.assertEqual([self.tcp_payload(frame)[0] for frame in outgoing], [ACK, 4 | ACK])
        for frame in outgoing:
            self.endpoint.frame_sent(frame)
        self.assertTrue(self.endpoint.reset_sent)
        self.assertFalse(self.endpoint.summary(3)['rapport']['authenticated'])

    def test_matching_response_waits_for_request_ack_before_reset(self):
        request_frame = self.connect_and_send()
        self.peer_stream.decrypt_frame(request_frame)
        response_frame = self.peer_stream.encrypt_frame(
            0x08, encode({'_x': self.request.xid, '_i': '_systemInfo'})
        )
        response_ack = self.endpoint.feed(
            self.peer_tcp(100, 124, ACK | 8, response_frame), 3
        )
        self.assertEqual([self.tcp_payload(frame)[0] for frame in response_ack], [ACK])
        self.assertIsNotNone(self.endpoint.rapport_response)
        self.assertFalse(self.endpoint.done)

        request_ack = self.endpoint.feed(
            self.peer_tcp(100 + len(response_frame), 124 + len(request_frame), ACK), 4
        )
        self.assertEqual([self.tcp_payload(frame)[0] for frame in request_ack], [ACK | 4])
        for frame in request_ack:
            self.endpoint.frame_sent(frame)
        self.assertTrue(self.endpoint.done)

    def test_peer_close_without_rapport_response_cancels_pending_xid(self):
        request_frame = self.connect_and_send()
        self.peer_stream.decrypt_frame(request_frame)
        self.endpoint.feed(
            self.peer_tcp(100, 124 + len(request_frame), ACK | FIN), 3
        )
        self.assertTrue(self.endpoint.done)
        self.assertTrue(self.endpoint.summary(3)['rapport']['request_cancelled'])
        self.assertEqual(self.ledger.pending_count, 0)

    def test_matching_response_on_peer_fin_is_correlated_before_terminal_cleanup(self):
        request_frame = self.connect_and_send()
        self.peer_stream.decrypt_frame(request_frame)
        response_frame = self.peer_stream.encrypt_frame(
            0x08, encode({'_x': self.request.xid, '_i': '_systemInfo'})
        )
        self.endpoint.feed(
            self.peer_tcp(100, 124 + len(request_frame), ACK | FIN, response_frame), 3
        )
        report = self.endpoint.summary(3)['rapport']
        self.assertTrue(report['response_matched'])
        self.assertFalse(report['request_cancelled'])
        self.assertEqual(self.ledger.pending_count, 0)

    def test_requires_the_exact_single_live_ledger_entry(self):
        pending_copy = type(self.request)(
            self.request.xid, self.request.request_id, self.request.request,
            self.request.options,
        )
        with self.assertRaisesRegex(ValueError, 'sole live request'):
            RapportTcpEndpoint(
                peer=str(PEER), port=49164, ledger=self.ledger,
                request_entry=pending_copy, stream=self.client_stream,
                frame_tag=0x08, bt_high_priority=False,
            )
        self.ledger.begin('_other', {})
        with self.assertRaisesRegex(ValueError, 'sole live request'):
            RapportTcpEndpoint(
                peer=str(PEER), port=49164, ledger=self.ledger,
                request_entry=self.request, stream=self.client_stream,
                frame_tag=0x08, bt_high_priority=False,
            )


if __name__ == '__main__':
    unittest.main()
