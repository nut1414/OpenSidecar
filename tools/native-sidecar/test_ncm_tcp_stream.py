import unittest
import struct

from ncm_tcp_probe import ACK, SYN, tcp_frame
from ncm_tcp_stream import FIN, PSH, TcpStreamEndpoint
from link_discovery import checksum
from test_ipv6_link import COOKIE, HOST, MAC, PEER, PEER_MAC


class TcpStreamTests(unittest.TestCase):
    def endpoint(self, request=b'R' * 1300, *, max_response=128):
        endpoint = TcpStreamEndpoint(
            peer=str(PEER), port=49164, request=request, source_port=49153,
            sequence=123, max_response=max_response,
            mac=MAC, address=HOST, cookie=COOKIE,
        )
        endpoint.phase = 'ready'
        endpoint.neighbor_verified = endpoint.echo_verified = True
        endpoint.peer_mac = PEER_MAC
        syn = endpoint.feed(b'', 1)[0]
        endpoint.frame_sent(syn)
        return endpoint

    def peer_frame(self, endpoint, seq, ack, flags, payload=b'', options=b'', window=4096):
        frame = bytearray(tcp_frame(
            PEER_MAC, MAC, PEER, HOST, 49164, 49153, seq, ack, flags,
            options=options, payload=payload,
        ))
        if window != 4096:
            size = int.from_bytes(frame[18:20], 'big')
            body = bytearray(frame[54:54 + size])
            body[14:16] = window.to_bytes(2, 'big')
            body[16:18] = b'\0\0'
            pseudo = PEER.packed + HOST.packed + struct.pack('!I3xB', size, 6)
            body[16:18] = checksum(pseudo + body).to_bytes(2, 'big')
            frame[54:54 + size] = body
        return bytes(frame)

    @staticmethod
    def tcp_payload(frame):
        body_len = int.from_bytes(frame[18:20], 'big')
        body = frame[54:54 + body_len]
        header_len = (body[12] >> 4) * 4
        return body[13], int.from_bytes(body[4:8], 'big'), body[header_len:]

    def connect(self, endpoint, *, mss=1024, window=4096):
        synack = self.peer_frame(
            endpoint, 99, 124, SYN | ACK,
            options=b'\x02\x04' + mss.to_bytes(2, 'big'),
            window=window,
        )
        outgoing = endpoint.feed(synack, 2)
        self.assertTrue(endpoint.connected)
        return outgoing

    def test_segments_to_peer_mss_and_sends_next_only_after_cumulative_ack(self):
        endpoint = self.endpoint()
        first = self.connect(endpoint)[0]
        endpoint.frame_sent(first)
        flags, seq, payload = self.tcp_payload(first)
        self.assertEqual(flags, ACK | PSH)
        self.assertEqual((seq, len(payload)), (124, 1024))

        second = endpoint.feed(self.peer_frame(endpoint, 100, 524, ACK), 3)[0]
        flags, seq, payload = self.tcp_payload(second)
        self.assertEqual(flags, ACK | PSH)
        self.assertEqual((seq, len(payload)), (524, 624))
        endpoint.frame_sent(second)

        third = endpoint.feed(self.peer_frame(endpoint, 100, 1148, ACK), 4)[0]
        flags, seq, payload = self.tcp_payload(third)
        self.assertEqual((flags, seq, len(payload)), (ACK | PSH, 1148, 276))
        endpoint.frame_sent(third)
        self.assertEqual(endpoint.tx_acked, 1024)

    def test_partial_ack_retransmits_only_unacknowledged_suffix(self):
        endpoint = self.endpoint()
        first = self.connect(endpoint)[0]
        endpoint.frame_sent(first)
        replacement = endpoint.feed(self.peer_frame(endpoint, 100, 524, ACK), 3)[0]
        flags, seq, payload = self.tcp_payload(replacement)
        self.assertEqual((flags, seq, payload), (ACK | PSH, 524, b'R' * 624))
        endpoint.frame_sent(replacement)
        self.assertEqual(endpoint.tx_acked, 400)

    def test_zero_window_waits_for_update_before_sending_request(self):
        endpoint = self.endpoint(request=b'hello')
        response = self.connect(endpoint, mss=1200, window=0)
        self.assertEqual(len(response), 1)
        self.assertEqual(self.tcp_payload(response[0])[0], ACK)
        endpoint.frame_sent(response[0])
        self.assertEqual(endpoint.tcp_state, 'window_blocked')

        update = self.peer_frame(endpoint, 100, 124, ACK, window=4096)
        request = endpoint.feed(update, 3)[0]
        self.assertEqual(self.tcp_payload(request)[2], b'hello')
        endpoint.frame_sent(request)
        self.assertEqual(endpoint.tcp_state, 'request_sent')

    def test_response_reassembly_duplicate_ack_and_fin(self):
        endpoint = self.endpoint(request=b'control request')
        request = self.connect(endpoint, mss=1200)[0]
        endpoint.frame_sent(request)
        expected_ack = 124 + len(endpoint.request)
        self.assertEqual(endpoint.tx_acked, 0)

        first = self.peer_frame(endpoint, 100, expected_ack, ACK | PSH, b'he')
        ack1 = endpoint.feed(first, 3)[0]
        self.assertEqual(bytes(endpoint.response), b'he')
        self.assertEqual(self.tcp_payload(ack1)[1], 124 + len(endpoint.request))

        duplicate = endpoint.feed(first, 4)[0]
        self.assertEqual(bytes(endpoint.response), b'he')
        self.assertEqual(self.tcp_payload(duplicate)[1], 124 + len(endpoint.request))

        second = self.peer_frame(endpoint, 102, expected_ack, ACK | PSH, b'llo')
        endpoint.feed(second, 5)
        self.assertEqual(bytes(endpoint.response), b'hello')

        fin = endpoint.feed(self.peer_frame(endpoint, 105, expected_ack, ACK | FIN), 6)[0]
        self.assertEqual(self.tcp_payload(fin)[0], ACK)
        self.assertTrue(endpoint.done)
        self.assertEqual(endpoint.tcp_state, 'peer_closed')
        self.assertEqual(endpoint.summary(6)['tcp_stream']['response_bytes'], 5)

    def test_retransmits_only_after_completed_send_and_fails_closed_after_budget(self):
        endpoint = self.endpoint(request=b'hello')
        syn = endpoint._tracked_frame
        self.assertEqual(endpoint.tick(10), [])
        endpoint._sent_at = 10
        self.assertEqual(endpoint.tick(10.5), [])
        self.assertEqual(endpoint.tick(11.1), [syn])
        self.assertEqual(endpoint._retry_count, 0)
        endpoint.frame_sent(syn)
        self.assertEqual(endpoint._retry_count, 1)
        for retry in range(2, 5):
            frame = endpoint.tick(endpoint._sent_at + 1.1)
            self.assertEqual(frame, [syn])
            endpoint.frame_sent(frame[0])
            self.assertEqual(endpoint._retry_count, retry)
        self.assertEqual(endpoint.tick(endpoint._sent_at + 1.1), [])
        self.assertTrue(endpoint.done)
        self.assertEqual(endpoint.error, 'retry_limit')

    def test_malformed_checksum_and_response_budget_fail_closed(self):
        endpoint = self.endpoint(request=b'hello')
        frame = bytearray(self.peer_frame(endpoint, 99, 124, SYN | ACK))
        frame[70] ^= 1
        endpoint.feed(bytes(frame), 2)
        self.assertTrue(endpoint.done)
        self.assertEqual(endpoint.tcp_state, 'invalid_segment')

        endpoint = self.endpoint(request=b'hello', max_response=4)
        request = self.connect(endpoint, mss=1200)[0]
        endpoint.frame_sent(request)
        response = self.peer_frame(endpoint, 100, 129, ACK | PSH, b'large')
        endpoint.feed(response, 3)
        self.assertTrue(endpoint.done)
        self.assertEqual(endpoint.tcp_state, 'invalid_segment')
        self.assertEqual(endpoint.error, 'ValueError')


if __name__ == '__main__':
    unittest.main()
