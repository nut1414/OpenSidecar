"""Bounded single-peer TCP byte stream over raw IPv6/NCM Ethernet.

This is transport only. It does not discover a peer, authenticate Companion,
encrypt Rapport frames, or prove a Sidecar session. One TCP segment is kept in
flight at a time; that keeps the implementation auditable for the 1280-byte
NCM link MTU and the small native control exchanges used during bring-up.
"""

import secrets
import struct
import time

from ipv6_link import Endpoint
from link_discovery import checksum
from ncm_tcp_probe import ACK, MASK, RST, SYN, tcp_frame

FIN = 1
PSH = 8
TCP_HEADER_SIZE = 20
IPV6_TCP_MTU = 1240
MAX_TCP_DATA = IPV6_TCP_MTU - TCP_HEADER_SIZE
DEFAULT_MSS = 1200
RETRY_INTERVAL = 1.0
MAX_RETRIES = 4


class TcpStreamEndpoint(Endpoint):
    """Exchange one bounded TCP request and collect an ordered response.

    ``port`` must have been observed on the current NCM link. The peer is
    pinned to the IPv6 and link-layer addresses verified by ``Endpoint``.
    Call ``frame_sent`` only after a USB OUT transfer completes, and call
    ``tick`` from the link's serialized writer loop to service retransmission.
    A caller decides when a complete application response has arrived.
    """

    def __init__(self, *, peer, port, request, source_port=None, sequence=None,
                 max_response=65536, **kwargs):
        super().__init__(peer=peer, **kwargs)
        if (self.peer is None or type(port) is not int or not 1 <= port <= 65535 or
                not isinstance(request, bytes) or len(request) > 65536 or
                type(max_response) is not int or not 1 <= max_response <= 1 << 20):
            raise ValueError('invalid bounded TCP stream parameters')
        self.port = port
        self.source_port = source_port if source_port is not None else 49152 + secrets.randbelow(16384)
        self.iss = sequence if sequence is not None else secrets.randbits(32)
        if not 49152 <= self.source_port <= 65535 or not 0 <= self.iss <= MASK:
            raise ValueError('invalid TCP source port or initial sequence')
        self.request = request
        self.max_response = max_response
        self.response = bytearray()
        self.tcp_state = 'waiting_for_echo'
        self.connected = False
        self.done = False
        self.error = None
        self.peer_seq = None
        self.rx_next = None
        self.peer_mss = DEFAULT_MSS
        self.peer_window = 0
        self.tx_acked = 0
        self.tx_sent = 0
        self._tracked_frame = None
        self._tracked_end = None
        self._tracked_start = None
        self._tracked_kind = None
        self._sent_at = None
        self._retry_count = 0
        self._retry_pending = False
        self.reset_sent = False

    def _make(self, flags, *, seq, payload=b'', ack=None, options=b''):
        return tcp_frame(
            self.mac, self.peer_mac, self.address, self.peer,
            self.source_port, self.port, seq & MASK,
            (self.rx_next if ack is None else ack) or 0,
            flags, options=options, payload=payload,
        )

    def _track(self, frame, kind, start=None, end=None):
        self._tracked_frame = frame
        self._tracked_kind = kind
        self._tracked_start = start
        self._tracked_end = end
        self._sent_at = None
        self._retry_count = 0
        self._retry_pending = False
        return frame

    def _syn(self):
        self.tcp_state = 'syn_prepared'
        return self._track(self._make(
            SYN, seq=self.iss, ack=0, options=b'\x02\x04' + struct.pack('!H', DEFAULT_MSS)
        ), 'syn')

    def _next_data(self):
        if self.tx_sent >= len(self.request) or self.peer_window <= 0:
            self.tcp_state = 'waiting_for_response' if self.tx_sent == len(self.request) else 'window_blocked'
            return None
        size = min(MAX_TCP_DATA, self.peer_mss, self.peer_window, len(self.request) - self.tx_sent)
        if size <= 0:
            self.tcp_state = 'window_blocked'
            return None
        start = self.tx_sent
        end = start + size
        flags = ACK | PSH
        frame = self._make(flags, seq=self.iss + 1 + start,
                           payload=self.request[start:end])
        self.tcp_state = 'request_segment_prepared'
        return self._track(frame, 'data', start=start, end=end)

    def frame_sent(self, frame):
        """Commit transport state only after the underlying USB write succeeds."""
        if frame != self._tracked_frame:
            return
        now = time.monotonic()
        if self._retry_pending:
            self._retry_count += 1
            self._retry_pending = False
        self._sent_at = now
        if self._tracked_kind == 'syn':
            self.tcp_state = 'syn_sent'
        elif self._tracked_kind == 'data':
            self.tx_sent = max(self.tx_sent, self._tracked_end)
            self.tcp_state = 'request_sent'
        elif self._tracked_kind == 'rst':
            self.reset_sent = True
            self.tcp_state = 'closed_after_reset'
            self.done = True

    def tick(self, now):
        frames = super().tick(now)
        if self._tracked_kind == 'rst':
            return frames
        if self.done or self._tracked_frame is None or self._sent_at is None:
            return frames
        if now - self._sent_at < RETRY_INTERVAL:
            return frames
        if self._retry_count >= MAX_RETRIES:
            self.error = 'retry_limit'
            self.tcp_state = 'failed'
            self.done = True
            self.fail()
            return frames
        self._retry_pending = True
        self.tcp_state = 'retransmitting_' + self._tracked_kind
        return frames + [self._tracked_frame]

    @staticmethod
    def _parse_options(body, header_size):
        options = {}
        pos = TCP_HEADER_SIZE
        while pos < header_size:
            kind = body[pos]
            if kind == 0:  # EOL
                break
            if kind == 1:  # NOP
                pos += 1
                continue
            if pos + 1 >= header_size:
                raise ValueError('truncated TCP option')
            length = body[pos + 1]
            if length < 2 or length > header_size - pos:
                raise ValueError('invalid TCP option length')
            if kind in options:
                raise ValueError('duplicate TCP option')
            options[kind] = body[pos + 2:pos + length]
            pos += length
        if 2 in options:
            if len(options[2]) != 2:
                raise ValueError('invalid TCP MSS option')
            mss = int.from_bytes(options[2], 'big')
            if not 64 <= mss <= 65535:
                raise ValueError('out-of-range TCP MSS')
        else:
            mss = DEFAULT_MSS
        return mss

    def feed(self, frame, now):
        result = super().feed(frame, now)
        if self.phase != 'ready' or self.done:
            return result
        if self.echo_verified and self.tcp_state == 'waiting_for_echo':
            return result + [self._syn()]
        if self.tcp_state not in (
            'syn_sent', 'request_segment_prepared', 'request_sent',
            'window_blocked', 'waiting_for_response', 'retransmitting_data',
        ):
            return result
        try:
            if (len(frame) < 54 + TCP_HEADER_SIZE or frame[12:14] != b'\x86\xdd' or
                    frame[14] >> 4 != 6 or frame[20] != 6):
                return result
            size = int.from_bytes(frame[18:20], 'big')
            if not TCP_HEADER_SIZE <= size <= IPV6_TCP_MTU or len(frame) < 54 + size:
                raise ValueError('invalid TCP/IPv6 length')
            if (frame[:6] != self.mac or frame[6:12] != self.peer_mac or
                    frame[22:38] != self.peer.packed or frame[38:54] != self.address.packed):
                return result
            body = frame[54:54 + size]
            pseudo = self.peer.packed + self.address.packed + struct.pack('!I3xB', size, 6)
            if checksum(pseudo + body):
                raise ValueError('invalid TCP checksum')
            source, destination, seq, ack, offset, flags, window, _, _ = struct.unpack_from(
                '!HHIIBBHHH', body
            )
            header_size = (offset >> 4) * 4
            if source != self.port or destination != self.source_port:
                return result
            if offset & 15 or not TCP_HEADER_SIZE <= header_size <= size:
                raise ValueError('invalid TCP data offset')
            mss = self._parse_options(body, header_size)
            if self.tcp_state == 'syn_sent':
                if flags == RST | ACK and ack == (self.iss + 1) & MASK:
                    self.error = 'peer_reset'
                    self.tcp_state = 'refused'
                    self.done = True
                    return result
                if flags != SYN | ACK or ack != (self.iss + 1) & MASK:
                    return result
                self.connected = True
                self.peer_seq = seq
                self.rx_next = (seq + 1) & MASK
                self.peer_mss = min(mss, MAX_TCP_DATA)
                self.peer_window = window
                self._tracked_frame = None
                self._tracked_start = None
                self._tracked_end = None
                self._tracked_kind = None
                self._sent_at = None
                self.tcp_state = 'connected'
                first = self._next_data()
                if first is None:
                    first = self._make(ACK, seq=self.iss + 1)
                return result + [first]

            if flags & RST:
                if seq == self.rx_next and ack == (self.iss + 1 + self.tx_sent) & MASK:
                    self.error = 'peer_reset'
                    self.tcp_state = 'peer_reset'
                    self.done = True
                return result
            if flags & ~(ACK | PSH | FIN):
                return result
            if not flags & ACK:
                return result

            payload = body[header_size:]
            if seq != self.rx_next:
                if payload or flags & FIN:
                    # Do not accept data or advance our send window based on an
                    # out-of-order/duplicate sequence. Ask for the first missing
                    # byte and leave application state unchanged.
                    result.append(self._make(ACK, seq=self.iss + 1 + self.tx_sent))
                return result

            self.peer_window = window
            acked = (ack - ((self.iss + 1) & MASK)) & MASK
            sent = self.tx_sent
            if acked > sent:
                return result
            if acked > self.tx_acked:
                self.tx_acked = acked
                if self._tracked_kind == 'data' and self._tracked_end is not None:
                    current_end = self._tracked_end
                    if acked >= current_end:
                        self._tracked_frame = None
                        self._tracked_start = None
                        self._tracked_end = None
                        self._tracked_kind = None
                        self._sent_at = None
                        next_frame = self._next_data()
                        if next_frame is not None:
                            result.append(next_frame)
                    elif self._tracked_start is not None and acked > self._tracked_start:
                        start = acked
                        remaining = self.request[start:current_end]
                        replacement = self._make(
                            ACK | PSH,
                            seq=self.iss + 1 + start,
                            payload=remaining,
                        )
                        self._track(replacement, 'data', start=start, end=current_end)
                        result.append(replacement)
            elif (self._tracked_kind is None and self.tx_sent < len(self.request) and
                  self.peer_window > 0):
                # The peer may open a previously zero receive window without
                # advancing its acknowledgement number.
                next_frame = self._next_data()
                if next_frame is not None:
                    result.append(next_frame)
            if payload:
                if len(self.response) + len(payload) > self.max_response:
                    raise ValueError('TCP response budget exceeded')
                self.response.extend(payload)
                self.rx_next = (self.rx_next + len(payload)) & MASK
                if not flags & FIN:
                    result.append(self._make(ACK, seq=self.iss + 1 + self.tx_sent))
            if flags & FIN:
                if seq + len(payload) & MASK == self.rx_next:
                    self.rx_next = (self.rx_next + 1) & MASK
                result.append(self._make(ACK, seq=self.iss + 1 + self.tx_sent))
                self.tcp_state = 'peer_closed'
                self.done = True
            return result
        except (ValueError, struct.error, IndexError) as error:
            self.error = type(error).__name__
            self.tcp_state = 'invalid_segment'
            self.done = True
            self.fail()
            return result

    def summary(self, now, *, include_addresses=False):
        report = super().summary(now, include_addresses=include_addresses)
        report['tcp_stream'] = {
            'state': self.tcp_state,
            'connected': self.connected,
            'request_bytes': len(self.request),
            'request_acknowledged_bytes': self.tx_acked,
            'response_bytes': len(self.response),
            'peer_closed': self.tcp_state == 'peer_closed',
            'reset_sent': self.reset_sent,
            'error': self.error,
            'authenticated': False,
            'native_session_verified': False,
        }
        return report

    def close_with_reset(self):
        """Prepare one reset for a completed one-shot exchange.

        Call ``frame_sent`` only after USB confirms the reset write. This
        intentionally does not attempt graceful half-close or stream reuse.
        """
        if (not self.connected or self.done or self.rx_next is None or
                self.tx_acked != len(self.request)):
            raise ValueError('TCP stream is not open')
        self.tcp_state = 'reset_prepared'
        return self._track(
            self._make(RST | ACK, seq=self.iss + 1 + self.tx_sent), 'rst'
        )
