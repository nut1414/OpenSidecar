"""One encrypted Rapport request/response over the raw NCM TCP endpoint.

The caller must provide a live xid entry and an already-established,
direction-correct Rapport AEAD state. This module does not create trust,
perform Pair-Verify, choose native frame mode, or access USB itself. TCP
retransmits the exact encrypted request bytes; it never encrypts a retry with a
second nonce.
"""

from rapport_framing import RapportFrameDecoder
from rapport_request_wire import encode_request_payload
from rapport_requests import OutstandingRequest, RapportRequestLedger
from rapport_response import RapportResponse, receive_response
from rapport_stream import RapportStreamState
from ncm_tcp_stream import TcpStreamEndpoint


MAX_RAPPORT_RESPONSE_FRAME = 1 << 20


class RapportTcpEndpoint(TcpStreamEndpoint):
    """Send one base encrypted Rapport request and await its matching xid.

    This is a one-request profile for an explicitly selected TCP peer. The
    frame tag and high-priority route are mandatory caller inputs because the
    recovered RPConnection code has distinct native modes. A matching
    response closes this one-shot TCP connection with a reset after the write
    is confirmed.
    """

    def __init__(self, *, ledger, request_entry, stream, frame_tag,
                 bt_high_priority,
                 max_response_frame=MAX_RAPPORT_RESPONSE_FRAME - 4,
                 **tcp_options):
        if not isinstance(ledger, RapportRequestLedger):
            raise TypeError('ledger must be a RapportRequestLedger')
        if not isinstance(request_entry, OutstandingRequest):
            raise TypeError('request_entry must be an OutstandingRequest')
        if not ledger.is_pending(request_entry) or ledger.pending_count != 1:
            raise ValueError('Rapport TCP endpoint requires its sole live request entry')
        if not isinstance(stream, RapportStreamState):
            raise TypeError('stream must be an established RapportStreamState')
        if type(bt_high_priority) is not bool:
            raise TypeError('bt_high_priority must be bool')
        if (type(max_response_frame) is not int or
                not 1 <= max_response_frame <= MAX_RAPPORT_RESPONSE_FRAME - 4):
            raise ValueError('invalid Rapport response frame budget')

        # Validate transport parameters before consuming this stream's nonce.
        tcp_options.setdefault('max_response', max_response_frame + 4)
        super().__init__(request=b'', **tcp_options)
        plaintext = encode_request_payload(
            request_entry, bt_high_priority=bt_high_priority
        )
        if len(plaintext) + 20 > 65536:
            raise ValueError('encrypted Rapport request exceeds TCP endpoint budget')
        encrypted_request = stream.encrypt_frame(frame_tag, plaintext)
        self.request = encrypted_request
        self.ledger = ledger
        self.request_entry = request_entry
        self.rapport_stream = stream
        self.frame_tag = frame_tag
        self.bt_high_priority = bt_high_priority
        self.frame_decoder = RapportFrameDecoder(max_response_frame)
        self._response_offset = 0
        self._response_frames_seen = 0
        self.rapport_response = None
        self.rapport_error = None
        self.request_cancelled = False

    def _cancel_if_terminal(self):
        if self.done and self.rapport_response is None and not self.request_cancelled:
            self.request_cancelled = self.ledger.cancel(self.request_entry.xid) is not None

    def _response_close_frame(self):
        if (self.rapport_response is not None and self.connected and
                not self.done and not self.reset_sent and
                self._tracked_kind != 'rst' and
                self.tx_acked == len(self.request)):
            return self.close_with_reset()
        return None

    def _fail_rapport(self, error):
        self.rapport_error = type(error).__name__
        self.request_cancelled = self.ledger.cancel(self.request_entry.xid) is not None
        self.fail()
        if self.connected and self.tx_acked == len(self.request) and not self.done:
            try:
                return self.close_with_reset()
            except ValueError:
                pass
        self.done = True
        return None

    def feed(self, frame, now):
        outgoing = super().feed(frame, now)
        close_frame = self._response_close_frame()
        if close_frame is not None:
            outgoing.append(close_frame)
        if self._response_offset >= len(self.response) or self.rapport_error:
            self._cancel_if_terminal()
            return outgoing

        new_bytes = bytes(self.response[self._response_offset:])
        self._response_offset = len(self.response)
        try:
            frames = self.frame_decoder.feed(new_bytes)
            for encrypted_frame in frames:
                self._response_frames_seen += 1
                if self._response_frames_seen > 16:
                    raise ValueError('Rapport response frame count exceeded')
                response = receive_response(
                    encrypted_frame, self.rapport_stream, self.ledger
                )
                if (response.request is not None and
                        response.request.xid == self.request_entry.xid):
                    self.rapport_response = response
                    close_frame = self._response_close_frame()
                    if close_frame is not None:
                        outgoing.append(close_frame)
                    break
        except Exception as error:
            reset = self._fail_rapport(error)
            if reset is not None:
                outgoing.append(reset)
        self._cancel_if_terminal()
        return outgoing

    def tick(self, now):
        outgoing = super().tick(now)
        self._cancel_if_terminal()
        return outgoing

    def summary(self, now, *, include_addresses=False):
        report = super().summary(now, include_addresses=include_addresses)
        report['rapport'] = {
            'request_id': self.request_entry.request_id,
            'xid': self.request_entry.xid,
            'frame_tag': self.frame_tag,
            'bt_high_priority': self.bt_high_priority,
            'complete_response_frames': self._response_frames_seen,
            'response_matched': self.rapport_response is not None,
            'cryptographically_decrypted': self.rapport_response is not None,
            'authenticated': False,
            'native_session_verified': False,
            'request_cancelled': self.request_cancelled,
            'error': self.rapport_error,
        }
        return report
