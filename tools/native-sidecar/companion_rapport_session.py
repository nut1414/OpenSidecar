"""Pair-Verify and sequential encrypted Rapport requests on one TCP connection.

The caller must provide a legitimately enrolled local signer, the already
trusted peer identity, and a request body whose values came from legitimate
local sources. This keeps Pair-Verify's authenticated channel open while the
first native Rapport request is exchanged; separate one-shot probes cannot
prove this transition.
"""

from collections.abc import Mapping

from companion_auth import PairVerifyClient
from ncm_tcp_probe import ACK, RST
from ncm_tcp_stream import TcpStreamEndpoint
from opack_inspect import decode, encode
from rapport_framing import RapportFrameDecoder
from rapport_request_wire import encode_request_payload
from rapport_requests import OutstandingRequest, RapportRequestLedger
from rapport_response import receive_response
from rapport_stream import RapportStreamState


MAX_SESSION_REQUEST = 65536
MAX_SESSION_RESPONSE = 1 << 20
PAIR_VERIFY_M1 = 5
PAIR_VERIFY_MESSAGE = 6


def _pair_verify_wire(message, *, initial):
    if not isinstance(message, dict) or not isinstance(message.get("_pd"), bytes):
        raise ValueError("invalid Pair-Verify message")
    envelope = {"_pd": message["_pd"], "_x": 0}
    if initial:
        auth_type = message.get("_auTy")
        if type(auth_type) is not int:
            raise ValueError("Pair-Verify auth type is required")
        envelope["_auTy"] = auth_type
    payload = encode(envelope)
    frame_type = PAIR_VERIFY_M1 if initial else PAIR_VERIFY_MESSAGE
    return bytes((frame_type,)) + len(payload).to_bytes(3, "big") + payload


class CompanionRapportEndpoint(TcpStreamEndpoint):
    """Verify Companion, then exchange ordered encrypted requests in place."""

    def __init__(
        self,
        *,
        verifier,
        ledger,
        request_entry,
        followup_entries=(),
        frame_tag,
        bt_high_priority,
        identity_proof_role=None,
        max_response=MAX_SESSION_RESPONSE,
        **tcp_options,
    ):
        if not isinstance(verifier, PairVerifyClient):
            raise TypeError("verifier must be a PairVerifyClient")
        if not isinstance(ledger, RapportRequestLedger):
            raise TypeError("ledger must be a RapportRequestLedger")
        if not isinstance(request_entry, OutstandingRequest):
            raise TypeError("request_entry must be an OutstandingRequest")
        if not isinstance(followup_entries, (tuple, list)):
            raise TypeError("followup_entries must be a tuple or list")
        entries = (request_entry, *followup_entries)
        if (any(not isinstance(entry, OutstandingRequest) or not ledger.is_pending(entry)
                for entry in entries) or
                len({entry.xid for entry in entries}) != len(entries) or
                ledger.pending_count != len(entries)):
            raise ValueError("session requires exactly its ordered live Rapport requests")
        if any(not isinstance(entry.request, Mapping) for entry in entries):
            raise ValueError("every Rapport request body must be a mapping")
        system_info_entries = [entry for entry in entries if entry.request_id == "_systemInfo"]
        if (system_info_entries and
                (entries[0].request_id != "_systemInfo" or len(system_info_entries) != 1)):
            raise ValueError("_systemInfo must be the first and only system-info request")
        if type(frame_tag) is not int or frame_tag not in (0x08, 0x0C):
            raise ValueError("native Rapport frame tag must be 0x08 or 0x0c")
        if type(bt_high_priority) is not bool:
            raise TypeError("bt_high_priority must be bool")
        if any(entry.request_id == "_systemInfo" for entry in entries):
            if verifier.auth_type != 8:
                raise ValueError("_systemInfo requires SessionPaired auth type 8")
            if identity_proof_role != "client":
                raise ValueError("Windows-origin _systemInfo requires identity-proof role client")
            if "_sigRP" in request_entry.request:
                raise ValueError("_systemInfo body must be a mapping without precomputed _sigRP")
        elif identity_proof_role is not None and identity_proof_role not in ("client", "server"):
            raise ValueError("identity-proof role must be client or server")
        if type(max_response) is not int or not 1 <= max_response <= MAX_SESSION_RESPONSE:
            raise ValueError("invalid response budget")

        # Validate USB/IP transport setup before consuming the single-use verifier.
        super().__init__(request=b"", max_response=max_response, **tcp_options)
        self.verifier = verifier
        self.ledger = ledger
        self.request_entry = request_entry
        self._request_entries = entries
        self._request_index = 0
        self.rapport_responses = []
        self.identity_proof_generated = False
        self.frame_tag = frame_tag
        self.bt_high_priority = bt_high_priority
        self.identity_proof_role = identity_proof_role
        self.pair_verify_state = "waiting_m2"
        self.peer_signature_verified = False
        self.companion_verified = False
        self.rapport_stream = None
        self.rapport_decoder = RapportFrameDecoder(max_response)
        self.rapport_response = None
        self.session_error = None
        self.request_cancelled = False
        self._response_offset = 0
        self._rapport_frame_count = 0

        m1 = _pair_verify_wire(verifier.start(), initial=True)
        self._append_request(m1)

    def _append_request(self, data):
        if self.done:
            raise ValueError("peer closed before the next session request")
        if not isinstance(data, bytes) or len(self.request) + len(data) > MAX_SESSION_REQUEST:
            raise ValueError("combined authenticated session request exceeds budget")
        self.request += data
        if (self._tracked_kind is None and self.tx_sent == self.tx_acked and
                self.tx_sent < len(self.request) and self.peer_window > 0):
            return self._next_data()
        return None

    def _cancel_if_terminal(self):
        if self.done and self.rapport_response is None and not self.request_cancelled:
            cancelled = False
            for entry in self._request_entries[self._request_index:]:
                cancelled = self.ledger.cancel(entry.xid) is not None or cancelled
            self.request_cancelled = cancelled
        if self.done and not self.companion_verified:
            self.verifier._abort()

    def _close_after_response(self):
        if (self.rapport_response is not None and self.connected and not self.done and
                not self.reset_sent and self._tracked_kind != "rst" and
                self.tx_acked == len(self.request)):
            return self.close_with_reset()
        return None

    def _decode_pair_verify(self, frame_type, payload):
        if frame_type != PAIR_VERIFY_MESSAGE:
            raise ValueError("unexpected Pair-Verify response frame type")
        message = decode(payload)
        if not isinstance(message, dict):
            raise ValueError("Pair-Verify response must be a dictionary")
        if self.pair_verify_state == "waiting_m2":
            m3 = self.verifier.receive_m2(message)
            self.peer_signature_verified = True
            self.pair_verify_state = "waiting_m4"
            return _pair_verify_wire(m3, initial=False)
        if self.pair_verify_state == "waiting_m4":
            proof_signature = None
            if self.request_entry.request_id == "_systemInfo":
                send_key, receive_key, proof_signature = (
                    self.verifier.finish_with_identity_proof(
                        message, self.identity_proof_role
                    )
                )
            else:
                send_key, receive_key = self.verifier.finish(message)
            self.companion_verified = True
            self.pair_verify_state = "companion_verified"
            if self.request_entry.request_id == "_systemInfo":
                if not isinstance(proof_signature, bytes) or len(proof_signature) != 64:
                    raise ValueError("Pair-Verify did not produce an identity proof")
                body = dict(self.request_entry.request)
                body["_sigRP"] = proof_signature
                self.request_entry = self.ledger.replace_request(self.request_entry, body)
                self.identity_proof_generated = True
            self.rapport_stream = RapportStreamState.from_keys(send_key, receive_key)
            self.pair_verify_state = "companion_verified"
            plaintext = encode_request_payload(
                self.request_entry, bt_high_priority=self.bt_high_priority
            )
            encrypted = self.rapport_stream.encrypt_frame(self.frame_tag, plaintext)
            if len(encrypted) + len(self.request) > MAX_SESSION_REQUEST:
                raise ValueError("combined authenticated session request exceeds budget")
            self.pair_verify_state = "waiting_rapport"
            return encrypted
        raise ValueError("unexpected Pair-Verify response state")

    def _consume_application_data(self):
        fresh = bytes(self.response[self._response_offset:])
        self._response_offset = len(self.response)
        pending = bytearray(fresh)
        outgoing = []

        while pending:
            if self.pair_verify_state in ("waiting_m2", "waiting_m4"):
                if len(pending) < 4:
                    # A split Pair-Verify header/body is retained by rolling back
                    # only these not-yet-consumed bytes on the next TCP feed.
                    self._response_offset -= len(pending)
                    break
                frame_type = pending[0]
                length = int.from_bytes(pending[1:4], "big")
                if not 1 <= length <= 4092:
                    raise ValueError("invalid Pair-Verify frame length")
                if len(pending) < 4 + length:
                    self._response_offset -= len(pending)
                    break
                response_wire = self._decode_pair_verify(frame_type, bytes(pending[4:4 + length]))
                del pending[:4 + length]
                next_frame = self._append_request(response_wire)
                if next_frame is not None:
                    outgoing.append(next_frame)
                continue

            if self.pair_verify_state == "waiting_rapport":
                frames = self.rapport_decoder.feed(bytes(pending))
                pending.clear()
                for encrypted in frames:
                    self._rapport_frame_count += 1
                    if self._rapport_frame_count > 16:
                        raise ValueError("Rapport response frame count exceeded")
                    response = receive_response(encrypted, self.rapport_stream, self.ledger)
                    if response.request is None or response.request.xid != self.request_entry.xid:
                        raise ValueError("Rapport response did not match the in-flight request")
                    self.rapport_responses.append(response)
                    self._request_index += 1
                    if self._request_index < len(self._request_entries):
                        self.request_entry = self._request_entries[self._request_index]
                        plaintext = encode_request_payload(
                            self.request_entry, bt_high_priority=self.bt_high_priority
                        )
                        encrypted_request = self.rapport_stream.encrypt_frame(
                            self.frame_tag, plaintext
                        )
                        next_frame = self._append_request(encrypted_request)
                        if next_frame is not None:
                            outgoing.append(next_frame)
                    else:
                        self.rapport_response = response
                        self.pair_verify_state = "rapport_response_received"
                        reset = self._close_after_response()
                        if reset is not None:
                            outgoing.append(reset)
                        break
                break

            # The response matched or the stream is terminal. Ignore no extra
            # application data silently after the ordered request sequence.
            if pending:
                raise ValueError("unexpected bytes after one-shot Rapport response")

        return outgoing

    def feed(self, frame, now):
        outgoing = super().feed(frame, now)
        try:
            outgoing.extend(self._consume_application_data())
        except Exception as error:
            self.session_error = type(error).__name__
            self.verifier._abort()
            self.fail()
            self.done = True
            if (self.connected and self.tx_acked == len(self.request) and
                    not self.reset_sent and self._tracked_kind != "rst"):
                try:
                    outgoing.append(self.close_with_reset())
                except ValueError:
                    pass
        self._cancel_if_terminal()
        reset = self._close_after_response()
        if reset is not None:
            outgoing.append(reset)
        return outgoing

    def tick(self, now):
        outgoing = super().tick(now)
        self._cancel_if_terminal()
        reset = self._close_after_response()
        if reset is not None:
            outgoing.append(reset)
        return outgoing

    def summary(self, now, *, include_addresses=False):
        report = super().summary(now, include_addresses=include_addresses)
        report["companion_rapport"] = {
            "pair_verify_state": self.pair_verify_state,
            "peer_signature_verified": self.peer_signature_verified,
            "companion_authenticated": self.companion_verified,
            "rapport_response_matched": self.rapport_response is not None,
            "rapport_response_count": len(self.rapport_responses),
            "rapport_frame_tag": self.frame_tag,
            "identity_proof_role": self.identity_proof_role,
            "identity_proof_generated": self.identity_proof_generated,
            "request_cancelled": self.request_cancelled,
            "authenticated": self.companion_verified,
            "native_session_verified": False,
            "error": self.session_error,
        }
        return report
