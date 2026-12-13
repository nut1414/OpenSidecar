"""One public Companion Pair-Verify M1 and bounded response observation on USB.

An ephemeral public key only: no identity, signer, enrollment, M3 or keys supplied
by the user. Native Sidecar identity/admission is NOT established by this probe.
"""
import argparse
import json
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_auth import pack_tlv, unpack_tlv, derive
from ipv6_link import Endpoint
from link_discovery import checksum
from native_usb import UsbSession
from ncm_ipv6_probe import run
from ncm_tcp_probe import TcpEndpoint, tcp_frame, ACK, RST, MASK
from opack_inspect import decode


def m1_frame(public=None):
    public = public if public is not None else X25519PrivateKey.generate().public_key().public_bytes_raw()
    if not isinstance(public, bytes) or len(public) != 32:
        raise ValueError('32-byte ephemeral key required')
    tlv = pack_tlv({6: b'\x01', 3: public})
    # Small, independently encoded OPACK subset: dictionary, ASCII, int, bytes.
    body = b'\xe3\x43_pd\x91' + bytes([len(tlv)]) + tlv + b'\x45_auTy\x0c\x42_x\x09'
    return b'\x05' + len(body).to_bytes(3, 'big') + body


def response_metadata(data):
    if len(data) < 4:
        return None
    length = int.from_bytes(data[1:4], 'big')
    if not 1 <= length <= 4092 or data[0] != 6:
        raise ValueError('Unexpected or oversized auth response')
    if len(data) < 4 + length:
        return None
    if len(data) != 4 + length:
        raise ValueError('Extra auth response frame')
    message = decode(data[4:])
    if not isinstance(message, dict):
        raise ValueError('Expected auth dictionary')
    report = {'frame_type': 6, 'application_response_observed': True,
              'authenticated': False, 'native_session_verified': False,
              'envelope_error_present': '_em' in message or message.get('_ec') not in (None, 0)}
    if type(message.get('_ec')) is int and -(1 << 63) <= message['_ec'] < (1 << 64):
        report['envelope_error_code'] = message['_ec']
    if '_pd' in message:
        tlv = unpack_tlv(message['_pd'])
        report['pairing_state'] = tlv[6][0] if len(tlv.get(6, b'')) == 1 else None
        report['pairing_error_present'] = 7 in tlv
        if len(tlv.get(7, b'')) == 1:
            report['pairing_error_code'] = tlv[7][0]
        report['peer_ephemeral_key_length'] = len(tlv.get(3, b''))
        report['encrypted_proof_length'] = len(tlv.get(5, b''))
        report['m2_challenge_observed'] = (tlv.get(6) == b'\x02' and 7 not in tlv and
                                          len(tlv.get(3, b'')) == 32 and len(tlv.get(5, b'')) >= 16 and
                                          not report['envelope_error_present'])
    return report


class M2Inspector:
    """Single-use ephemeral AEAD check. Does not trust/verify a peer identity."""
    def __init__(self):
        self._key = X25519PrivateKey.generate()
        self.started = False

    def start(self):
        if self.started or self._key is None:
            raise ValueError('Inspector is single use')
        self.started = True
        return m1_frame(self._key.public_key().public_bytes_raw())

    def discard(self):
        # Drop Python references; no claim of guaranteed memory zeroization.
        self._key = None

    def inspect(self, data):
        report = {'aead_verified': False, 'peer_signature_verified': False,
                  'peer_identity_trusted': False, 'authenticated': False,
                  'native_session_verified': False}
        try:
            if not self.started or self._key is None:
                raise ValueError('Inspector is single use')
            metadata = response_metadata(data)
            if not metadata or not metadata.get('m2_challenge_observed'):
                raise ValueError('Not an M2 challenge')
            fields = unpack_tlv(decode(data[4:])['_pd'])
            secret = self._key.exchange(X25519PublicKey.from_public_bytes(fields[3]))
            key = derive(secret, 'Pair-Verify-Encrypt-Salt', 'Pair-Verify-Encrypt-Info')
            plaintext = ChaCha20Poly1305(key).decrypt(b'\0' * 4 + b'PV-Msg02', fields[5], None)
            report['aead_verified'] = True
            proof = unpack_tlv(plaintext)
            report['identifier_length'] = len(proof.get(1, b''))
            report['signature_length'] = len(proof.get(10, b''))
            report['proof_shape_valid'] = (set(proof) == {1, 10} and
                1 <= report['identifier_length'] <= 256 and report['signature_length'] == 64)
        except Exception as error:
            report['failure_type'] = type(error).__name__
        finally:
            self.discard()
        return report


class M1Endpoint(TcpEndpoint):
    def __init__(self, *, inspect_m2=False, **kwargs):
        super().__init__(**kwargs)
        self.inspector = M2Inspector() if inspect_m2 else None
        self.request = self.inspector.start() if self.inspector else m1_frame()
        self.request_sent = False
        self.peer_acknowledged_bytes = 0
        self.peer_ack_frames = 0
        self.m5_end_sequence = None
        self.m5_peer_acknowledged = False
        self.buffer = bytearray()
        self.rx_next = None
        self.observation = None

    def stream_frame(self, flags, payload=b''):
        return tcp_frame(self.mac, self.peer_mac, self.address, self.peer,
                         self.source_port, self.port,
                         (self.iss + 1 + (len(self.request) if self.request_sent else 0)) & MASK,
                         self.rx_next, flags, payload=payload)

    def frame_sent(self, frame):
        if frame[20] == 6 and frame[67] == ACK | 8:
            self.request_sent = True
            self.tcp_state = 'request_sent'
            if getattr(self, 'auth_phase', None) == 'waiting_m6':
                self.m5_end_sequence = self.expected_ack()
        elif frame[20] == 6 and frame[67] == RST | ACK and self.tcp_state in ('response_observed', 'peer_closed_incomplete'):
            self.reset_sent = self.done = True
            self.tcp_state = 'closed_after_response'
        else:
            super().frame_sent(frame)

    def expected_ack(self):
        return (self.iss + 1 + len(self.request)) & MASK

    def parse_response(self, data):
        return response_metadata(data)

    def response_actions(self, peer_closed, window):
        self.tcp_state = 'response_observed'
        return [self.stream_frame(ACK), self.stream_frame(RST | ACK)]

    def feed(self, frame, now):
        if self.tcp_state != 'request_sent':
            result = super().feed(frame, now)
            if self.tcp_state == 'synack_matched':
                if int.from_bytes(frame[68:70], 'big') < len(self.request):
                    self.fail(); self.tcp_state = 'insufficient_initial_window'; return []
                self.rx_next = (self.peer_seq + 1) & MASK
                # Replace handshake-only reset with exactly one M1 write.
                return result[:-1] + [self.stream_frame(ACK | 8, self.request)]
            return result
        result = Endpoint.feed(self, frame, now)
        if self.phase != 'ready':
            return result
        try:
            if len(frame) < 74 or frame[12:14] != b'\x86\xdd' or frame[14] >> 4 != 6 or frame[20] != 6:
                return result
            if (frame[:6] != self.mac or frame[6:12] != self.peer_mac or frame[22:38] != self.peer.packed or
                    frame[38:54] != self.address.packed):
                return result
            size = int.from_bytes(frame[18:20], 'big')
            if not 20 <= size <= 1240 or len(frame) < 54 + size:
                raise ValueError('TCP length')
            body = frame[54:54 + size]
            pseudo = self.peer.packed + self.address.packed + struct.pack('!I3xB', size, 6)
            if checksum(pseudo + body):
                raise ValueError('TCP checksum')
            source, destination, seq, ack, offset, flags, _, _, _ = struct.unpack_from('!HHIIBBHHH', body)
            if source != self.port or destination != self.source_port:
                return result
            header = (offset >> 4) * 4
            if offset & 15 or not 20 <= header <= size:
                raise ValueError('TCP offset')
            pos = 20
            while pos < header:
                if body[pos] == 0: break
                if body[pos] == 1: pos += 1; continue
                if pos + 1 >= header or not 2 <= body[pos + 1] <= header - pos:
                    raise ValueError('TCP options')
                pos += body[pos + 1]
            valid_ack_flags = (ACK, ACK | 8, ACK | 1, ACK | 8 | 1, RST | ACK)
            if flags in valid_ack_flags:
                initial_sequence = (self.iss + 1) & MASK
                acknowledged = (ack - initial_sequence) & MASK
                sent = (self.expected_ack() - initial_sequence) & MASK
                if 0 < acknowledged <= sent:
                    self.peer_ack_frames += 1
                    self.peer_acknowledged_bytes = max(self.peer_acknowledged_bytes, acknowledged)
                    if self.m5_end_sequence is not None:
                        m5_end = (self.m5_end_sequence - initial_sequence) & MASK
                        if acknowledged >= m5_end:
                            self.m5_peer_acknowledged = True
            if ack != self.expected_ack():
                return result
            if flags & RST:
                if seq != self.rx_next: return result
                self.tcp_state = 'peer_reset'; self.done = True; return result
            if flags not in (ACK, ACK | 8, ACK | 1, ACK | 8 | 1):
                return result
            payload = body[header:]
            delta = (seq - self.rx_next) & MASK
            if delta:
                behind = (self.rx_next - seq) & MASK
                if behind > 4096: raise ValueError('TCP gap')
                payload = payload[min(behind, len(payload)):]
            if len(self.buffer) + len(payload) > 4096:
                raise ValueError('Response budget')
            self.buffer.extend(payload)
            self.rx_next = (self.rx_next + len(payload) + bool(flags & 1)) & MASK
            if payload:
                self.observation = self.parse_response(bytes(self.buffer))
                if self.observation is not None:
                    if self.inspector is not None:
                        self.observation['crypto_inspection'] = self.inspector.inspect(bytes(self.buffer))
                    return result + self.response_actions(bool(flags & 1), int.from_bytes(body[14:16], 'big'))
                if not flags & 1:
                    return result + [self.stream_frame(ACK)]
            if flags & 1:
                self.tcp_state = 'peer_closed_incomplete'
                return result + [self.stream_frame(ACK), self.stream_frame(RST | ACK)]
        except ValueError:
            self.fail(); self.tcp_state = 'invalid_response'
        return result

    def fail(self):
        super().fail()
        if self.inspector is not None:
            self.inspector.discard()

    def summary(self, now, *, include_addresses=False):
        if self.inspector is not None:
            self.inspector.discard()
        report = super().summary(now, include_addresses=include_addresses)
        report['pair_verify_m1'] = {'request_write_completed': self.request_sent,
                                  'response': self.observation,
                                  'received_stream_bytes': len(self.buffer),
                                  'response_frame_type': self.buffer[0] if self.buffer else None,
                                  'response_declared_length': int.from_bytes(self.buffer[1:4], 'big') if len(self.buffer) >= 4 else None,
                                  'authenticated': False, 'native_session_verified': False}
        report['tcp']['peer_acknowledged_bytes'] = self.peer_acknowledged_bytes
        report['tcp']['peer_ack_frames'] = self.peer_ack_frames
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', required=True)
    parser.add_argument('--pair-verify-m1', action='store_true', required=True)
    parser.add_argument('--inspect-m2', action='store_true', help='Single-use in-memory AEAD/proof-shape check; no peer trust or M3')
    parser.add_argument('--peer', required=True)
    parser.add_argument('--port', type=int, required=True)
    args = parser.parse_args()
    try:
        endpoint = M1Endpoint(peer=args.peer, port=args.port, inspect_m2=args.inspect_m2)
        with UsbSession() as session:
            report = run(session, endpoint, seconds=12, stop_when=lambda ep: ep.done)
    except Exception as error:
        report = {'error_type': type(error).__name__, 'native_session_verified': False}
    print(json.dumps(report, indent=2))
    observed = report.get('ipv6', {}).get('pair_verify_m1', {}).get('response')
    inspected = not args.inspect_m2 or (observed is not None and observed.get('crypto_inspection', {}).get('aead_verified') and observed.get('crypto_inspection', {}).get('proof_shape_valid'))
    return 0 if (inspected and observed is not None and report.get('ipv6', {}).get('tcp', {}).get('reset_write_completed') and
                 report.get('cleanup') == 'deconfigured' and not any(k in report for k in
                    ('error_type', 'receive_error_type', 'cleanup_error_type'))) else 1


if __name__ == '__main__':
    raise SystemExit(main())
