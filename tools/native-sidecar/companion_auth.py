"""Offline Companion Pair-Verify primitive; no transport or Sidecar enrollment.

Requires cryptography. The caller must supply a trusted peer key/identifier and a
legitimately enrolled local signer. Success is Companion verification only, not
Sidecar service authorization. See THIRD_PARTY.md for the reviewed format source.
"""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from identity_proof import derive_proof_data


class AuthError(ValueError):
    pass


def unpack_tlv(data):
    if not isinstance(data, bytes) or len(data) > 4096:
        raise AuthError('Invalid or oversized TLV')
    result, offset, previous, previous_length = {}, 0, None, 0
    while offset < len(data):
        if offset + 2 > len(data):
            raise AuthError('Truncated TLV header')
        tag, length = data[offset:offset + 2]
        offset += 2
        if offset + length > len(data):
            raise AuthError('Truncated TLV value')
        value = data[offset:offset + length]
        offset += length
        if tag in result:
            if tag != previous or previous_length != 255:
                raise AuthError('Ambiguous duplicate TLV')
            result[tag] += value
        else:
            result[tag] = value
        previous, previous_length = tag, length
    return result


def pack_tlv(fields):
    output = bytearray()
    for tag, value in fields.items():
        if not isinstance(tag, int) or not 0 <= tag <= 255 or not isinstance(value, bytes):
            raise AuthError('Invalid TLV field')
        if not value:
            output.extend((tag, 0))
        for offset in range(0, len(value), 255):
            chunk = value[offset:offset + 255]
            output.extend((tag, len(chunk)))
            output.extend(chunk)
        if len(output) > 4096:
            raise AuthError('Oversized TLV')
    return bytes(output)


def derive(secret, salt, info):
    return HKDF(algorithm=hashes.SHA512(), length=32,
                salt=salt.encode('ascii'), info=info.encode('ascii')).derive(secret)


def pairing_response(message, expected_state):
    if not isinstance(message, dict):
        raise AuthError('Response is not a dictionary')
    if message.get('_ec') not in (None, 0) or '_em' in message:
        raise AuthError('Peer reported an envelope error')
    fields = unpack_tlv(message.get('_pd'))
    if 7 in fields:
        raise AuthError('Peer reported a pairing error')
    if fields.get(6) != bytes([expected_state]):
        raise AuthError('Unexpected pairing state')
    return fields


class PairVerifyClient:
    """Single-use verifier. Never discovers, provisions or fabricates credentials."""
    def __init__(self, client_id, peer_id, peer_public_key, signer, *, auth_type=4):
        for identifier in (client_id, peer_id):
            if not isinstance(identifier, bytes) or not 1 <= len(identifier) <= 256:
                raise AuthError('Invalid identifier')
        if not isinstance(peer_public_key, bytes) or len(peer_public_key) != 32:
            raise AuthError('Invalid trusted peer key')
        if not callable(signer):
            raise AuthError('A local signing provider is required')
        if type(auth_type) is not int or auth_type not in (4, 8):
            raise AuthError('Unsupported Pair-Verify authentication profile')
        self._client_id, self._peer_id = client_id, peer_id
        self._auth_type = auth_type
        self._peer_key = ed25519.Ed25519PublicKey.from_public_bytes(peer_public_key)
        self._signer = signer
        self._ephemeral = x25519.X25519PrivateKey.generate()
        self._public = self._ephemeral.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._secret = None
        self._state = 'new'
        self.failure_stage = None
        self.diagnostic_peer_key_match = None

    @property
    def state(self):
        return self._state

    @property
    def auth_type(self):
        return self._auth_type

    def _abort(self):
        self._state = 'failed'
        self._secret = self._ephemeral = self._signer = None

    def start(self):
        if self._state != 'new':
            self._abort()
            raise AuthError('Verifier is single-use')
        self._state = 'waiting_m2'
        return {'_auTy': self._auth_type, '_pd': pack_tlv({6: b'\x01', 3: self._public})}

    def receive_m2(self, message):
        if self._state != 'waiting_m2':
            self._abort()
            raise AuthError('M2 received in the wrong state')
        try:
            self.failure_stage = 'response_state'
            fields = pairing_response(message, 2)
            self.failure_stage = 'key_material_shape'
            public, encrypted = fields.get(3), fields.get(5)
            if not isinstance(public, bytes) or len(public) != 32 or not isinstance(encrypted, bytes) or len(encrypted) < 16:
                raise AuthError('Incomplete M2')
            self.failure_stage = 'key_agreement'
            secret = self._ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(public))
            key = derive(secret, 'Pair-Verify-Encrypt-Salt', 'Pair-Verify-Encrypt-Info')
            cipher = ChaCha20Poly1305(key)
            self.failure_stage = 'm2_aead_or_tlv'
            proof = unpack_tlv(cipher.decrypt(b'\0' * 4 + b'PV-Msg02', encrypted, None))
            # Diagnostic only: bind the actual signed identifier to the enrolled
            # public key without admitting an unrecognized alias or sending M3.
            identifier = proof.get(1)
            signature = proof.get(10)
            if isinstance(identifier, bytes) and 1 <= len(identifier) <= 256 and isinstance(signature, bytes) and len(signature) == 64:
                try:
                    self._peer_key.verify(signature, public + identifier + self._public)
                    self.diagnostic_peer_key_match = True
                except InvalidSignature:
                    self.diagnostic_peer_key_match = False
            self.failure_stage = 'peer_identifier'
            if proof.get(1) != self._peer_id:
                raise AuthError('Unexpected peer identity')
            self.failure_stage = 'peer_signature_shape'
            if len(proof.get(10, b'')) != 64:
                raise AuthError('Unexpected peer signature size')
            self.failure_stage = 'peer_signature'
            self._peer_key.verify(proof[10], public + self._peer_id + self._public)
            self.failure_stage = 'local_signer'
            signature = self._signer(self._public + self._client_id + public)
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise AuthError('Signing provider returned an invalid signature')
            payload = pack_tlv({1: self._client_id, 10: signature})
            m3 = cipher.encrypt(b'\0' * 4 + b'PV-Msg03', payload, None)
            self._secret = secret
            self._state = 'waiting_m4'
            self.failure_stage = None
            return {'_pd': pack_tlv({6: b'\x03', 5: m3})}
        except Exception:
            self._abort()
            # Deliberately do not include response, key or exception payloads.
            raise AuthError('M2 peer verification failed') from None

    def finish(self, message):
        return self._finish(message, proof_role=None)

    def finish_with_identity_proof(self, message, sender_role):
        """Verify M4 and sign the role-specific proof before clearing the shared secret."""
        if sender_role not in ('client', 'server'):
            self._abort()
            raise AuthError('Explicit identity-proof sender role required')
        return self._finish(message, proof_role=sender_role)

    def _finish(self, message, *, proof_role):
        if self._state != 'waiting_m4':
            self._abort()
            raise AuthError('M4 received in the wrong state')
        try:
            fields = pairing_response(message, 4)
            if set(fields) != {6}:
                raise AuthError('Unrecognized final verification response')
            proof_signature = None
            if proof_role is not None:
                proof_data = derive_proof_data(self._secret, proof_role)
                proof_signature = self._signer(proof_data)
                if not isinstance(proof_signature, bytes) or len(proof_signature) != 64:
                    raise AuthError('Identity-proof signer returned an invalid signature')
            output = derive(self._secret, '', 'ClientEncrypt-main')
            incoming = derive(self._secret, '', 'ServerEncrypt-main')
            self._state = 'companion_verified'
            self._secret = self._ephemeral = self._signer = None
            if proof_role is not None:
                return output, incoming, proof_signature
            return output, incoming
        except Exception:
            self._abort()
            raise AuthError('Final verification failed') from None
