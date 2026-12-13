"""Offline Pair-Verify responder for an already enrolled, explicitly trusted peer.

Mirrors companion_auth's public transcript/HKDF profile in the server role.
No listener, USB transport, identity provisioning, or Sidecar admission is added.
The native Mac trace demonstrates the need for both verification roles; live
acceptance of this responder remains untested. Never source trust from M3.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from companion_auth import AuthError, derive, pack_tlv, pairing_response, unpack_tlv
from identity_proof import derive_proof_data


class PairVerifyServer:
    def __init__(self, server_id, peer_id, peer_public_key, signer, *, auth_type):
        for identifier in (server_id, peer_id):
            if not isinstance(identifier, bytes) or not 1 <= len(identifier) <= 256:
                raise AuthError('Invalid identifier')
        if not isinstance(peer_public_key, bytes) or len(peer_public_key) != 32:
            raise AuthError('Trusted peer key required')
        if not callable(signer):
            raise AuthError('Local signing provider required')
        if type(auth_type) is not int or auth_type not in (4, 8):
            raise AuthError('Unsupported authentication profile')
        self._server_id, self._peer_id = server_id, peer_id
        self._peer_key = ed25519.Ed25519PublicKey.from_public_bytes(peer_public_key)
        self._signer, self._auth_type = signer, auth_type
        self._state = 'new'
        self._secret = self._cipher = self._ephemeral = None
        self._client_public = self._public = None

    @property
    def state(self):
        return self._state

    def _clear(self):
        # Release references; Python objects do not promise secure zeroization.
        self._secret = self._cipher = self._ephemeral = self._signer = None

    def cancel(self):
        self._state = 'failed'
        self._clear()

    def receive_m1(self, message):
        try:
            if self._state != 'new':
                raise AuthError('Responder is single-use')
            fields = pairing_response(message, 1)
            if (type(message.get('_auTy')) is not int or
                    message['_auTy'] != self._auth_type or set(fields) != {6, 3} or
                    len(fields[3]) != 32):
                raise AuthError('Invalid verification request')
            self._client_public = fields[3]
            self._ephemeral = x25519.X25519PrivateKey.generate()
            self._public = self._ephemeral.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self._secret = self._ephemeral.exchange(
                x25519.X25519PublicKey.from_public_bytes(self._client_public))
            self._cipher = ChaCha20Poly1305(derive(
                self._secret, 'Pair-Verify-Encrypt-Salt', 'Pair-Verify-Encrypt-Info'))
            signature = self._signer(self._public + self._server_id + self._client_public)
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise AuthError('Invalid local signature')
            encrypted = self._cipher.encrypt(b'\0' * 4 + b'PV-Msg02', pack_tlv({
                1: self._server_id, 10: signature,
            }), None)
            self._state = 'waiting_m3'
            return {'_pd': pack_tlv({6: b'\x02', 3: self._public, 5: encrypted})}
        except Exception:
            self.cancel()
            raise AuthError('M1 responder processing failed') from None

    def receive_m3(self, message):
        try:
            if self._state != 'waiting_m3':
                raise AuthError('M3 received in wrong state')
            fields = pairing_response(message, 3)
            if set(fields) != {6, 5} or len(fields[5]) < 16:
                raise AuthError('Invalid M3')
            proof = unpack_tlv(self._cipher.decrypt(
                b'\0' * 4 + b'PV-Msg03', fields[5], None))
            if (set(proof) != {1, 10} or proof[1] != self._peer_id or
                    len(proof[10]) != 64):
                raise AuthError('Unrecognized peer')
            self._peer_key.verify(proof[10],
                                  self._client_public + self._peer_id + self._public)
            self._state = 'pending_m4_write'
            self._cipher = self._ephemeral = None
            return {'_pd': pack_tlv({6: b'\x04'})}
        except Exception:
            self.cancel()
            raise AuthError('M3 peer verification failed') from None

    def finish_after_m4_write(self, *, include_identity_proof=False):
        """Call only after the transport confirms the returned M4 was written.

        Return server-outgoing and server-incoming keys, optionally followed by
        its auth-8 server-role identity proof. This does not authorize Sidecar.
        """
        try:
            if (self._state != 'pending_m4_write' or
                    type(include_identity_proof) is not bool or
                    (include_identity_proof and self._auth_type != 8)):
                raise AuthError('Verification not ready to finish')
            outgoing = derive(self._secret, '', 'ServerEncrypt-main')
            incoming = derive(self._secret, '', 'ClientEncrypt-main')
            result = (outgoing, incoming)
            if include_identity_proof:
                signature = self._signer(derive_proof_data(self._secret, 'server'))
                if not isinstance(signature, bytes) or len(signature) != 64:
                    raise AuthError('Invalid proof signature')
                result += (signature,)
            self._state = 'companion_verified'
            self._clear()
            return result
        except Exception:
            self.cancel()
            raise AuthError('Responder finalization failed') from None
