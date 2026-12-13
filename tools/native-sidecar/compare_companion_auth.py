"""Differential check against reviewed pyatv Pair-Verify functions, offline.

Requires the exact public hap_srp.py source. No full module or arbitrary imports
are run: three reviewed function definitions are extracted with AST after hashing.
TLV/AEAD adapters intentionally limit this check to crypto transcript equivalence.
"""
import argparse
import ast
import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Tuple
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from companion_auth import PairVerifyClient, pack_tlv, unpack_tlv, derive

REFERENCE_SHA256 = '69e2f440a37ae577a7afe19878f810cfff31b63ca4020d426a0ed7661c31b1f0'


class ReferenceCipherAdapter:
    def __init__(self, out_key, in_key):
        self.output, self.input = ChaCha20Poly1305(out_key), ChaCha20Poly1305(in_key)

    def encrypt(self, data, nonce):
        return self.output.encrypt(bytes(12 - len(nonce)) + nonce, data, None)

    def decrypt(self, data, nonce):
        return self.input.decrypt(bytes(12 - len(nonce)) + nonce, data, None)


def compare(path):
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Reference hash mismatch; no reference code executed')
    tree = ast.parse(source)
    selected = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'hkdf_expand':
            selected.append(node)
        if isinstance(node, ast.ClassDef) and node.name == 'SRPAuthHandler':
            selected.extend(item for item in node.body if isinstance(item, ast.FunctionDef)
                            and item.name in ('verify1', 'verify2'))
    if {item.name for item in selected} != {'hkdf_expand', 'verify1', 'verify2'}:
        raise ValueError('Unexpected reviewed reference structure')
    namespace = dict(HKDF=HKDF, hashes=hashes, default_backend=default_backend,
        X25519PublicKey=X25519PublicKey, Ed25519PublicKey=Ed25519PublicKey,
        Ed25519PrivateKey=Ed25519PrivateKey, InvalidSignature=InvalidSignature,
        read_tlv=unpack_tlv, write_tlv=pack_tlv,
        TlvValue=SimpleNamespace(Identifier=1, Signature=10),
        chacha20=SimpleNamespace(Chacha20Cipher8byteNonce=ReferenceCipherAdapter),
        exceptions=SimpleNamespace(AuthenticationError=ValueError),
        log_binary=lambda *args, **kwargs: None, _LOGGER=None, Tuple=Tuple)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), 'exec'), namespace)
    for _ in range(32):
        client_signer, peer_signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        raw = lambda key: key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        client = PairVerifyClient(b'local-test', b'peer-test', raw(peer_signer), client_signer.sign)
        client_pub = unpack_tlv(client.start()['_pd'])[3]
        server = X25519PrivateKey.generate()
        server_pub = raw(server)
        shared = server.exchange(X25519PublicKey.from_public_bytes(client_pub))
        key = derive(shared, 'Pair-Verify-Encrypt-Salt', 'Pair-Verify-Encrypt-Info')
        proof = peer_signer.sign(server_pub + b'peer-test' + client_pub)
        encrypted = ChaCha20Poly1305(key).encrypt(bytes(4) + b'PV-Msg02',
            pack_tlv({1: b'peer-test', 10: proof}), None)
        credentials = SimpleNamespace(atv_id=b'peer-test', client_id=b'local-test',
            ltpk=raw(peer_signer), ltsk=client_signer.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        reference = SimpleNamespace(_verify_private=client._ephemeral, _public_bytes=client_pub)
        expected = namespace['verify1'](reference, credentials, server_pub, encrypted)
        m3 = client.receive_m2({'_pd': pack_tlv({6: bytes([2]), 3: server_pub, 5: encrypted})})
        if unpack_tlv(m3['_pd'])[5] != expected:
            raise ValueError('Encrypted M3 differs from reviewed reference')
        keys = client.finish({'_pd': bytes([6, 1, 4])})
        expected_keys = namespace['verify2'](reference, '', 'ClientEncrypt-main', 'ServerEncrypt-main')
        if keys != expected_keys:
            raise ValueError('Directional keys differ from reviewed reference')
    print('PASS: 32 differential Pair-Verify transcripts and directional key derivations; no device connection')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', type=Path)
    compare(parser.parse_args().reference)
