"""Offline Rapport identity-proof primitives from the exact 22H352 trace.

The caller supplies an established pairing session's secret and a trusted
identity key. This module does not enroll identities, authorize Sidecar, load
credentials, construct a complete system-info packet, or send USB traffic.
See research/ipad18-proof-crypto-and-inventory-20261011.md.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_proof_data(session_secret: bytes, sender_role: str) -> bytes:
    """Derive the sender's 32-byte proof data, independently of receiver role."""
    if sender_role not in ('client', 'server'):
        raise ValueError('Explicit client or server sender role required')
    if not isinstance(session_secret, bytes) or len(session_secret) != 32:
        raise ValueError('32-byte established Pair-Verify secret required')
    role = sender_role.capitalize().encode('ascii')
    return HKDF(
        algorithm=hashes.SHA512(), length=32,
        salt=b'IdentityProof' + role + b'-Salt',
        info=b'IdentityProof' + role + b'-Info',
    ).derive(session_secret)


def sign_proof(session_secret: bytes, sender_role: str,
               identity_key: Ed25519PrivateKey) -> bytes:
    """Produce the software Ed25519 proof; key enrollment remains the caller's job."""
    if not isinstance(identity_key, Ed25519PrivateKey):
        raise ValueError('Ed25519 identity private key required')
    return identity_key.sign(derive_proof_data(session_secret, sender_role))


def verify_proof(session_secret: bytes, sender_role: str,
                 trusted_key: Ed25519PublicKey, signature: bytes) -> bool:
    """Verify against an explicitly trusted key; do not learn trust from a packet."""
    if not isinstance(trusted_key, Ed25519PublicKey):
        raise ValueError('Trusted Ed25519 identity public key required')
    data = derive_proof_data(session_secret, sender_role)
    if not isinstance(signature, bytes) or len(signature) != 64:
        return False
    try:
        trusted_key.verify(signature, data)
    except InvalidSignature:
        return False
    return True
