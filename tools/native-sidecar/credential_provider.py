"""Load only a verified, USB-bound, same-user DPAPI enrollment result."""
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from companion_auth import PairVerifyClient,unpack_tlv
from credential_store import dpapi, device_directory


def validate(record,binding,*,protocol=None):
    if not isinstance(record,dict) or record.get('version')!=1 or record.get('phase')!='result' or record.get('usb_binding')!=binding:
        raise ValueError('Credential provenance mismatch')
    if protocol is not None and record.get('protocol')!=protocol:
        raise ValueError('Credential protocol mismatch')
    auth_type=4
    if protocol=='companion':
        # iPadOS maps the native SessionPaired identity (type 13) to
        # Pair-Verify auth type 8. A normal PairSetup M6 proves its own peer
        # signature, but does not by itself bind that key to the later
        # Rapport self-identity used by Pair-Verify.
        if record.get('pairing_auth_type')!=8 or record.get('peer_identity_category')!=13:
            raise ValueError('Session-paired Companion identity required')
        auth_type=8
    for flag in ('m6_aead_verified','peer_signature_verified','peer_identity_trusted'):
        if record.get(flag) is not True:raise ValueError('Verified peer required')
    identity=record.get('host_identifier')
    if not isinstance(identity,str) or not 1<=len(identity.encode())<=256:raise ValueError('Host identity')
    private=base64.b64decode(record['host_private_key'],validate=True)
    public=base64.b64decode(record['host_public_key'],validate=True)
    signer=Ed25519PrivateKey.from_private_bytes(private)
    if signer.public_key().public_bytes_raw()!=public:raise ValueError('Host key mismatch')
    peer=unpack_tlv(base64.b64decode(record['peer_proof_tlv'],validate=True))
    if not 1<=len(peer.get(1,b''))<=256 or len(peer.get(3,b''))!=32 or len(peer.get(10,b''))!=64:
        raise ValueError('Verified peer proof shape')
    return PairVerifyClient(identity.encode(),peer[1],peer[3],signer.sign,auth_type=auth_type)


def load(root,binding,*,protocol=None):
    files=list(Path(root).glob('*.result.dpapi'))
    if len(files)!=1:raise ValueError('Exactly one enrollment result required')
    raw=files[0].read_bytes()
    if len(raw)>65536:raise ValueError('Credential file budget')
    record=json.loads(dpapi(raw,decrypt=True))
    return validate(record,binding,protocol=protocol)


def companion_credential_root(root,binding):
    """An existing device namespace is authoritative, including partial setup."""
    root=Path(root)
    current=device_directory(root,binding)
    return current if current.exists() else root


def load_for_companion(root,binding):
    """Require Companion enrollment; RemotePairing trust is a different namespace."""
    root=companion_credential_root(root,binding);companion=root/'companion'
    return load(companion,binding,protocol='companion'),'companion'
