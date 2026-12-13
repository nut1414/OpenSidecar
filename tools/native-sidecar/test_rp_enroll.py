import base64,json,struct,unittest
from types import SimpleNamespace
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_auth import unpack_tlv,pack_tlv
from opack_inspect import decode
from rp_enroll import enroll,opack,peer_proof
from rp_handshake_probe import MAGIC


def key(secret,salt,info):return HKDF(algorithm=hashes.SHA512(),length=32,salt=salt.encode(),info=info.encode()).derive(secret)


class Store:
    def __init__(self):self.saved=[]
    def save(self,record,phase):self.saved.append((phase,dict(record)))


class EnrollmentTests(unittest.TestCase):
    def exchange(self,corrupt=False,no_key=False):
        secret=b'k'*64;store=Store();peer=Ed25519PrivateKey.generate();identifier=b'synthetic-peer'
        cipher=ChaCha20Poly1305(key(secret,'Pair-Setup-Encrypt-Salt','Pair-Setup-Encrypt-Info'))
        public=peer.public_key().public_bytes_raw()
        proof=peer.sign(key(secret,'Pair-Setup-Accessory-Sign-Salt','Pair-Setup-Accessory-Sign-Info')+identifier+public)
        if corrupt:proof=proof[:-1]+bytes([proof[-1]^1])
        inner={17:opack({'accountID':'synthetic-peer','altIRK':b'i'*16})} if no_key else {1:identifier,3:public,10:proof}
        encrypted=cipher.encrypt(b'\0'*4+b'PS-Msg06',pack_tlv(inner),None)
        response={'event':{'_0':{'pairingData':{'_0':{'data':base64.b64encode(pack_tlv({6:b'\x06',5:encrypted})).decode()}}}}}
        raw=json.dumps({'originatedBy':'device','sequenceNumber':3,'message':{'plain':{'_0':response}}}).encode()
        test=self
        class Channel:
            def __init__(self):self.raw=MAGIC+struct.pack('>H',len(raw))+raw;self.sent=[]
            def sendall(self,data):
                test.assertEqual(store.saved[0][0],'pending')
                self.sent.append(data);message=json.loads(data[11:]);test.assertEqual(message['sequenceNumber'],3)
                payload=message['message']['plain']['_0']['event']['_0']['pairingData']['_0']
                fields=unpack_tlv(base64.b64decode(payload['data']));test.assertEqual(fields[6],b'\x05')
                proof=unpack_tlv(cipher.decrypt(b'\0'*4+b'PS-Msg05',fields[5],None))
                signed=key(secret,'Pair-Setup-Controller-Sign-Salt','Pair-Setup-Controller-Sign-Info')+proof[1]+proof[3]
                Ed25519PublicKey.from_public_bytes(proof[3]).verify(proof[10],signed)
                info=decode(proof[17]);test.assertEqual(info['accountID'],proof[1].decode())
                test.assertNotIn('btAddr',info);test.assertNotIn('mac',info)
            def recv(self,n):v=self.raw[:min(n,9)];self.raw=self.raw[len(v):];return v
        channel=Channel();client=SimpleNamespace(state='verified',session=SimpleNamespace(key=secret.hex()))
        return enroll(channel,client,store),store

    def test_m5_signature_m6_authenticated_proof_and_storage_order(self):
        r,store=self.exchange();self.assertTrue(r['credentials_enrolled']);self.assertTrue(r['peer_signature_verified'])
        self.assertEqual([x[0] for x in store.saved],['pending','result'])
        self.assertFalse(r['native_session_verified']);self.assertNotIn('synthetic-peer',json.dumps(r))
        self.assertNotIn('host_private_key',r)

    def test_bad_peer_signature_is_terminal(self):
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):self.exchange(corrupt=True)

    def test_existing_pending_record_blocks_reenrollment(self):
        import tempfile
        from pathlib import Path
        from credential_store import CredentialStore
        with tempfile.TemporaryDirectory() as root:
            Path(root,'prior.pending.dpapi').write_bytes(b'synthetic-protected-marker')
            with self.assertRaises(ValueError):CredentialStore(root,'synthetic-binding')

    def test_absent_peer_key_does_not_claim_peer_trust(self):
        r,store=self.exchange(no_key=True)
        self.assertTrue(r['credentials_enrolled']);self.assertFalse(r['peer_identity_trusted'])
        self.assertEqual(r['peer_public_key_length'],0)


if __name__=='__main__':unittest.main()
