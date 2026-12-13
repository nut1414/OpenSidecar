import base64,json,struct,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_auth import derive,pack_tlv,unpack_tlv
from credential_provider import validate
from rp_verify_probe import perform
from rp_handshake_probe import MAGIC


class VerifyTests(unittest.TestCase):
    def record(self):
        host=Ed25519PrivateKey.generate();peer=Ed25519PrivateKey.generate();peer_id=b'trusted-peer'
        r={'version':1,'phase':'result','usb_binding':'measured-binding','m6_aead_verified':True,
           'peer_signature_verified':True,'peer_identity_trusted':True,'host_identifier':'real-local-test-id',
           'host_private_key':base64.b64encode(host.private_bytes_raw()).decode(),
           'host_public_key':base64.b64encode(host.public_key().public_bytes_raw()).decode(),
           'peer_proof_tlv':base64.b64encode(pack_tlv({1:peer_id,3:peer.public_key().public_bytes_raw(),10:b's'*64})).decode()}
        return r,host,peer,peer_id

    def exchange(self,*,corrupt=False,bad_final=False):
        r,host,peer,peer_id=self.record();client=validate(r,'measured-binding');test=self
        class Channel:
            def __init__(self):self.raw=b'';self.states=[]
            def sendall(self,wire):
                body=json.loads(wire[11:]);payload=body['message']['plain']['_0']['event']['_0']['pairingData']['_0']
                test.assertEqual(payload['kind'],'verifyManualPairing')
                fields=unpack_tlv(base64.b64decode(payload['data']));self.states.append(fields[6])
                if fields[6]==b'\x01':
                    ephemeral=X25519PrivateKey.generate();public=ephemeral.public_key().public_bytes_raw()
                    secret=ephemeral.exchange(X25519PublicKey.from_public_bytes(fields[3]))
                    self.cipher=ChaCha20Poly1305(derive(secret,'Pair-Verify-Encrypt-Salt','Pair-Verify-Encrypt-Info'))
                    self.transcript=fields[3]+r['host_identifier'].encode()+public
                    signature=peer.sign(public+peer_id+fields[3])
                    if corrupt:signature=signature[:-1]+bytes([signature[-1]^1])
                    proof=self.cipher.encrypt(b'\0'*4+b'PV-Msg02',pack_tlv({1:peer_id,10:signature}),None)
                    reply=pack_tlv({6:b'\x02',3:public,5:proof})
                elif fields[6]==b'\x03':
                    proof=unpack_tlv(self.cipher.decrypt(b'\0'*4+b'PV-Msg03',fields[5],None))
                    host.public_key().verify(proof[10],self.transcript)
                    test.assertEqual(proof[1],r['host_identifier'].encode())
                    reply=pack_tlv({6:b'\x05' if bad_final else b'\x04'})
                else:raise AssertionError('No setup or application traffic permitted')
                event={'pairingData':{'_0':{'data':base64.b64encode(reply).decode()}}}
                data=json.dumps({'originatedBy':'device','sequenceNumber':len(self.states),'message':{'plain':{'_0':{'event':{'_0':event}}}}}).encode()
                self.raw=MAGIC+struct.pack('>H',len(data))+data
            def recv(self,n):v=self.raw[:min(n,6)];self.raw=self.raw[len(v):];return v
        c=Channel();report=perform(c,client)
        self.assertNotIn('real-local-test-id',json.dumps(report));self.assertNotIn('trusted-peer',json.dumps(report))
        self.assertFalse(report['native_session_verified']);self.assertFalse(report['enrollment_attempted'])
        return report,c.states

    def test_strict_reuse_exchange(self):
        r,states=self.exchange();self.assertTrue(r['pair_verify_completed']);self.assertTrue(r['peer_signature_verified'])
        self.assertEqual(states,[b'\x01',b'\x03'])

    def test_bad_peer_signature_never_sends_m3(self):
        r,states=self.exchange(corrupt=True);self.assertFalse(r['m3_sent']);self.assertFalse(r['pair_verify_completed'])
        self.assertEqual(states,[b'\x01'])

    def test_bad_m4_never_claims_acceptance(self):
        r,states=self.exchange(bad_final=True);self.assertTrue(r['m3_sent']);self.assertFalse(r['pair_verify_completed'])

    def test_wrong_binding_or_unverified_record_rejected(self):
        r,*_=self.record()
        with self.assertRaises(ValueError):validate(r,'another-device')
        r['peer_signature_verified']=False
        with self.assertRaises(ValueError):validate(r,'measured-binding')


if __name__=='__main__':unittest.main()
