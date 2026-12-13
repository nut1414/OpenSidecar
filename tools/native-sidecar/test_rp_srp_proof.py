import hashlib
import json
import sys
import unittest
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]/'artifacts/auth-session/probe-dependencies'))
try:
    from srptools.constants import PRIME_3072
except ModuleNotFoundError:
    raise unittest.SkipTest('srptools is optional; install it to run the RemotePairing SRP tests')
from rp_srp_proof import SrpProof

N=int(PRIME_3072,16);G=5

def integer(v):return v.to_bytes(max(1,(v.bit_length()+7)//8),'big')
def h(*parts):return hashlib.sha512(b''.join(parts)).digest()


def server(salt,b,password='000000'):
    x=int.from_bytes(h(salt,h(('Pair-Setup:'+password).encode('ascii'))),'big');v=pow(G,x,N)
    k=int.from_bytes(h(integer(N),G.to_bytes(384,'big')),'big')
    B=(k*v+pow(G,b,N))%N
    def verify(fields):
        A=int.from_bytes(fields[3],'big');u=int.from_bytes(h(A.to_bytes(384,'big'),B.to_bytes(384,'big')),'big')
        S=pow((A*pow(v,u,N))%N,b,N);key=h(integer(S))
        xor=int.from_bytes(h(integer(N)),'big')^int.from_bytes(h(integer(G)),'big')
        M=h(integer(xor),h(b'Pair-Setup'),salt,integer(A),integer(B),key)
        if fields[4]!=M:raise AssertionError('Independent server rejected client proof')
        return h(integer(A),M,key)
    return B.to_bytes(384,'big'),verify


class SrpTests(unittest.TestCase):
    def test_profile10_uses_uuidstring_password_and_matches_cpp_vector(self):
        password='550E8400-E29B-41D4-A716-446655440000'
        salt=bytes(range(0x20,0x30))
        public=bytes.fromhex('a141b7499149e0374b485cab4cb3a693232cff64de5a07004147025ccda17fe0c35b64e9b9c8b96c4e9bb93646e839963b54c63ff28075e6f89d639b0bfa76c20f7d5bb050e9fca1117813953c1a0d3c5f4c4b8c96e3aa8360427b36819d30a0740da8549ce812f03e8aa98204f4b2462345bb6250052cef3db4b5485df27bb4a599e6c37c251767c1fe4637a9749cef0df2e8602d0118c2532388e8b3c33b0103e355e07b6fdc19c0e3fcc5d848ee54f1bde7399fa5421da1159d679eb0eaff36d97e36311b65f7f0c3485964307f1909b4a342a30a11eaa7a07f08367d9dd03ce2f74695a6a578b1c46a407b5352cc3963da6a2efd0b425e473468c94b23f7a3a9c3083fcea07ab8e9a08d9568764d966fd4c6fe8b9693b85b7e5ac5d83b7aa47b541ffe8c76c4158ad57571199c9ac7f563d66cd2fdc583acadfc4cfa2b648a8360c714db8edff7949fd87c921d2e3bb1f245d96bd9138eb1211915648b96933342503610f8014264e44622fa9620ffbcb02c246db439f047bd9921b7a1f7')
        client=SrpProof(private=bytes(range(1,33)),password=password,password_kind='pairing_uuid')
        fields=client.start(salt,public)
        self.assertEqual(hashlib.sha256(fields[3]).hexdigest(),'7f03c7c69567e4cfd421ffecf9e7eacfb0ba31682b66736d3eb58133c8b76ece')
        self.assertEqual(hashlib.sha256(fields[4]).hexdigest(),'8ce2620e4eb398520b62f52cfe550d17eb0ed34f84b3f5708e2f4ce473c4d4c0')
        server_public,verify=server(salt,123456789,password)
        client=SrpProof(private=bytes([7])*32,password=password,password_kind='pairing_uuid')
        proof_fields=client.start(salt,server_public)
        self.assertTrue(client.verify(verify(proof_fields)))
        with self.assertRaises(ValueError):SrpProof(password='731942',password_kind='pairing_uuid')
        with self.assertRaises(ValueError):SrpProof(password=password,password_kind='numeric_pin')

    def test_independent_server_acceptance_and_bad_proof(self):
        for i in range(3):
            salt=bytes([i+1])*16;public,verify=server(salt,123456789+i)
            client=SrpProof(private=bytes([i+5])*32);fields=client.start(salt,public)
            self.assertEqual(len(fields[3]),384);self.assertEqual(len(fields[4]),64)
            proof=verify(fields);self.assertTrue(client.verify(proof));self.assertEqual(client.state,'verified')
            client.discard();self.assertIsNone(client.session)
            client=SrpProof();fields=client.start(salt,public);proof=verify(fields)
            with self.assertRaises(ValueError):client.verify(bytes([proof[0]^1])+proof[1:])
            self.assertIsNone(client.session)

    def test_actual_exchange_code_sends_only_one_proof_and_redacts(self):
        import base64,struct
        from companion_auth import pack_tlv,unpack_tlv
        from rp_srp_proof import perform
        from rp_handshake_probe import MAGIC
        salt=b'z'*16;public,verify=server(salt,987654321)
        challenge={'pairingData':{'_0':{'data':base64.b64encode(pack_tlv({6:b'\x02',2:salt,3:public})).decode()}}}
        class Channel:
            def __init__(self):self.sent=[];self.raw=b''
            def sendall(self,data):
                self.sent.append(data)
                message=json.loads(data[11:])
                value=message['message']['plain']['_0']['event']['_0']['pairingData']['_0']
                fields=unpack_tlv(base64.b64decode(value['data']))
                if fields[6]!=b'\x03':raise AssertionError('Must stop before credential registration')
                proof=verify(fields)
                event={'pairingData':{'_0':{'data':base64.b64encode(pack_tlv({6:b'\x04',4:proof})).decode()}}}
                body=json.dumps({'originatedBy':'device','sequenceNumber':2,'message':{'plain':{'_0':{'event':{'_0':event}}}}}).encode()
                self.raw=MAGIC+struct.pack('>H',len(body))+body
            def recv(self,n):
                v=self.raw[:min(n,5)];self.raw=self.raw[len(v):];return v
        channel=Channel();r=perform(channel,challenge)
        self.assertTrue(r['srp_server_proof_verified']);self.assertFalse(r['credentials_enrolled'])
        self.assertFalse(r['native_session_verified']);self.assertEqual(len(channel.sent),1)
        self.assertNotIn('zzzz',json.dumps(r));self.assertNotIn('key',r)

    def test_bad_challenge_and_order(self):
        for salt,public in [(b's',b'p'*384),(b's'*16,b'\0'*384),(b's'*16,(N+1).to_bytes(384,'big'))]:
            client=SrpProof()
            with self.assertRaises(Exception):client.start(salt,public)
            self.assertIsNone(client.session)
        client=SrpProof()
        with self.assertRaises(ValueError):client.verify(b'p'*64)
        self.assertIsNone(client.session)


if __name__=='__main__':unittest.main()
