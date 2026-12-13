import json
import unittest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_m1_probe import M2Inspector
from companion_auth import unpack_tlv
from opack_inspect import decode


class M2CryptoTests(unittest.TestCase):
    def response(self, inspector, *, corrupt=False, shape=False):
        request=inspector.start(); public=unpack_tlv(decode(request[4:])['_pd'])[3]
        server=X25519PrivateKey.generate()
        secret=server.exchange(X25519PublicKey.from_public_bytes(public))
        key=HKDF(algorithm=hashes.SHA512(),length=32,salt=b'Pair-Verify-Encrypt-Salt',info=b'Pair-Verify-Encrypt-Info').derive(secret)
        identifier=b'private-peer-identity'
        proof=bytes([1,len(identifier)])+identifier+bytes([10,64])+b's'*64
        if shape: proof=b'\x01\x01x'
        encrypted=ChaCha20Poly1305(key).encrypt(b'\0'*4+b'PV-Msg02',proof,None)
        if corrupt: encrypted=encrypted[:-1]+bytes([encrypted[-1]^1])
        fields=b'\x06\x01\x02\x03\x20'+server.public_key().public_bytes_raw()+bytes([5,len(encrypted)])+encrypted
        body=b'\xe1\x43_pd\x91'+bytes([len(fields)])+fields
        return b'\x06'+len(body).to_bytes(3,'big')+body

    def test_aead_proof_shape_and_no_trust_claim(self):
        inspector=M2Inspector();result=inspector.inspect(self.response(inspector))
        self.assertTrue(result['aead_verified']);self.assertTrue(result['proof_shape_valid'])
        self.assertFalse(result['peer_identity_trusted']);self.assertFalse(result['peer_signature_verified'])
        self.assertIsNone(inspector._key)
        self.assertNotIn('private-peer-identity',json.dumps(result));self.assertNotIn('ssssss',json.dumps(result))

    def test_corrupt_tag_single_use_and_key_discard(self):
        inspector=M2Inspector();data=self.response(inspector,corrupt=True)
        result=inspector.inspect(data)
        self.assertFalse(result['aead_verified']);self.assertEqual(result['failure_type'],'InvalidTag')
        self.assertIsNone(inspector._key)
        self.assertFalse(inspector.inspect(data)['aead_verified'])
        with self.assertRaises(ValueError):inspector.start()

    def test_valid_aead_invalid_identity_shape(self):
        inspector=M2Inspector();result=inspector.inspect(self.response(inspector,shape=True))
        self.assertTrue(result['aead_verified']);self.assertFalse(result['proof_shape_valid'])
        self.assertFalse(result['authenticated'])

    def test_inspection_before_start_and_explicit_discard(self):
        inspector=M2Inspector();self.assertFalse(inspector.inspect(b'')['aead_verified'])
        self.assertIsNone(inspector._key)
        inspector=M2Inspector();inspector.start();inspector.discard()
        self.assertFalse(inspector.inspect(b'')['aead_verified'])


if __name__=='__main__':unittest.main()
