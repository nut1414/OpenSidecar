import unittest
import hashlib,json
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_auth import PairVerifyClient,unpack_tlv,pack_tlv,derive
from companion_verify_probe import VerifyEndpoint
from companion_verify_probe import main as probe_main
from credential_provider import validate
import test_rp_verify_probe as reference
from opack_inspect import decode
from ncm_tcp_probe import tcp_frame,SYN,ACK,RST


def frame(pd):
    body=b'\xe1\x43_pd\x91'+bytes([len(pd)])+pd
    return b'\x06'+len(body).to_bytes(3,'big')+body


class NativeVerifyTests(unittest.TestCase):
    def test_session_paired_profile_is_written_to_pairverify_request(self):
        local=ed25519.Ed25519PrivateKey.generate();peer=ed25519.Ed25519PrivateKey.generate()
        peer_public=peer.public_key().public_bytes_raw()
        client=PairVerifyClient(b'host',b'ipad',peer_public,local.sign,auth_type=8)
        ep=VerifyEndpoint(verifier=client,peer='fe80::2',port=49164,source_port=49153,
            sequence=123,mac=bytes.fromhex('020000000001'),address='fe80::1',cookie=b'x'*16)
        self.assertEqual(decode(ep.request[4:])['_auTy'],8)

    def exchange(self,corrupt=False,wrong_identity=False):
        record,host,peer,peer_id=reference.VerifyTests().record()
        record.update(protocol='companion',pairing_auth_type=8,peer_identity_category=13)
        if wrong_identity:
            import base64
            proof=unpack_tlv(base64.b64decode(record['peer_proof_tlv']));proof[1]=b'another-peer'
            record['peer_proof_tlv']=base64.b64encode(pack_tlv(proof)).decode()
        ep=VerifyEndpoint(verifier=validate(record,'measured-binding',protocol='companion'),peer='fe80::2',port=49164,
            source_port=49153,sequence=123,mac=bytes.fromhex('020000000001'),address='fe80::1',cookie=b'x'*16)
        ep.phase='ready';ep.neighbor_verified=ep.echo_verified=True;ep.peer_mac=bytes.fromhex('020000000002')
        syn=ep.feed(b'',2)[0];ep.frame_sent(syn)
        frames=ep.feed(tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,99,124,SYN|ACK),3)
        for f in frames:ep.frame_sent(f)
        m1=unpack_tlv(decode(ep.request[4:])['_pd']);server=X25519PrivateKey.generate();pub=server.public_key().public_bytes_raw()
        cipher=ChaCha20Poly1305(derive(server.exchange(X25519PublicKey.from_public_bytes(m1[3])),'Pair-Verify-Encrypt-Salt','Pair-Verify-Encrypt-Info'))
        sig=peer.sign(pub+peer_id+m1[3])
        if corrupt:sig=sig[:-1]+bytes([sig[-1]^1])
        m2=frame(pack_tlv({6:b'\x02',3:pub,5:cipher.encrypt(b'\0'*4+b'PV-Msg02',pack_tlv({1:peer_id,10:sig}),None)}))
        def reply(data,seq):return tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,seq,124+ep.sent_bytes,ACK|8,payload=data)
        ep.feed(reply(m2[:3],100),4)
        frames=ep.feed(reply(m2[3:],103),5)
        if corrupt or wrong_identity:
            self.assertEqual([f[67] for f in frames],[ACK,RST|ACK]);self.assertFalse(ep.m3_sent)
            for f in frames:ep.frame_sent(f)
            return ep
        self.assertEqual([f[67] for f in frames],[ACK,ACK|8]);m3=frames[1][74:]
        self.assertEqual(int.from_bytes(frames[1][58:62],'big'),124+len(ep.request))
        message=decode(m3[4:]);self.assertEqual(message['_x'],2)
        proof=unpack_tlv(cipher.decrypt(b'\0'*4+b'PV-Msg03',unpack_tlv(message['_pd'])[5],None))
        host.public_key().verify(proof[10],m1[3]+record['host_identifier'].encode()+pub)
        for f in frames:ep.frame_sent(f)
        self.assertTrue(ep.m3_sent)
        m4=frame(pack_tlv({6:b'\x04'}));frames=ep.feed(reply(m4,100+len(m2)),6)
        self.assertEqual([f[67] for f in frames],[ACK,RST|ACK])
        for f in frames:ep.frame_sent(f)
        return ep

    def test_full_pair_verify_with_fragmented_m2_and_correct_tcp_sequence(self):
        ep=self.exchange();self.assertTrue(ep.completed);self.assertTrue(ep.done)
        self.assertTrue(ep.peer_verified);self.assertTrue(ep.reset_sent)
        report=ep.summary(6);self.assertTrue(report['tcp']['service_authenticated'])
        self.assertFalse(report['companion_pair_verify']['native_session_verified'])

    def test_remote_profile_rejected_before_verifier_or_transport_is_started(self):
        local=ed25519.Ed25519PrivateKey.generate();peer=ed25519.Ed25519PrivateKey.generate()
        verifier=PairVerifyClient(b'host',b'peer',peer.public_key().public_bytes_raw(),local.sign,auth_type=4)
        with self.assertRaisesRegex(ValueError,'SessionPaired Companion'):
            VerifyEndpoint(verifier=verifier,peer='fe80::2',port=49164)
        self.assertEqual(verifier.state,'new')

    def test_missing_enrollment_never_opens_usb(self):
        instance='synthetic USB instance'
        target={'instance_hash':hashlib.sha256(instance.encode()).hexdigest(),'usb_binding':'b'*64}
        snapshot={'InstanceId':instance}
        with patch('sys.argv',['companion_verify_probe.py','--prepare','--peer','fe80::2','--port','49164']), \
                patch('pathlib.Path.read_text',side_effect=[json.dumps(target),json.dumps(snapshot)]), \
                patch('companion_verify_probe.load_for_companion',side_effect=ValueError('Companion enrollment required')), \
                patch('companion_verify_probe.UsbSession') as usb, \
                patch('builtins.print') as output:
            self.assertEqual(probe_main(),1)
            usb.assert_not_called()
            report=json.loads(output.call_args.args[0])
            self.assertFalse(report['native_session_verified'])
            self.assertEqual(report['error_type'],'ValueError')

    def test_invalid_signature_never_writes_m3(self):
        ep=self.exchange(corrupt=True);self.assertFalse(ep.completed);self.assertFalse(ep.peer_verified)
        self.assertEqual(ep.verifier.failure_stage,'peer_signature')
        self.assertIs(ep.verifier.diagnostic_peer_key_match,False)

    def test_wrong_identity_is_distinct_and_never_sends_m3(self):
        ep=self.exchange(wrong_identity=True)
        self.assertFalse(ep.m3_sent);self.assertFalse(ep.completed)
        self.assertEqual(ep.verifier.failure_stage,'peer_identifier')
        self.assertIs(ep.verifier.diagnostic_peer_key_match,True)

    def test_distinct_identity_and_invalid_key_both_diagnosed_without_m3(self):
        ep=self.exchange(wrong_identity=True,corrupt=True)
        self.assertEqual(ep.verifier.failure_stage,'peer_identifier')
        self.assertIs(ep.verifier.diagnostic_peer_key_match,False)
        self.assertFalse(ep.m3_sent);self.assertFalse(ep.completed)


if __name__=='__main__':unittest.main()
