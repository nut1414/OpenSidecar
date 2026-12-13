import base64,json,time,unittest,tempfile,uuid
try:
    import srptools  # noqa: F401
except ModuleNotFoundError:
    raise unittest.SkipTest('srptools is optional; install it to run the Companion pairing tests')
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_pairing_probe import PairingEndpoint,wire
from companion_auth import pack_tlv,unpack_tlv,derive
from credential_provider import validate as validate_companion_result
from opack_inspect import decode
from ncm_tcp_probe import tcp_frame,SYN,ACK,RST
import test_rp_srp_proof as reference


class Input:
    input_kind='operator_pin'
    def __init__(self,pin=None):self.pin=pin;self.phases=[]
    def poll(self):v=self.pin;self.pin=None;return v
    def update(self,p):self.phases.append(p)
class Store:
    def __init__(self):self.saved=[]
    def save(self,r,p):self.saved.append((dict(r),p))


class CoordinatedSetupTests(unittest.TestCase):
    def start(self,pin=None,self_info_macs=None,auth_type=None):
        channel=Input(pin);store=Store()
        ep=PairingEndpoint(input_channel=channel,store=store,peer='fe80::2',port=49164,
            source_port=49153,sequence=123,mac=bytes.fromhex('020000000001'),address='fe80::1',cookie=b'x'*16,
            self_info_macs=self_info_macs,auth_type=auth_type)
        ep.phase='ready';ep.neighbor_verified=ep.echo_verified=True;ep.peer_mac=bytes.fromhex('020000000002')
        ep.frame_sent(ep.feed(b'',2)[0])
        for f in ep.feed(tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,99,124,SYN|ACK),3):ep.frame_sent(f)
        self.seq=100
        def receive(fields):
            data=wire(fields,1)
            def reply(payload,seq):return tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,seq,124+ep.sent_bytes,ACK|8,payload=payload)
            first=ep.feed(reply(data[:7],self.seq),4)
            for f in first:ep.frame_sent(f)
            actions=ep.feed(reply(data[7:],self.seq+7),5);self.seq+=len(data)
            for f in actions:ep.frame_sent(f)
            return actions
        salt=b's'*16;public,verify=reference.server(salt,123456789)
        actions=receive({6:b'\x02',2:salt,3:public})
        self.assertEqual([f[67] for f in actions],[ACK]);self.assertFalse(ep.done)
        return ep,channel,store,receive,verify
    def test_session_paired_pairsetup_auth_profile_is_serialized_only_when_selected(self):
        ordinary=decode(wire({6:b'\x01',0:b'\x00'},1)[4:])
        session=decode(wire({6:b'\x01',0:b'\x00'},1,auth_type=8)[4:])
        self.assertNotIn('_auTy',ordinary)
        self.assertEqual(session['_auTy'],8)
        self.assertEqual(session['_pwTy'],1)
    def test_waiting_pin_keepalive_no_application_retry_and_expiry(self):
        ep,channel,store,receive,verify=self.start()
        actions=ep.tick(ep.last_keepalive+9)
        self.assertEqual(len(actions),1);self.assertEqual(actions[0][67],ACK)
        self.assertEqual(len(actions[0]),74);self.assertEqual(int.from_bytes(actions[0][58:62],'big'),ep.expected_ack()-1)
        self.assertFalse(ep.pin_attempted);self.assertEqual(store.saved,[])
        actions=ep.tick(ep.wait_deadline+1)
        for f in actions:ep.frame_sent(f)
        self.assertTrue(ep.done);self.assertEqual(ep.auth_phase,'pin_wait_expired')
    def test_peer_fin_while_waiting_is_recorded_and_never_sends_proof(self):
        ep,channel,store,receive,verify=self.start()
        frame=tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,self.seq,124+ep.sent_bytes,ACK|1)
        actions=ep.feed(frame,6)
        for f in actions:ep.frame_sent(f)
        self.assertTrue(ep.done);self.assertTrue(ep.peer_closed_during_pin_wait)
        self.assertEqual(ep.auth_phase,'peer_closed_waiting_pin');self.assertFalse(ep.pin_attempted)
        self.assertEqual(store.saved,[]);self.assertEqual(ep.tick(7),[])
        self.assertTrue(ep.summary(7)['companion_coordinated_setup']['challenge_observed'])

    def test_m5_usb_write_is_not_reported_as_peer_ack(self):
        ep,channel,store,receive,verify=self.start('000000',{'mac':bytes.fromhex('020000000003')})
        actions=ep.tick(time.monotonic())
        for frame in actions:ep.frame_sent(frame)
        receive({6:b'\x04',4:verify(unpack_tlv(decode(actions[0][78:])['_pd']))})
        m5=ep.summary(6)['companion_coordinated_setup']
        self.assertTrue(m5['credential_attempted']);self.assertTrue(m5['pin_attempted'])
        self.assertEqual(m5['credential_input_kind'],'operator_pin')
        self.assertTrue(m5['m5_usb_out_write_completed'])
        self.assertFalse(m5['m5_tcp_acknowledged'])
        acknowledged_before_m5=ep.peer_acknowledged_bytes
        self.assertLess(acknowledged_before_m5,ep.sent_bytes)

        partial_ack=tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,
                              self.seq,ep.expected_ack()-1,ACK)
        self.assertEqual(ep.feed(partial_ack,7),[])
        self.assertFalse(ep.m5_peer_acknowledged)
        self.assertEqual(ep.peer_acknowledged_bytes,ep.sent_bytes-1)

        ack=tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,
                      self.seq,ep.expected_ack(),ACK)
        self.assertEqual(ep.feed(ack,7),[])
        m5=ep.summary(7)['companion_coordinated_setup']
        self.assertTrue(m5['m5_tcp_acknowledged'])
        self.assertEqual(ep.peer_acknowledged_bytes,ep.sent_bytes)
        self.assertGreater(ep.peer_acknowledged_bytes,acknowledged_before_m5)

    def test_full_proof_enrollment_peer_signature_and_tcp_sequences(self):
        identity={'mac':bytes.fromhex('020000000003'),'wifiMAC':bytes.fromhex('020000000004')}
        ep,channel,store,receive,verify=self.start('000000',identity)
        actions=ep.tick(time.monotonic());self.assertEqual([f[67] for f in actions],[ACK|8])
        message=decode(actions[0][78:]);self.assertEqual(message['_x'],2)
        fields=unpack_tlv(message['_pd']);proof=verify(fields)
        for f in actions:ep.frame_sent(f)
        secret=bytes.fromhex(ep.srp.session.key.decode() if isinstance(ep.srp.session.key,bytes) else ep.srp.session.key)
        actions=receive({6:b'\x04',4:proof});self.assertEqual([f[67] for f in actions],[ACK,ACK|8])
        message=decode(actions[1][78:]);self.assertEqual(message['_x'],3)
        outer=unpack_tlv(message['_pd'])
        expected_self_info={'name':__import__('platform').node(),**identity}
        self.assertEqual(decode(outer[11]),expected_self_info)
        cipher=ChaCha20Poly1305(derive(secret,'Pair-Setup-Encrypt-Salt','Pair-Setup-Encrypt-Info'))
        host=unpack_tlv(cipher.decrypt(b'\0'*4+b'PS-Msg05',outer[5],None))
        info=decode(host[17]);self.assertEqual(info,expected_self_info)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(host[3]).verify(host[10],derive(secret,'Pair-Setup-Controller-Sign-Salt','Pair-Setup-Controller-Sign-Info')+host[1]+host[3])
        peer=Ed25519PrivateKey.generate();identity=b'companion-peer';public=peer.public_key().public_bytes_raw()
        sig=peer.sign(derive(secret,'Pair-Setup-Accessory-Sign-Salt','Pair-Setup-Accessory-Sign-Info')+identity+public)
        data=cipher.encrypt(b'\0'*4+b'PS-Msg06',pack_tlv({1:identity,3:public,10:sig}),None)
        receive({6:b'\x06',5:data})
        self.assertTrue(ep.completed);self.assertTrue(ep.done);self.assertIsNone(ep.srp.session)
        self.assertEqual([phase for r,phase in store.saved],['pending','result'])
        completed=ep.summary(6)['companion_coordinated_setup']
        self.assertFalse(completed['native_session_verified'])
        self.assertTrue(completed['m5_tcp_acknowledged'])

    def test_verified_m6_result_completes_fresh_companion_pair_verify(self):
        ep,channel,store,receive,verify=self.start('000000',{'mac':bytes.fromhex('020000000003')},auth_type=8)
        self.assertEqual(decode(ep.request[4:])['_auTy'],8)
        actions=ep.tick(time.monotonic())
        request=decode(actions[0][78:])
        for frame in actions:ep.frame_sent(frame)
        receive({6:b'\x04',4:verify(unpack_tlv(request['_pd']))})

        secret=bytes.fromhex(ep.srp.session.key.decode() if isinstance(ep.srp.session.key,bytes) else ep.srp.session.key)
        peer=Ed25519PrivateKey.generate();peer_id=b'companion-peer'
        peer_public=peer.public_key().public_bytes_raw()
        peer_signature=peer.sign(derive(secret,'Pair-Setup-Accessory-Sign-Salt','Pair-Setup-Accessory-Sign-Info')+peer_id+peer_public)
        encrypted=ChaCha20Poly1305(derive(secret,'Pair-Setup-Encrypt-Salt','Pair-Setup-Encrypt-Info')).encrypt(
            b'\0'*4+b'PS-Msg06',pack_tlv({1:peer_id,3:peer_public,10:peer_signature}),None)
        receive({6:b'\x06',5:encrypted})
        self.assertTrue(ep.completed)

        result={'version':1,'phase':'result','usb_binding':'a'*64,**store.saved[-1][0]}
        self.assertEqual(result['pairing_auth_type'],8)
        self.assertEqual(result['peer_identity_category'],13)
        client=validate_companion_result(result,'a'*64,protocol='companion')
        m1=client.start();self.assertEqual(m1['_auTy'],8);client_public=unpack_tlv(m1['_pd'])[3]
        server_ephemeral=X25519PrivateKey.generate()
        server_public=server_ephemeral.public_key().public_bytes_raw()
        pair_secret=server_ephemeral.exchange(X25519PublicKey.from_public_bytes(client_public))
        pair_cipher=ChaCha20Poly1305(derive(pair_secret,'Pair-Verify-Encrypt-Salt','Pair-Verify-Encrypt-Info'))
        signature=peer.sign(server_public+peer_id+client_public)
        m2_ciphertext=pair_cipher.encrypt(b'\0'*4+b'PV-Msg02',pack_tlv({1:peer_id,10:signature}),None)
        m3=client.receive_m2({'_pd':pack_tlv({6:b'\x02',3:server_public,5:m2_ciphertext})})
        m3_fields=unpack_tlv(m3['_pd'])
        m3_proof=unpack_tlv(pair_cipher.decrypt(b'\0'*4+b'PV-Msg03',m3_fields[5],None))
        host_public=base64.b64decode(result['host_public_key'],validate=True)
        Ed25519PublicKey.from_public_bytes(host_public).verify(
            m3_proof[10],client_public+result['host_identifier'].encode()+server_public)
        outgoing,incoming=client.finish({'_pd':pack_tlv({6:b'\x04'})})
        self.assertEqual(client.state,'companion_verified')
        self.assertNotEqual(outgoing,incoming)

    def test_ordinary_pairsetup_m6_is_not_promoted_to_pairverify_trust(self):
        ep,channel,store,receive,verify=self.start('000000')
        actions=ep.tick(time.monotonic())
        request=decode(actions[0][78:])
        for frame in actions:ep.frame_sent(frame)
        receive({6:b'\x04',4:verify(unpack_tlv(request['_pd']))})
        secret=bytes.fromhex(ep.srp.session.key.decode() if isinstance(ep.srp.session.key,bytes) else ep.srp.session.key)
        peer=Ed25519PrivateKey.generate();peer_id=b'companion-peer'
        public=peer.public_key().public_bytes_raw()
        signature=peer.sign(derive(secret,'Pair-Setup-Accessory-Sign-Salt','Pair-Setup-Accessory-Sign-Info')+peer_id+public)
        encrypted=ChaCha20Poly1305(derive(secret,'Pair-Setup-Encrypt-Salt','Pair-Setup-Encrypt-Info')).encrypt(
            b'\0'*4+b'PS-Msg06',pack_tlv({1:peer_id,3:public,10:signature}),None)
        receive({6:b'\x06',5:encrypted})
        record={'version':1,'phase':'result','usb_binding':'a'*64,**store.saved[-1][0]}
        with self.assertRaisesRegex(ValueError,'Session-paired Companion identity required'):
            validate_companion_result(record,'a'*64,protocol='companion')

    def test_resume_reuses_pending_identity_without_second_pending_save(self):
        key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes_raw()
        record={'protocol':'companion','host_identifier':'resume-host',
                'host_private_key':base64.b64encode(key.private_bytes_raw()).decode(),
                'host_public_key':base64.b64encode(public).decode()}
        channel=Input('000000');store=Store()
        ep=PairingEndpoint(input_channel=channel,store=store,resume_record=record,
            peer='fe80::2',port=49164,source_port=49153,sequence=123,
            mac=bytes.fromhex('020000000001'),address='fe80::1',cookie=b'x'*16)
        self.assertTrue(ep.resumed_pending);self.assertEqual(store.saved,[])
    def test_bad_server_proof_never_registers(self):
        ep,channel,store,receive,verify=self.start('000000')
        for f in ep.tick(time.monotonic()):ep.frame_sent(f)
        receive({6:b'\x04',4:b'X'*64})
        self.assertFalse(ep.completed);self.assertTrue(ep.done);self.assertEqual(store.saved,[])
        self.assertFalse(ep.proof_verified)
    def test_m6_envelope_refusal_is_reported_without_copying_peer_text(self):
        ep,channel,store,receive,verify=self.start('000000')
        actions=ep.tick(time.monotonic())
        request=decode(actions[0][78:])
        for frame in actions:ep.frame_sent(frame)
        receive({6:b'\x04',4:verify(unpack_tlv(request['_pd']))})
        self.assertEqual(ep.auth_phase,'waiting_m6')
        # A bounded synthetic OPACK envelope error with a pairing state payload.
        peer_text=b'Pairing not allowed'
        body=(b'\xe3\x43_ec\x31\x34\x12\x43_em'+bytes([0x40+len(peer_text)])+peer_text+
              b'\x43_pd\x73\x06\x01\x00')
        ep.buffer=bytearray(b'\x04'+len(body).to_bytes(3,'big')+body)
        ep.observation=ep.parse_response(bytes(ep.buffer))
        ep.response_actions(False,4096)
        report=ep.summary(10)['companion_coordinated_setup']
        self.assertEqual(report['peer_error_stage'],'waiting_m6')
        self.assertEqual(report['peer_envelope_error_code'],0x1234)
        self.assertEqual(report['error_type'],'PeerErrorResponse')
        self.assertTrue(report['m5_usb_out_write_completed'])
        self.assertFalse(report['m5_tcp_acknowledged'])
        self.assertFalse(report['native_session_verified'])
        self.assertNotIn(peer_text.decode(),str(report))
        self.assertEqual([phase for _,phase in store.saved],['pending'])
    def test_m6_pairing_tlv_error_is_reported_by_the_real_parser(self):
        ep,channel,store,receive,verify=self.start('000000')
        actions=ep.tick(time.monotonic())
        request=decode(actions[0][78:])
        for frame in actions:ep.frame_sent(frame)
        receive({6:b'\x04',4:verify(unpack_tlv(request['_pd']))})
        tlv=pack_tlv({6:b'\x00',7:b'\x02'})
        body=b'\xe1\x43_pd'+bytes([0x70+len(tlv)])+tlv
        ep.buffer=bytearray(b'\x04'+len(body).to_bytes(3,'big')+body)
        ep.observation=ep.parse_response(bytes(ep.buffer))
        self.assertFalse(ep.observation['envelope_error_present'])
        self.assertTrue(ep.observation['pairing_error_present'])
        ep.response_actions(False,4096)
        report=ep.summary(10)['companion_coordinated_setup']
        self.assertEqual(report['peer_error_stage'],'waiting_m6')
        self.assertIsNone(report['peer_envelope_error_code'])
        self.assertTrue(report['peer_pairing_error_present'])
        self.assertEqual(report['peer_pairing_error_code'],2)
        self.assertEqual(report['error_type'],'PeerErrorResponse')
        self.assertFalse(report['credentials_enrolled'])
        self.assertFalse(report['native_session_verified'])
        self.assertEqual([phase for _,phase in store.saved],['pending'])
    def test_pin_channel_rejects_cross_session_and_consumes_input_once(self):
        from companion_pairing_probe import PinInput
        with tempfile.TemporaryDirectory() as root:
            token=uuid.uuid4().hex;channel=PinInput(root,token)
            with patch('companion_pairing_probe.dpapi',side_effect=lambda raw,**kw:raw):
                channel.path.write_bytes(json.dumps({'session':uuid.uuid4().hex,'pin':'123456'}).encode())
                with self.assertRaises(ValueError):channel.poll()
                self.assertFalse(channel.path.exists())
                channel.path.write_bytes(json.dumps({'session':token,'pin':'123456'}).encode())
                self.assertEqual(channel.poll(),'123456');self.assertIsNone(channel.poll())
                channel.path.write_bytes(json.dumps({'session':token,'cancel':True}).encode())
                with self.assertRaises(ValueError):channel.poll()
                self.assertFalse(channel.path.exists())

    def test_explicit_nondefault_pin_is_used(self):
        from rp_srp_proof import SrpProof
        salt=b's'*16;public,verify=reference.server(salt,123456789)
        client=SrpProof(password='123456');fields=client.start(salt,public)
        with self.assertRaises(AssertionError):verify(fields)
        client.discard()

if __name__=='__main__':unittest.main()
