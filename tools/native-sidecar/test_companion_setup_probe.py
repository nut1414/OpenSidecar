import unittest
from companion_setup_probe import setup_frame,setup_metadata,SetupEndpoint
from companion_auth import pack_tlv,unpack_tlv
from opack_inspect import decode
from ncm_tcp_probe import tcp_frame,SYN,ACK,RST


def response(error=None,retry_delay=None):
    fields={6:b'\x02',7:bytes([error])} if error is not None else {6:b'\x02',2:b's'*16,3:b'p'*384}
    if retry_delay is not None:fields[8]=retry_delay.to_bytes(4,'little')
    pd=pack_tlv(fields);body=b'\xe1\x43_pd\x92'+len(pd).to_bytes(2,'little')+pd
    return b'\x04'+len(body).to_bytes(3,'big')+body


class SetupTests(unittest.TestCase):
    def test_exact_source_supported_password_type_requests(self):
        for password_type in (1,3,9,10):
            with self.subTest(password_type=password_type):
                auth_type=8 if password_type==10 else None
                wire=setup_frame(password_type,auth_type=auth_type);message=decode(wire[4:])
                self.assertEqual(wire[0],3);self.assertEqual(message['_pwTy'],password_type);self.assertEqual(message['_x'],1)
                if auth_type is not None:self.assertEqual(message['_auTy'],auth_type)
                self.assertEqual(unpack_tlv(message['_pd']),{0:b'\x00',6:b'\x01'})
        self.assertEqual(decode(setup_frame(10,auth_type=8)[4:])['_pwTy'],10)
        with self.assertRaises(ValueError):setup_frame(11)
        with self.assertRaises(ValueError):setup_frame(10)
        self.assertEqual(decode(setup_frame()[4:])['_pwTy'],1)

    def test_exact_pairsetup_start_and_challenge(self):
        wire=setup_frame(3);message=decode(wire[4:])
        self.assertEqual(message['_pwTy'],3)
        self.assertEqual(unpack_tlv(message['_pd']),{0:b'\x00',6:b'\x01'})
        r=setup_metadata(response());self.assertTrue(r['setup_challenge_observed']);self.assertFalse(r['credentials_enrolled'])

    def test_session_paired_auth8_m1_is_explicit(self):
        message=decode(setup_frame(1,auth_type=8)[4:])
        self.assertEqual(message['_auTy'],8);self.assertEqual(message['_pwTy'],1);self.assertEqual(message['_x'],1)
        self.assertEqual(unpack_tlv(message['_pd']),{0:b'\x00',6:b'\x01'})
        with self.assertRaises(ValueError):setup_frame(1,auth_type=4)

    def test_native_sidecar_type10_auth8_pairsetup_fields(self):
        message=decode(setup_frame(10,auth_type=8)[4:])
        self.assertEqual(message['_auTy'],8)
        self.assertEqual(message['_pwTy'],10)
        self.assertEqual(message['_x'],1)

    def test_refusal_and_malformed_response(self):
        r=setup_metadata(response(2));self.assertEqual(r['pairing_error_code'],2);self.assertFalse(r['setup_challenge_observed'])
        for value in [b'\x06\0\0\x01\0',response()+b'x',b'\x04\xff\xff\xff']:
            with self.assertRaises(ValueError):setup_metadata(value)

    def test_standard_retry_delay_is_retained_for_backoff_diagnostics(self):
        r=setup_metadata(response(3,retry_delay=17))
        self.assertEqual(r['pairing_error_code'],3)
        self.assertTrue(r['retry_delay_present'])
        self.assertEqual(r['retry_delay_length'],4)
        self.assertEqual(r['retry_delay_seconds'],17)
        self.assertFalse(r['setup_challenge_observed'])

    def test_fragmented_response_then_reset_no_second_setup_write(self):
        ep=SetupEndpoint(peer='fe80::2',port=49164,source_port=49153,sequence=123,
                        mac=bytes.fromhex('020000000001'),address='fe80::1',cookie=b'x'*16)
        ep.phase='ready';ep.neighbor_verified=ep.echo_verified=True;ep.peer_mac=bytes.fromhex('020000000002')
        ep.frame_sent(ep.feed(b'',2)[0])
        frames=ep.feed(tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,99,124,SYN|ACK),3)
        for f in frames:ep.frame_sent(f)
        data=response()
        def reply(payload,seq):return tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,seq,124+len(ep.request),ACK|8,payload=payload)
        first=ep.feed(reply(data[:7],100),4);self.assertEqual([f[67] for f in first],[ACK])
        final=ep.feed(reply(data[7:],107),5);self.assertEqual([f[67] for f in final],[ACK,RST|ACK])
        for f in final:ep.frame_sent(f)
        self.assertTrue(ep.done);self.assertTrue(ep.reset_sent)
        r=ep.summary(5)['companion_setup_start'];self.assertTrue(r['pairsetup_m1_attempted'])
        self.assertFalse(r['enrollment_attempted']);self.assertFalse(r['pin_attempted']);self.assertFalse(r['credentials_enrolled'])


if __name__=='__main__':unittest.main()
