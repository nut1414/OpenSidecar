import json
import struct
import unittest
import queue
import ipaddress
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import ncm_ipv6_probe
from test_ipv6_link import MAC, HOST, PEER, COOKIE, na, fixture
from companion_m1_probe import M1Endpoint, m1_frame, response_metadata
from ncm_tcp_probe import tcp_frame, ACK, SYN, RST
from opack_inspect import decode
from companion_auth import unpack_tlv


def m2(error=None):
    tlv = b'\x06\x01\x02' + (b'\x07\x01' + bytes([error]) if error is not None else
                            b'\x03\x20' + b'p'*32 + b'\x05\x10' + b'e'*16)
    body = b'\xe1\x43_pd\x91' + bytes([len(tlv)]) + tlv
    return b'\x06' + len(body).to_bytes(3, 'big') + body


class M1Tests(unittest.TestCase):
    def endpoint(self):
        ep=M1Endpoint(peer='fe80::2',port=49164,source_port=49153,sequence=123,
                      mac=bytes.fromhex('020000000001'),address='fe80::1',cookie=b'x'*16)
        ep.phase='ready';ep.neighbor_verified=ep.echo_verified=True
        ep.peer_mac=bytes.fromhex('020000000002')
        syn=ep.feed(b'',2)[0];ep.frame_sent(syn)
        reply=tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,99,124,SYN|ACK)
        frames=ep.feed(reply,3)
        self.assertEqual([f[67] for f in frames],[ACK,ACK|8])
        self.assertFalse(ep.request_sent)
        for frame in frames:ep.frame_sent(frame)
        self.assertTrue(ep.request_sent);self.assertFalse(ep.done)
        return ep

    def reply(self, ep, payload, seq=100):
        return tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,
                         seq,124+len(ep.request),ACK|8,payload=payload)

    def test_public_m1_encoding(self):
        frame=m1_frame(b'p'*32)
        self.assertEqual(frame[0],5)
        self.assertEqual(int.from_bytes(frame[1:4],'big'),len(frame)-4)
        message=decode(frame[4:]);self.assertEqual(message['_auTy'],4);self.assertEqual(message['_x'],1)
        self.assertEqual(unpack_tlv(message['_pd']),{6:b'\x01',3:b'p'*32})
        with self.assertRaises(ValueError):m1_frame(b'x')

    def test_fragmented_challenge_and_actual_reset_write(self):
        ep=self.endpoint();data=m2()
        first=ep.feed(self.reply(ep,data[:3]),4)
        self.assertEqual([f[67] for f in first],[ACK]);self.assertIsNone(ep.observation)
        second=ep.feed(self.reply(ep,data[3:],103),5)
        self.assertEqual([f[67] for f in second],[ACK,RST|ACK]);self.assertFalse(ep.done)
        self.assertTrue(ep.observation['m2_challenge_observed'])
        self.assertFalse(ep.observation['authenticated'])
        for frame in second:ep.frame_sent(frame)
        self.assertTrue(ep.done);self.assertTrue(ep.reset_sent)
        report=json.dumps(ep.summary(5));self.assertNotIn('pppppp',report);self.assertNotIn('eeeeee',report)

    def test_refusal_metadata_and_invalid_frames(self):
        metadata=response_metadata(m2(error=2))
        self.assertEqual(metadata['pairing_error_code'],2)
        self.assertFalse(metadata['m2_challenge_observed'])
        for data in (b'\x06\xff\xff\xff',b'\x05\0\0\x01\0',m2()+b'x'):
            with self.assertRaises(ValueError):response_metadata(data)

    def test_duplicate_and_sequence_gap(self):
        ep=self.endpoint();data=m2()
        ep.feed(self.reply(ep,data[:8]),4)
        self.assertEqual(ep.feed(self.reply(ep,data[:8]),5),[])
        self.assertEqual(len(ep.buffer),8)
        ep.feed(self.reply(ep,data[8:],seq=109),6)
        self.assertEqual(ep.phase,'failed');self.assertFalse(ep.done)

    def test_fin_with_incomplete_response_acknowledges_and_resets(self):
        ep=self.endpoint()
        wire=tcp_frame(ep.peer_mac,ep.mac,ep.peer,ep.address,49164,49153,
                       100,124+len(ep.request),ACK|1,payload=b'\x06\0')
        frames=ep.feed(wire,4)
        self.assertEqual(ep.rx_next,103)
        self.assertEqual([f[67] for f in frames],[ACK,RST|ACK])
        for frame in frames:ep.frame_sent(frame)
        self.assertTrue(ep.done);self.assertIsNone(ep.observation)

    def test_concurrent_runner_observes_fragmented_m2_and_resets(self):
        incoming=queue.Queue()
        ep=M1Endpoint(peer=str(PEER),port=49164,source_port=49153,sequence=123,
                      mac=MAC,address=HOST,cookie=COOKIE)
        session=MagicMock();link=SimpleNamespace()
        def write(frames,timeout_ms):
            frame=frames[0]
            if frame[20]==58 and frame[54]==135 and ipaddress.IPv6Address(frame[62:78])==PEER:
                incoming.put(na())
            elif frame[20]==58 and frame[54]==128:
                incoming.put(fixture(PEER,HOST,b'\x81\0\0\0'+frame[58:],hop=64))
            elif frame[20]==6 and frame[67]==SYN:
                incoming.put(tcp_frame(ep.peer_mac,MAC,PEER,HOST,49164,49153,99,124,SYN|ACK))
            elif frame[20]==6 and frame[67]==ACK|8:
                reply=m2()
                for pos,part in ((0,reply[:2]),(2,reply[2:])):
                    incoming.put(tcp_frame(ep.peer_mac,MAC,PEER,HOST,49164,49153,
                                          100+pos,124+len(ep.request),ACK|8,payload=part))
        link.write=write
        link.read=lambda timeout:[SimpleNamespace(frames=[incoming.get(timeout=timeout/1000)])]
        with patch.object(ncm_ipv6_probe,'NcmLink',return_value=link):
            report=ncm_ipv6_probe.run(session,ep,seconds=3,initial_delay=0,stop_when=lambda endpoint:endpoint.done)
        self.assertTrue(ep.observation['m2_challenge_observed'])
        self.assertTrue(ep.reset_sent);self.assertEqual(report['writes_completed'],10)
        self.assertEqual(report['cleanup'],'deconfigured');self.assertNotIn('receive_error_type',report)

    def test_invalid_checksum_never_authenticates(self):
        ep=self.endpoint();frame=bytearray(self.reply(ep,m2()));frame[-1]^=1
        ep.feed(bytes(frame),4)
        self.assertEqual(ep.phase,'failed');self.assertIsNone(ep.observation)
        self.assertFalse(ep.reset_sent)


if __name__=='__main__':unittest.main()

