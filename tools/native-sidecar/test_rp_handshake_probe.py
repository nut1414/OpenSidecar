import json
import struct
import unittest
from rp_handshake_probe import frame,metadata,observe,MAGIC


def response():
    return {'originatedBy':'device','sequenceNumber':1,'message':{'plain':{'_0':{'response':{'_1':{
        'handshake':{'_0':{'wireProtocolVersion':19,'allowsIncomingTunnelConnections':False,
         'peerDeviceInfo':{'identifier':'private-device-identity','secret':'never-print'}}}}}}}}}


class Channel:
    def __init__(self, raw):self.raw=raw;self.sent=[]
    def sendall(self,data):self.sent.append(data)
    def recv(self,n):
        chunk=self.raw[:min(n,3)];self.raw=self.raw[len(chunk):];return chunk


class HandshakeTests(unittest.TestCase):
    def test_public_request_and_fragmented_reply_redaction(self):
        body=json.dumps(response()).encode();channel=Channel(MAGIC+struct.pack('>H',len(body))+body)
        report=observe(channel)
        self.assertTrue(report['handshake_observed']);self.assertFalse(report['peer_identity_trusted'])
        self.assertNotIn('private-device',json.dumps(report));self.assertNotIn('never-print',json.dumps(report))
        self.assertEqual(len(channel.sent),1)
        request=json.loads(channel.sent[0][len(MAGIC)+2:])
        self.assertEqual(request['message']['plain']['_0']['request']['_0']['handshake']['_0'],
                         {'hostOptions':{'attemptPairVerify':True},'wireProtocolVersion':19})
        self.assertNotIn('setupManualPairing',json.dumps(request))

    def test_bad_magic_and_oversized_reply(self):
        for raw in [b'BadMagic!'+b'\x00\x01x',MAGIC+struct.pack('>H',20000)]:
            with self.assertRaises(ValueError):observe(Channel(raw))

    def test_wrong_origin_sequence_or_shape(self):
        for key,value in [('originatedBy','host'),('sequenceNumber',True),('message',{})]:
            data=response();data[key]=value
            with self.assertRaises(ValueError):metadata(json.dumps(data))

    def test_duplicate_and_nonfinite_json(self):
        for data in ['{"originatedBy":"device","originatedBy":"device"}', '{"sequenceNumber":NaN}']:
            with self.assertRaises(ValueError):metadata(data)


if __name__=='__main__':unittest.main()
