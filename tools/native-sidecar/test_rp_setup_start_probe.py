import base64
import json
import struct
import unittest
from companion_auth import pack_tlv
from rp_setup_start_probe import request,observe,challenge,MAGIC


def wire(event):
    data=json.dumps({'originatedBy':'device','sequenceNumber':1,'message':{'plain':{'_0':{'event':{'_0':event}}}}}).encode()
    return MAGIC+struct.pack('>H',len(data))+data


def event(fields):return {'pairingData':{'_0':{'data':base64.b64encode(pack_tlv(fields)).decode()}}}


class Channel:
    def __init__(self,data):self.data=data;self.sent=[]
    def sendall(self,data):self.sent.append(data)
    def recv(self,n):
        if not self.data:raise TimeoutError('wait')
        value=self.data[:min(n,7)];self.data=self.data[len(value):];return value


class SetupTests(unittest.TestCase):
    def test_challenge_after_consent_is_not_enrollment(self):
        c=Channel(wire({'awaitingUserConsent':{}})+wire(event({6:b'\x02',2:b's'*16,3:b'p'*384})))
        r=observe(c);self.assertTrue(r['setup_challenge_observed']);self.assertTrue(r['consent_event_observed'])
        self.assertFalse(r['credentials_enrolled']);self.assertFalse(r['srp_proof_sent'])
        self.assertNotIn('ssss',json.dumps(r));self.assertNotIn('pppp',json.dumps(r))
        self.assertEqual(len(c.sent),1)
        req=json.loads(c.sent[0][11:])['message']['plain']['_0']['event']['_0']['pairingData']['_0']
        self.assertEqual(req['kind'],'setupManualPairing')
        self.assertEqual(base64.b64decode(req['data']),b'\x00\x01\x00\x06\x01\x01')

    def test_rejection_and_timeout_do_not_send_more(self):
        for data in [wire({'pairingRejectedWithError':{'secret':'private-detail'}}),wire({'awaitingUserConsent':{}})]:
            c=Channel(data);r=observe(c)
            self.assertEqual(len(c.sent),1);self.assertFalse(r['credentials_enrolled'])
            self.assertNotIn('private-detail',json.dumps(r))

    def test_pairing_error_and_wrong_state(self):
        r=challenge(event({6:b'\x02',7:b'\x06'}))
        self.assertTrue(r['pairing_error_present']);self.assertFalse(r['setup_challenge_observed'])
        with self.assertRaises(ValueError):challenge(event({6:b'\x04'}))

    def test_malformed_payload_and_wrong_srp_size(self):
        with self.assertRaises(ValueError):challenge({'pairingData':{'_0':{'data':'???'}}})
        r=challenge(event({6:b'\x02',2:b's'*16,3:b'p'*32}))
        self.assertFalse(r['setup_challenge_observed'])


if __name__=='__main__':unittest.main()
