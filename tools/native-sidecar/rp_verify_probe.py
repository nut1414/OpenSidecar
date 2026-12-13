"""Fresh strict Pair-Verify using existing enrolled credentials; no pairing fallback."""
import base64
import json
import struct
from companion_auth import unpack_tlv
from rp_handshake_probe import MAGIC
from rp_setup_start_probe import receive


def send(channel,data,sequence,start):
    payload={'data':base64.b64encode(data).decode(),'kind':'verifyManualPairing','startNewSession':start}
    body=json.dumps({'message':{'plain':{'_0':{'event':{'_0':{'pairingData':{'_0':payload}}}}}},
                     'originatedBy':'host','sequenceNumber':sequence},separators=(',',':')).encode()
    channel.sendall(MAGIC+struct.pack('>H',len(body))+body)


def reply(channel):
    event=receive(channel)
    value=event['pairingData']['_0']['data']
    if not isinstance(value,str) or len(value)>8192:raise ValueError('Pairing data budget')
    data=base64.b64decode(value,validate=True)
    return {'_pd':data},unpack_tlv(data)


def perform(channel,client):
    report={'existing_credentials_loaded':True,'m1_sent':False,'peer_signature_verified':False,
            'm3_sent':False,'pair_verify_completed':False,'enrollment_attempted':False,
            'native_session_verified':False}
    try:
        send(channel,client.start()['_pd'],1,True);report['m1_sent']=True
        message,fields=reply(channel)
        report['m2_state']=fields.get(6,b'')[0] if len(fields.get(6,b''))==1 else None
        if 7 in fields:
            report['pairing_error_present']=True
            if len(fields[7])==1:report['pairing_error_code']=fields[7][0]
            return report
        m3=client.receive_m2(message)
        report['peer_signature_verified']=True
        send(channel,m3['_pd'],2,False);report['m3_sent']=True
        message,fields=reply(channel)
        if 7 in fields:
            report['pairing_error_present']=True
            if len(fields[7])==1:report['pairing_error_code']=fields[7][0]
            return report
        # Keys are not used or persisted by this acceptance-only diagnostic.
        client.finish(message)
        report['m4_state']=4;report['pair_verify_completed']=True
        return report
    except Exception as error:
        report['verification_error_type']=type(error).__name__
        return report
    finally:
        if client.state!='companion_verified':client._abort()
