"""One legitimate RemotePairing setup-start; stop before SRP or enrollment save."""
import base64
import json
import platform
import struct
from companion_auth import pack_tlv, unpack_tlv
from rp_handshake_probe import MAGIC, LIMIT, unique
from usbmux_probe import recv_exact


def request():
    payload = {'event': {'_0': {'pairingData': {'_0': {
        'data': base64.b64encode(pack_tlv({0:b'\x00',6:b'\x01'})).decode('ascii'),
        'kind':'setupManualPairing', 'sendingHost':platform.node(), 'startNewSession':True}}}}}
    envelope = {'message':{'plain':{'_0':payload}},'originatedBy':'host','sequenceNumber':1}
    data=json.dumps(envelope,separators=(',',':')).encode('utf-8')
    if not 1 <= len(data) <= LIMIT:raise ValueError('Request budget')
    return MAGIC+struct.pack('>H',len(data))+data


def receive(channel):
    header=recv_exact(channel,len(MAGIC)+2)
    if header[:len(MAGIC)] != MAGIC:raise ValueError('Reply magic')
    size=struct.unpack('>H',header[-2:])[0]
    if not 1 <= size <= LIMIT:raise ValueError('Reply budget')
    envelope=json.loads(recv_exact(channel,size),object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('JSON constant')))
    if not isinstance(envelope,dict) or envelope.get('originatedBy') != 'device':raise ValueError('Reply origin')
    if type(envelope.get('sequenceNumber')) is not int or not 0<=envelope['sequenceNumber']<=65535:raise ValueError('Reply sequence')
    try: event=envelope['message']['plain']['_0']['event']['_0']
    except (KeyError,TypeError):raise ValueError('Missing event') from None
    if not isinstance(event,dict):raise ValueError('Event shape')
    return event


def challenge(event):
    value=event['pairingData']['_0']['data']
    if not isinstance(value,str) or len(value)>8192:raise ValueError('Pairing data type')
    fields=unpack_tlv(base64.b64decode(value,validate=True))
    report={'pairing_error_present':7 in fields,'setup_challenge_observed':False}
    state=fields.get(6)
    if isinstance(state,bytes) and len(state)==1:report['pairing_state']=state[0]
    if 7 in fields:
        if len(fields[7])==1:report['pairing_error_code']=fields[7][0]
        return report
    if state!=b'\x02':raise ValueError('Unexpected setup state')
    salt=fields.get(2,b'');public=fields.get(3,b'')
    report.update({'salt_length':len(salt),'srp_public_length':len(public),
                   'setup_challenge_observed':len(salt)==16 and len(public)==384})
    return report


def observe(channel, *, proof=False, store=None):
    report={'setup_start_attempted':True,'enrollment_attempted':True,
            'credentials_enrolled':False,'srp_proof_sent':False,
            'peer_identity_trusted':False,'native_session_verified':False,
            'consent_event_observed':False}
    channel.sendall(request())
    event=receive(channel)
    if 'pairingRejectedWithError' in event:
        report['setup_rejected']=True
        return report
    if 'awaitingUserConsent' in event:
        report['consent_event_observed']=True
        try:event=receive(channel)
        except TimeoutError:
            report['consent_followup_timeout']=True
            return report
        if 'pairingRejectedWithError' in event:
            report['setup_rejected']=True
            return report
    report.update(challenge(event))
    if proof and report.get('setup_challenge_observed'):
        # USB proof is attempted only after the promptless direct challenge.
        if report['consent_event_observed']:
            report['srp_stopped'] = 'consent_path_not_supported_by_proof_probe'
        else:
            from rp_srp_proof import perform
            report.update(perform(channel,event,store=store))
    return report
