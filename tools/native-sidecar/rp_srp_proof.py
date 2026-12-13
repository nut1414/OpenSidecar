"""Single-use SRP proof for the documented trusted-USB RemotePairing setup.

The reference USB protocol uses its fixed setup password, not a user passcode.
This module neither guesses PINs nor registers credentials or authorizes Sidecar.
"""
import base64
from binascii import unhexlify
import hashlib
import hmac
import json
import platform
import re
import secrets
import struct
from companion_auth import pack_tlv, unpack_tlv
from rp_handshake_probe import MAGIC


class SrpProof:
    def __init__(self, *, private=None, password="000000", password_kind=None):
        from srptools import SRPClientSession, SRPContext, constants
        private = secrets.token_bytes(32) if private is None else private
        if not isinstance(private, bytes) or len(private) != 32 or int.from_bytes(private,'big') == 0:
            raise ValueError('Invalid ephemeral secret')
        numeric_pin = (isinstance(password,str) and 4 <= len(password) <= 8 and
                       password.isascii() and password.isdigit())
        native_public_profile = password == 'public'
        pairing_uuid = (password_kind == 'pairing_uuid' and isinstance(password, str) and
                        re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', password) is not None)
        if password_kind is None:
            valid_password = numeric_pin or native_public_profile
        elif password_kind == 'numeric_pin':
            valid_password = numeric_pin
        elif password_kind == 'public_profile':
            valid_password = native_public_profile
        elif password_kind == 'pairing_uuid':
            valid_password = pairing_uuid
        else:
            valid_password = False
        if not valid_password:
            raise ValueError('Invalid pairing password')
        context = SRPContext('Pair-Setup', password=password, prime=constants.PRIME_3072,
                             generator=constants.PRIME_3072_GEN, hash_func=hashlib.sha512)
        self.prime = int(constants.PRIME_3072,16)
        self.session = SRPClientSession(context, private=private.hex())
        self.state = 'new'

    def discard(self):
        self.session = None
        self.state = 'closed'

    def start(self, salt, public):
        if self.state != 'new':raise ValueError('Single use')
        try:
            if not isinstance(salt,bytes) or len(salt)!=16 or not isinstance(public,bytes) or len(public)!=384:
                raise ValueError('Invalid challenge')
            if not 0 < int.from_bytes(public,'big') < self.prime:
                raise ValueError('Noncanonical SRP public')
            self.session.process(public.hex(),salt.hex())
            self.state='waiting_server'
            return {6:b'\x03',3:unhexlify(self.session.public).rjust(384,b'\0'),
                    4:unhexlify(self.session.key_proof)}
        except Exception:
            self.discard()
            raise

    def verify(self, proof):
        try:
            if self.state != 'waiting_server' or not isinstance(proof,bytes) or len(proof)!=64:
                raise ValueError('Invalid server proof')
            if not hmac.compare_digest(proof,unhexlify(self.session.key_proof_hash)):
                raise ValueError('Server proof mismatch')
            self.state='verified'
            return True
        except Exception:
            self.discard()
            raise


def perform(channel, event, *, store=None):
    from rp_setup_start_probe import receive
    value=event['pairingData']['_0']['data']
    fields=unpack_tlv(base64.b64decode(value,validate=True))
    if fields.get(6)!=b'\x02' or 7 in fields:raise ValueError('Not setup M2')
    client=SrpProof()
    report={'srp_proof_sent':False,'srp_server_proof_verified':False,
            'credentials_enrolled':False,'peer_identity_trusted':False,'native_session_verified':False}
    try:
        payload=client.start(fields[2],fields[3])
        request={'event':{'_0':{'pairingData':{'_0':{
            'data':base64.b64encode(pack_tlv(payload)).decode('ascii'),
            'kind':'setupManualPairing','sendingHost':platform.node(),'startNewSession':False}}}}}
        message={'message':{'plain':{'_0':request}},'originatedBy':'host','sequenceNumber':2}
        data=json.dumps(message,separators=(',',':')).encode('utf-8')
        channel.sendall(MAGIC+struct.pack('>H',len(data))+data)
        report['srp_proof_sent']=True
        event=receive(channel)
        value=event['pairingData']['_0']['data']
        if not isinstance(value,str) or len(value)>8192:raise ValueError('Invalid proof data')
        response=unpack_tlv(base64.b64decode(value,validate=True))
        if 7 in response:
            report['pairing_error_present']=True
            if len(response[7])==1:report['pairing_error_code']=response[7][0]
            return report
        if response.get(6)!=b'\x04':raise ValueError('Expected setup M4')
        report['srp_response_state']=4
        report['server_proof_length']=len(response.get(4,b''))
        report['srp_server_proof_verified']=client.verify(response.get(4))
        if store is not None:
            from rp_enroll import enroll
            report.update(enroll(channel,client,store))
        return report
    finally:
        client.discard()
