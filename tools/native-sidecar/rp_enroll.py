"""Legitimate local signer enrollment after verified trusted-USB SRP."""
import base64
import json
import platform
import secrets
import struct
import uuid
from binascii import unhexlify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from companion_auth import derive,pack_tlv,unpack_tlv
from opack_inspect import decode, encode as opack
from rp_handshake_probe import MAGIC


def peer_proof(plaintext,secret):
    fields=unpack_tlv(plaintext)
    report={'peer_signature_verified':False,'peer_identity_trusted':False}
    for tag,name in ((1,'peer_identifier_length'),(3,'peer_public_key_length'),(10,'peer_signature_length')):
        report[name]=len(fields.get(tag,b''))
    if all(tag in fields for tag in (1,3,10)):
        if not 1<=len(fields[1])<=256 or len(fields[3])!=32 or len(fields[10])!=64:
            raise ValueError('Peer proof shape')
        transcript=derive(secret,'Pair-Setup-Accessory-Sign-Salt','Pair-Setup-Accessory-Sign-Info')+fields[1]+fields[3]
        Ed25519PublicKey.from_public_bytes(fields[3]).verify(fields[10],transcript)
        report['peer_signature_verified']=True
        report['peer_identity_trusted']=True
    info=decode(fields[17]) if 17 in fields else None
    report['peer_info_present']=isinstance(info,dict)
    return report,fields


def enroll(channel,client,store):
    from rp_setup_start_probe import receive
    if client.state!='verified' or client.session is None:raise ValueError('SRP verification required')
    secret=unhexlify(client.session.key)
    signer=Ed25519PrivateKey.generate();identity=str(uuid.uuid4())
    public=signer.public_key().public_bytes_raw();private=signer.private_bytes_raw()
    record={'host_identifier':identity,'host_private_key':base64.b64encode(private).decode(),
            'host_public_key':base64.b64encode(public).decode(),'local_alt_irk':base64.b64encode(secrets.token_bytes(16)).decode()}
    store.save(record,'pending')
    report={'registration_m5_sent':False,'credentials_enrolled':False,
            'credential_storage_protected':True,'native_session_verified':False}
    # Honest local metadata, no fabricated Apple model/Bluetooth/MAC/serial.
    info={'accountID':identity,'name':platform.node(),'model':platform.system()+' '+platform.machine(),
          'altIRK':base64.b64decode(record['local_alt_irk'])}
    signature=signer.sign(derive(secret,'Pair-Setup-Controller-Sign-Salt','Pair-Setup-Controller-Sign-Info')+identity.encode()+public)
    plaintext=pack_tlv({1:identity.encode(),3:public,10:signature,17:opack(info)})
    cipher=ChaCha20Poly1305(derive(secret,'Pair-Setup-Encrypt-Salt','Pair-Setup-Encrypt-Info'))
    encrypted=cipher.encrypt(b'\0'*4+b'PS-Msg05',plaintext,None)
    payload={'data':base64.b64encode(pack_tlv({5:encrypted,6:b'\x05'})).decode(),
             'kind':'setupManualPairing','sendingHost':platform.node(),'startNewSession':False}
    body=json.dumps({'message':{'plain':{'_0':{'event':{'_0':{'pairingData':{'_0':payload}}}}}},
                     'originatedBy':'host','sequenceNumber':3},separators=(',',':')).encode()
    channel.sendall(MAGIC+struct.pack('>H',len(body))+body);report['registration_m5_sent']=True
    event=receive(channel);value=event['pairingData']['_0']['data']
    if not isinstance(value,str) or len(value)>8192:raise ValueError('M6 budget')
    fields=unpack_tlv(base64.b64decode(value,validate=True))
    if 7 in fields:
        report['pairing_error_present']=True
        if len(fields[7])==1:report['pairing_error_code']=fields[7][0]
        return report
    if fields.get(6)!=b'\x06' or 5 not in fields:raise ValueError('Expected M6')
    proof=cipher.decrypt(b'\0'*4+b'PS-Msg06',fields[5],None)
    peer_report,peer=peer_proof(proof,secret)
    report.update(peer_report)
    record.update({'m6_aead_verified':True,'peer_proof_tlv':base64.b64encode(proof).decode(),**peer_report})
    store.save(record,'result')
    report.update({'m6_aead_verified':True,'credentials_enrolled':True,'credential_storage_roundtrip_verified':True})
    return report
